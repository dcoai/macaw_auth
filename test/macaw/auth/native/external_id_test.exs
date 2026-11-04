defmodule Macaw.Auth.Native.ExternalIdTest do
  @moduledoc """
  A directory user's external id: the binary the directory gave, one
  spelling in the column (`Macaw.Auth.Native.ExternalId`), written at
  sign-in from `Macaw.Auth.Test.FakeLdap` through the chain.
  """

  use Macaw.Auth.DataCase, async: false
  use ExUnitProperties

  alias Macaw.Auth.Native
  alias Macaw.Auth.Native.{ExternalId, UserRecord}
  alias Macaw.Auth.Native.Source.Ldap
  alias Macaw.Auth.Test.FakeLdap
  alias Macaw.Auth.User

  @base "dc=example,dc=test"
  @uuid "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
  # An objectGUID: sixteen bytes, most of them not printable.
  @guid <<0x12, 0x34, 0x56, 0x78, 0, 255, 16, 1, 0x9A, 0xBC, 0xDE, 0xF0, 7, 8, 9, 10>>

  defp dn(name), do: "uid=#{name},cn=users,#{@base}"

  defp directory do
    %{
      binds: %{dn("uma") => "uma-pw", dn("gus") => "gus-pw", dn("hex") => "hex-pw"},
      entries: %{
        dn("uma") => %{"uid" => ["uma"], "entryUUID" => [@uuid], "objectGUID" => ["text"]},
        dn("gus") => %{"uid" => ["gus"], "objectGUID" => [@guid]},
        # Printable text that looks like hex.
        dn("hex") => %{"uid" => ["hex"], "objectGUID" => ["00ff"]}
      }
    }
  end

  defp source(port, attrs \\ %{}) do
    Map.merge(
      %{
        type: :ldap,
        name: "nas",
        host: "127.0.0.1",
        port: port,
        ssl: false,
        allow_plaintext: true,
        user_dn_template: "uid={username},cn=users,#{@base}",
        default_role: "viewer"
      },
      attrs
    )
  end

  defp column(username) do
    Repo.query!(Database.sql("SELECT external_id FROM macaw_auth_users WHERE username = ?"), [
      username
    ]).rows
  end

  @tag verifies: "external-id-long"
  test "a long directory id fits, and matches at the next sign-in (#93)" do
    long =
      "cn=somebody," <> String.duplicate("ou=a rather long unit,", 100) <> "dc=example,dc=test"

    attrs = %{username: "lena", roles: ["viewer"], display_name: "Lena", external_id: long}

    assert {:ok, row} = Macaw.Auth.Native.Provision.directory_user(Repo, "nas", attrs)
    assert row.external_id == long
    assert {:ok, again} = Macaw.Auth.Native.Provision.directory_user(Repo, "nas", attrs)
    assert again.id == row.id

    if Database.postgres?() do
      assert [["text"]] =
               Repo.query!(
                 "SELECT data_type FROM information_schema.columns " <>
                   "WHERE table_name = 'macaw_auth_users' AND column_name = 'external_id'"
               ).rows
    end
  end

  @tag verifies: "directory-username-value"
  test "the username is the attribute's value the user typed; a second value naming another user changes nothing (#25)" do
    port =
      FakeLdap.start(%{
        binds: %{dn("eve") => "eve-pw", dn("amy") => "amy-pw", dn("two") => "two-pw"},
        entries: %{
          # Eve added Alice's name as a second uid of her own entry, listed first.
          dn("eve") => %{"uid" => ["alice", "eve"], "entryUUID" => ["e-1"]},
          dn("amy") => %{"uid" => ["amy"], "entryUUID" => ["a-1"]},
          # Two values, neither the name typed: ambiguous.
          dn("two") => %{"uid" => ["one", "other"], "entryUUID" => ["t-1"]}
        }
      })

    configure!(sources: [source(port)])

    assert {:ok, %User{username: "eve"}} =
             Native.authenticate(%{username: "eve", password: "eve-pw"})

    assert {:ok, %User{username: "amy"}} =
             Native.authenticate(%{username: "amy", password: "amy-pw"})

    refute Repo.get_by(UserRecord, username: "alice")

    assert {:error, :invalid_username} = Ldap.authenticate(ldap(port), "two", "two-pw", [])
  end

  @tag verifies: "directory-username-groups"
  test "a posixGroup is searched by the resolved user's own uid, never the entry's first (#57)" do
    groups = [
      %{dn: "cn=admins,cn=groups,#{@base}", cn: "admins", members: ["alice"]},
      %{dn: "cn=staff,cn=groups,#{@base}", cn: "staff", members: ["Eve", "alice"]}
    ]

    groups_cfg = %{base_dn: "cn=groups,#{@base}", member_attr: "memberUid"}
    mapping = %{"admins" => "admin", "staff" => "viewer"}

    # Eve added Alice's name as a second uid of her own entry, first and then last; her
    # own uid is spelled "Eve", as memberUid holds it.
    for uids <- [["alice", "Eve"], ["Eve", "alice"]] do
      port =
        FakeLdap.start(%{
          binds: %{dn("eve") => "eve-pw", dn("alice") => "alice-pw"},
          entries: %{
            dn("eve") => %{"uid" => uids, "entryUUID" => ["e-1"]},
            dn("alice") => %{"uid" => ["alice"], "entryUUID" => ["a-1"]}
          },
          groups: groups
        })

      src = ldap(port, %{groups: groups_cfg, role_mapping: mapping})

      assert {:ok, attrs} = Ldap.authenticate(src, "eve", "eve-pw", [])
      assert attrs.username == "eve"
      assert attrs.roles == ["viewer"]
      assert attrs.extra["groups"] == ["cn=staff,cn=groups,#{@base}"]

      required =
        ldap(port, %{groups: groups_cfg, role_mapping: mapping, required_group: "admins"})

      assert {:error, :not_in_group} = Ldap.authenticate(required, "eve", "eve-pw", [])

      # Alice, one uid, keeps her own groups.
      assert {:ok, %{username: "alice", roles: roles}} =
               Ldap.authenticate(src, "alice", "alice-pw", [])

      assert Enum.sort(roles) == ["admin", "viewer"]
    end
  end

  @tag verifies: "ldap-external-id-read"
  test "the id is read as the search's account, an entry without one value of it is refused, the DN only by id_attr: :dn (#66)" do
    svc = "cn=svc,#{@base}"

    port =
      FakeLdap.start(%{
        binds: %{dn("ivy") => "ivy-pw", dn("two") => "two-pw", svc => "svc-pw"},
        entries: %{
          dn("ivy") => %{"uid" => ["ivy"], "entryUUID" => ["i-1"]},
          dn("two") => %{"uid" => ["two"], "entryUUID" => ["t-1", "t-2"]}
        },
        # The id is operational: only the service account may read it.
        readers: %{"entryUUID" => [svc]}
      })

    search = %{
      user_dn_template: nil,
      search: %{
        base_dn: "cn=users,#{@base}",
        filter: "(uid={username})",
        bind_dn: svc,
        bind_password: "svc-pw"
      }
    }

    # Search mode reads it as the account, so the user's rights don't decide it.
    assert {:ok, %{external_id: "i-1"}} =
             Ldap.authenticate(ldap(port, search), "ivy", "ivy-pw", [])

    steps = Ldap.diagnose(ldap(port, search), "ivy", "ivy-pw")

    assert {"external id", :ok, "692d31 (as stored: hex of its bytes), read as " <> ^svc} =
             List.last(steps)

    # A direct bind reads it as the user, who may not: refused, named, logged, final.
    log =
      ExUnit.CaptureLog.capture_log(fn ->
        assert {:error, :no_external_id} = Ldap.authenticate(ldap(port), "ivy", "ivy-pw", [])
      end)

    assert log =~ "LDAP source nas: the entry has no single value of the id attribute"
    assert Ldap.knows?(ldap(port), :no_external_id)

    assert {"external id", :error, words} = List.last(Ldap.diagnose(ldap(port), "ivy", "ivy-pw"))
    assert words == Ldap.explain(:no_external_id)

    # Two values: which is the entry's is unknowable, so refused too.
    ExUnit.CaptureLog.capture_log(fn ->
      assert {:error, :no_external_id} =
               Ldap.authenticate(ldap(port, search), "two", "two-pw", [])
    end)

    # The DN, only when the source says so; no id attribute is then asked for.
    assert {:ok, %{external_id: "uid=ivy,cn=users," <> _}} =
             Ldap.authenticate(ldap(port, %{id_attr: :dn}), "ivy", "ivy-pw", [])

    # Through the chain, a refusal makes no row.
    configure!(sources: [source(port)])

    ExUnit.CaptureLog.capture_log(fn ->
      assert {:error, :invalid_credentials} =
               Native.authenticate(%{username: "ivy", password: "ivy-pw"})
    end)

    refute Repo.get_by(UserRecord, username: "ivy")
  end

  @tag verifies: "provision-absent-attributes"
  test "an attribute the directory no longer returns keeps the stored value; one it returns replaces it (#14)" do
    full = %{
      "uid" => ["ann"],
      "entryUUID" => ["n-1"],
      "mail" => ["ann@example.test"],
      "cn" => ["Ann"]
    }

    port = FakeLdap.start(%{binds: %{dn("ann") => "ann-pw"}, entries: %{dn("ann") => full}})
    configure!(sources: [source(port)])
    assert {:ok, _} = Native.authenticate(%{username: "ann", password: "ann-pw"})

    # The directory now returns no mail and no cn (an ACL hides them, say).
    bare = Map.drop(full, ["mail", "cn"])
    port = FakeLdap.start(%{binds: %{dn("ann") => "ann-pw"}, entries: %{dn("ann") => bare}})
    configure!(sources: [source(port)])
    assert {:ok, _} = Native.authenticate(%{username: "ann", password: "ann-pw"})

    ann = Repo.get_by!(UserRecord, username: "ann")
    assert ann.extra["email"] == "ann@example.test"
    assert ann.display_name == "Ann"

    # One it returns replaces the stored value.
    moved = Map.merge(full, %{"mail" => ["ann@new.test"], "cn" => ["Ann B"]})
    port = FakeLdap.start(%{binds: %{dn("ann") => "ann-pw"}, entries: %{dn("ann") => moved}})
    configure!(sources: [source(port)])
    assert {:ok, _} = Native.authenticate(%{username: "ann", password: "ann-pw"})
    ann = Repo.get_by!(UserRecord, username: "ann")
    assert {ann.extra["email"], ann.display_name} == {"ann@new.test", "Ann B"}
  end

  @tag verifies: "ldap-check-id-spelling"
  test "ldap.check's diagnosis prints a binary id in its stored spelling, never raw bytes (#14)" do
    port = FakeLdap.start(directory())
    steps = Ldap.diagnose(ldap(port, %{id_attr: "objectGUID"}), "gus", "gus-pw")
    assert {_, :ok, read} = Enum.find(steps, fn {step, _, _} -> step == "read attributes" end)
    assert read =~ "id (objectGUID): 1234567800ff10019abcdef00708090a;"
    assert {_, :ok, said} = Enum.find(steps, fn {step, _, _} -> step == "external id" end)

    assert said ==
             "1234567800ff10019abcdef00708090a (as stored: hex of its bytes), read as the user"

    for text <- [read, said] do
      refute text =~ @guid
      assert String.printable?(text)
    end
  end

  @tag verifies: "external-id-spelling"
  test "printable and binary ids are both stored as lower-case hex, and read back as given" do
    port = FakeLdap.start(directory())
    configure!(sources: [source(port, %{id_attr: "objectGUID"})])

    assert {:ok, %User{}} = Native.authenticate(%{username: "gus", password: "gus-pw"})
    assert {:ok, %User{}} = Native.authenticate(%{username: "hex", password: "hex-pw"})

    configure!(sources: [source(port)])

    assert {:ok, %User{extra: extra}} =
             Native.authenticate(%{username: "uma", password: "uma-pw"})

    refute Map.has_key?(extra, "external_id")

    # The column: one spelling for every value.
    assert column("uma") == [[Base.encode16(@uuid, case: :lower)]]
    assert column("gus") == [["12345678" <> "00ff10019abcdef0" <> "0708090a"]]
    assert column("hex") == [["30306666"]]

    # Read back: the directory's binary.
    assert Repo.get_by!(UserRecord, username: "uma").external_id == @uuid
    assert Repo.get_by!(UserRecord, username: "gus").external_id == @guid
    assert Repo.get_by!(UserRecord, username: "hex").external_id == "00ff"
    assert Repo.get_by!(UserRecord, external_id: @guid).username == "gus"

    # The source hands over the binary itself; the DN only when the source says so.
    assert {:ok, %{external_id: @guid}} =
             Ldap.authenticate(ldap(port, %{id_attr: "objectGUID"}), "gus", "gus-pw", [])

    assert {:ok, %{external_id: "uid=gus,cn=users," <> _}} =
             Ldap.authenticate(ldap(port, %{id_attr: :dn}), "gus", "gus-pw", [])

    # A later sign-in whose directory id differs from the row's is refused, the row left
    # as it is (#25): the username may now name another person. Telemetry says so.
    configure!(sources: [source(port, %{id_attr: "objectGUID"})])
    handler = "identity-changed-#{System.unique_integer([:positive])}"
    test = self()

    :telemetry.attach(
      handler,
      [:macaw_auth, :native, :identity_changed],
      fn _, _, meta, _ ->
        send(test, {:identity_changed, meta})
      end,
      nil
    )

    on_exit(fn -> :telemetry.detach(handler) end)

    assert Native.authenticate(%{username: "uma", password: "uma-pw"}) ==
             {:error, :invalid_credentials}

    uma = Repo.get_by!(UserRecord, username: "uma")
    assert uma.external_id == @uuid
    assert_received {:identity_changed, %{user_id: id, source: "nas"}} when id == uma.id

    # An administrator accepts the new entry by clearing the id: the next sign-in writes it.
    uma |> Ecto.Changeset.change(external_id: nil) |> Repo.update!()
    assert {:ok, %User{}} = Native.authenticate(%{username: "uma", password: "uma-pw"})
    assert Repo.get_by!(UserRecord, username: "uma").external_id == "text"
    assert Repo.aggregate(UserRecord, :count) == 3

    # A local user has none.
    assert local_user!("lou", "local password").external_id == nil
    assert column("lou") == [[nil]]
  end

  defp ldap(port, attrs \\ %{}) do
    {:ok, source} = Ldap.parse(source(port, attrs), [])
    source
  end

  @tag verifies: "external-id-load"
  test "a column value that isn't lower-case hex fails the load" do
    for bad <- ["ABCD", "abc", "zz", "1b4e28ba-2fa1"], do: assert(ExternalId.load(bad) == :error)
    assert ExternalId.load("") == {:ok, ""}
    assert ExternalId.cast(:atom) == :error
    assert ExternalId.dump(42) == :error

    record = local_user!("ivy", "local password")
    Repo.query!("UPDATE macaw_auth_users SET external_id = 'NOT HEX' WHERE username = 'ivy'")
    assert_raise ArgumentError, fn -> Repo.get!(UserRecord, record.id) end
  end

  @tag verifies: "external-id-one-spelling"
  property "every binary has one spelling, read back as itself, and no two share one" do
    check all(a <- binary(), b <- binary(), max_runs: 50) do
      spelling = ExternalId.encode(a)
      assert spelling =~ ~r/\A[0-9a-f]*\z/
      assert {:ok, ^spelling} = ExternalId.dump(a)
      assert ExternalId.decode(spelling) == {:ok, a}
      assert ExternalId.load(spelling) == {:ok, a}
      assert a == b or ExternalId.encode(b) != spelling
    end

    # Printable and not alike, and text that looks like another value's spelling.
    values = ["00ff", <<0, 255>>, "abcd", <<0xAB, 0xCD>>, "", " ", "é", <<233>>]
    spellings = Enum.map(values, &ExternalId.encode/1)
    assert length(Enum.uniq(spellings)) == length(values)
  end

  describe "the sections of spec 06" do
    @tag verifies: "auth-external-id"
    test "only provisioning writes the id: the changeset never casts it" do
      changeset =
        UserRecord.changeset(%UserRecord{}, %{
          username: "kim",
          source: "local",
          external_id: @guid
        })

      refute Map.has_key?(changeset.changes, :external_id)

      record = local_user!("kim", "local password", %{external_id: @guid})
      assert record.external_id == nil
      assert column("kim") == [[nil]]
      assert UserRecord.__schema__(:type, :external_id) == ExternalId
      assert ExternalId.type() == :string
    end
  end
end
