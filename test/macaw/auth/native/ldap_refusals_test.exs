defmodule Macaw.Auth.Native.Source.Ldap.RefusalsTest do
  @moduledoc """
  The LDAP source's quiet cases refused, named (#35), its flow run against
  `Macaw.Auth.Test.FakeLdap`: a groups `base_dn` the directory doesn't have,
  a memberOf group outside `groups.base_dn`, and a `{:file, path}` secret
  that is only a newline.
  """

  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias Macaw.Auth.Native.Settings
  alias Macaw.Auth.Native.Source.Ldap
  alias Macaw.Auth.Test.FakeLdap

  @base "dc=example,dc=test"
  @alice "uid=alice,cn=users,#{@base}"

  defp source(port, groups) do
    {:ok, source} =
      Ldap.parse(
        %{
          type: :ldap,
          name: "nas",
          host: "127.0.0.1",
          port: port,
          ssl: false,
          allow_plaintext: true,
          user_dn_template: "uid={username},cn=users,#{@base}",
          groups: groups,
          role_mapping: %{"macaw-admin" => "admin"},
          default_role: "viewer"
        },
        env: %{}
      )

    source
  end

  @tag verifies: "ldap-group-base-missing"
  test "a groups base_dn the directory doesn't have is :group_base_missing, named, never the default role" do
    port =
      FakeLdap.start(%{
        binds: %{@alice => "alice-pw"},
        entries: %{@alice => %{"uid" => ["alice"], "entryUUID" => ["a-1"]}},
        groups: [
          %{dn: "cn=macaw-admin,cn=groups,#{@base}", cn: "macaw-admin", members: ["alice"]}
        ],
        bases: ["cn=groups,#{@base}"]
      })

    typo = source(port, %{base_dn: "cn=grups,#{@base}", member_attr: "memberUid"})

    log =
      capture_log(fn ->
        assert {:error, :group_base_missing} =
                 Ldap.authenticate(typo, "alice", "alice-pw", [])
      end)

    assert log =~ "the groups' base_dn does not exist in the directory"
    assert Ldap.knows?(typo, :group_base_missing)

    # ldap.check names it as the step that failed.
    capture_log(fn -> send(self(), {:steps, Ldap.diagnose(typo, "alice", "alice-pw")}) end)
    assert_received {:steps, steps}
    assert {_, :error, "the groups' base_dn does not exist" <> _} = List.last(steps)

    # The base it has: the role as mapped.
    right = source(port, %{base_dn: "cn=groups,#{@base}", member_attr: "memberUid"})
    assert {:ok, %{roles: ["admin"]}} = Ldap.authenticate(right, "alice", "alice-pw", [])
  end

  @tag verifies: "ldap-member-of-base"
  test "with memberOf and a groups base_dn, a group with a mapped CN elsewhere in the tree grants nothing" do
    rogue = "cn=macaw-admin,ou=delegated,#{@base}"
    real = "cn=macaw-admin,cn=groups,#{@base}"

    port =
      FakeLdap.start(%{
        binds: %{@alice => "alice-pw"},
        entries: %{@alice => %{"uid" => ["alice"], "entryUUID" => ["a-1"], "memberOf" => [rogue]}}
      })

    # Without a base the CN is trusted wherever it is, as the spec says.
    assert {:ok, %{roles: ["admin"]}} =
             Ldap.authenticate(source(port, %{from: :member_of}), "alice", "alice-pw", [])

    scoped = source(port, %{from: :member_of, base_dn: "cn=groups,#{@base}"})
    assert {:ok, %{roles: ["viewer"]}} = Ldap.authenticate(scoped, "alice", "alice-pw", [])

    port =
      FakeLdap.start(%{
        binds: %{@alice => "alice-pw"},
        entries: %{
          @alice => %{
            "uid" => ["alice"],
            "entryUUID" => ["a-1"],
            "memberOf" => [String.upcase(real)]
          }
        }
      })

    scoped = source(port, %{from: :member_of, base_dn: "cn=groups, #{@base}"})
    assert {:ok, %{roles: ["admin"]}} = Ldap.authenticate(scoped, "alice", "alice-pw", [])
  end

  @tag verifies: "ldap-member-of-base-config"
  test "memberOf takes a base_dn, a non-empty string, or none" do
    parse = fn groups ->
      Ldap.parse(
        %{
          type: :ldap,
          name: "nas",
          host: "h",
          user_dn_template: "uid={username}",
          groups: groups
        },
        env: %{}
      )
    end

    assert {:ok, %Ldap{groups: %{from: :member_of, base_dn: nil}}} = parse.(%{from: :member_of})

    assert {:ok, %Ldap{groups: %{from: :member_of, base_dn: "cn=g"}}} =
             parse.(%{from: "member_of", base_dn: "cn=g"})

    for bad <- ["", 1, :cn] do
      assert {:error, message} = parse.(%{from: :member_of, base_dn: bad})
      assert message =~ "groups.base_dn: must be a non-empty string, a DN"
    end
  end

  @tag verifies: "settings-secret-empty-file"
  @tag :tmp_dir
  test "a secret file holding only a newline is refused as empty, named", %{tmp_dir: dir} do
    for {name, text} <- [{"newline", "\n"}, {"newlines", "\n\n"}, {"empty", ""}] do
      path = Path.join(dir, name)
      File.write!(path, text)
      assert Settings.secret({:file, path}, %{}) == {:error, "#{path} is empty"}
    end

    path = Path.join(dir, "real")
    File.write!(path, "s3cret\n")
    assert Settings.secret({:file, path}, %{}) == {:ok, "s3cret"}
  end
end
