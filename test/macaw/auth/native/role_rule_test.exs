defmodule Macaw.Auth.Native.RoleRuleTest do
  use Macaw.Auth.DataCase, async: false
  use ExUnitProperties

  alias Macaw.Auth.Native
  alias Macaw.Auth.Native.{Config, Provision, UserRecord}

  import ExUnit.CaptureLog

  @long_role String.duplicate("r", 65)
  @refused [
    "",
    " ",
    "admin ",
    " admin",
    "admin\n",
    "a\nb",
    "a\0b",
    "a\u0085b",
    @long_role,
    <<0xFF, 0xFE>>
  ]

  setup do
    configure!([])
    :ok
  end

  defp create(attrs) do
    Native.create_user(
      Map.merge(%{username: "u#{System.unique_integer([:positive])}", password: "pw"}, attrs)
    )
  end

  describe "the rule for a role" do
    @tag verifies: ["role-rule", "auth-user-record"]
    test "the changeset, set_roles and the configuration agree on every role (#68)" do
      {:ok, ivy} = create(%{username: "ivy", roles: ["viewer"]})

      for role <- @refused do
        refute UserRecord.valid_role?(role), inspect(role)

        assert {:error, changeset} = create(%{roles: [role]})
        assert [roles: {message, _}] = changeset.errors, inspect(role)
        assert message =~ "must be non-empty strings of at most 64 bytes"
        if role != "" and role != " ", do: refute(message =~ role)

        assert Native.set_roles("ivy", [role]) == {:error, :invalid_roles}, inspect(role)

        assert {:error, "totp_required: " <> _} = Config.parse(repo: Repo, totp_required: [role])

        ldap = %{
          type: :ldap,
          name: "nas",
          host: "ldap",
          port: 389,
          ssl: false,
          starttls: true,
          user_dn_template: "uid={username},dc=test"
        }

        assert {:error, "sources[nas].role_mapping: " <> _} =
                 Config.parse(
                   [repo: Repo, sources: [Map.put(ldap, :role_mapping, %{"g" => role})]],
                   []
                 )

        assert {:error, "sources[nas].default_role: " <> _} =
                 Config.parse([repo: Repo, sources: [Map.put(ldap, :default_role, role)]], [])
      end

      # nil, and what isn't a list of strings: an error on the field, never the column's raise.
      for roles <- [nil, "admin", [nil], [1], %{}, ["admin" | "editor"]] do
        assert {:error, changeset} = create(%{roles: roles})
        assert Keyword.has_key?(changeset.errors, :roles), inspect(roles)
        assert Native.set_roles("ivy", roles) == {:error, :invalid_roles}, inspect(roles)
      end

      assert Repo.get(UserRecord, ivy.id).roles == ["viewer"]

      # Accepted by each, at the limit and with inner whitespace, and none at all.
      limit = String.duplicate("r", 64)

      for roles <- [["admin"], [limit], ["team lead"], ["Ädmin"], []] do
        assert {:ok, %UserRecord{roles: ^roles}} = create(%{roles: roles})
        assert {:ok, %UserRecord{roles: ^roles}} = Native.set_roles("ivy", roles)
      end

      assert {:ok, %Config{totp_required: [^limit]}} =
               Config.parse(repo: Repo, totp_required: [limit], sealing_key: <<0::256>>)
    end

    @tag verifies: "role-display-any-value"
    property "any roles and display name through create_user is a value, never a raise (#68)" do
      value =
        one_of([
          constant(nil),
          term(),
          string(:printable, max_length: 300),
          binary(max_length: 300),
          list_of(one_of([string(:printable, max_length: 80), binary(), term()]), max_length: 3)
        ])

      check all(roles <- value, display_name <- value, max_runs: 40) do
        case create(%{roles: roles, display_name: display_name}) do
          {:ok, %UserRecord{} = record} ->
            assert UserRecord.valid_roles?(record.roles)
            assert record.display_name == nil or String.valid?(record.display_name)

          {:error, %Ecto.Changeset{errors: errors}} ->
            assert errors != []
            assert errors |> Keyword.keys() |> Enum.all?(&(&1 in [:roles, :display_name]))
        end
      end
    end
  end

  describe "extra" do
    @tag verifies: "extra-storable"
    property "any extra through create_user is a value, never a raise (#92)" do
      text_or_any = one_of([binary(), string(:printable), term()])

      value =
        one_of([
          constant(%{"dn" => "a\0b"}),
          constant(%{"dn" => <<0xFF>>}),
          constant(%{"nested" => [%{"deep" => <<0xFE>>}]}),
          constant(%{<<0xFF>> => "a bad key"}),
          constant(%{"tuple" => {1, 2}}),
          map_of(string(:printable, max_length: 8), text_or_any, max_length: 3)
        ])

      check all(extra <- value, max_runs: 40) do
        case create(%{extra: extra}) do
          {:ok, %UserRecord{}} -> :ok
          {:error, %Ecto.Changeset{errors: errors}} -> assert Keyword.keys(errors) == [:extra]
        end
      end
    end

    @tag verifies: "extra-storable"
    test "a directory's value that isn't text is :invalid_entry, first and later, by field (#92)" do
      attrs = %{
        username: "ann",
        roles: ["viewer"],
        display_name: "Ann",
        extra: %{"dn" => "uid=ann"}
      }

      for bad <- ["secret\0value", <<"secret", 0xFF>>] do
        fresh = %{
          attrs
          | username: "new#{System.unique_integer([:positive])}",
            extra: %{"dn" => bad}
        }

        log =
          capture_log(fn ->
            assert Provision.directory_user(Repo, "nas", fresh) == {:error, :invalid_entry}
          end)

        assert log =~ "can't hold (extra)"
        refute log =~ "secret"
      end

      assert {:ok, row} = Provision.directory_user(Repo, "nas", attrs)

      for bad <- ["a\0b", <<0xFF>>] do
        capture_log(fn ->
          assert Provision.directory_user(Repo, "nas", %{attrs | extra: %{"dn" => bad}}) ==
                   {:error, :invalid_entry}
        end)
      end

      assert Repo.get!(UserRecord, row.id).extra == %{"dn" => "uid=ann"}
    end
  end

  describe "a display name" do
    @tag verifies: "display-name-rule"
    test "past 255 bytes, or holding a control character, is an error on the field (#68)" do
      for name <- [String.duplicate("n", 256), "a\nb", "a\0b", <<0xFF>>] do
        assert {:error, changeset} = create(%{display_name: name})
        assert [display_name: {message, _}] = changeset.errors, inspect(name)
        assert message == "must be at most 255 bytes, with no control characters"
      end

      name = String.duplicate("n", 255)
      assert {:ok, %UserRecord{display_name: ^name}} = create(%{display_name: name})
    end

    @tag verifies: ["display-name-directory", "auth-user-record"]
    test "a directory's is fitted, cut on a character boundary, and never refuses (#68)" do
      attrs = %{username: "yan", roles: ["viewer"], display_name: String.duplicate("é", 150)}

      assert {:ok, row} = Provision.directory_user(Repo, "nas", attrs)
      assert byte_size(row.display_name) == 254
      assert row.display_name == String.duplicate("é", 127)

      # At a later sign-in too, and control characters are dropped.
      assert {:ok, row} =
               Provision.directory_user(Repo, "nas", %{
                 attrs
                 | display_name: "Yan\n\0 Y" <> String.duplicate("n", 300)
               })

      assert String.starts_with?(row.display_name, "Yan Y")
      assert byte_size(row.display_name) == 255

      # Bytes that aren't text hold no name: the row keeps its own.
      kept = row.display_name

      assert {:ok, %{display_name: ^kept}} =
               Provision.directory_user(Repo, "nas", %{attrs | display_name: <<0xFF, 0xFE>>})

      assert UserRecord.fit_display_name(nil) == nil
      assert UserRecord.fit_display_name("\n\0") == nil
      assert UserRecord.fit_display_name(42) == nil
    end
  end

  @tag verifies: "auth-provision"
  test "a later sign-in with a role the rule refuses is :invalid_entry, the row as it was (#68)" do
    attrs = %{username: "zed", roles: ["viewer"], display_name: "Zed"}
    assert {:ok, row} = Provision.directory_user(Repo, "custom", attrs)

    log =
      capture_log(fn ->
        assert Provision.directory_user(Repo, "custom", %{attrs | roles: ["admin secret "]}) ==
                 {:error, :invalid_entry}
      end)

    assert log =~ "the directory custom gave an entry the users table can't hold (roles)"
    refute log =~ "admin secret"
    assert Repo.get(UserRecord, row.id).roles == ["viewer"]
  end
end
