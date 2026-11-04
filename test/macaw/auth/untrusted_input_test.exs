defmodule Macaw.Auth.UntrustedInputTest do
  @moduledoc """
  The readers of untrusted input answer values (#21, #55): over generated
  malformed input, each answers `{:ok, _}`, `{:error, _}` or `:ok` and never
  raises. Sign-in credentials, session tokens and ids, second-factor codes and
  a request's Plug session and cookies are what a viewer controls; a
  configuration and a directory source's map, what a host's settings hold; a
  username, what a directory's filter and DN are built from.
  """

  use Macaw.Auth.DataCase, async: false
  use ExUnitProperties

  import Plug.Test
  import Ecto.Query, only: [where: 2]

  alias Macaw.Auth
  alias Macaw.Auth.Native
  alias Macaw.Auth.Native.{Config, Sessions}
  alias Macaw.Auth.Native.Source.Ldap
  alias Macaw.Auth.Native.Source.Ldap.{Escape, Filter}
  alias Macaw.Auth.Plug, as: AuthPlug

  @secret_key_base String.duplicate("k", 64)

  setup do
    previous = Application.get_env(:macaw_auth, :backend)
    Application.put_env(:macaw_auth, :backend, Native)
    configure!(sealing_key: :crypto.strong_rand_bytes(32))

    on_exit(fn ->
      if previous,
        do: Application.put_env(:macaw_auth, :backend, previous),
        else: Application.delete_env(:macaw_auth, :backend)
    end)

    :ok
  end

  # Any term a request, a document or a setting could carry: text (invalid UTF-8
  # included), numbers, atoms, and their nesting.
  defp junk do
    leaf =
      one_of([
        constant(nil),
        boolean(),
        integer(),
        float(),
        binary(),
        string(:printable),
        member_of(["", " ", "admin", "\0", <<255, 254>>, "*)(uid=*", "uid=x,dc=y", "123456"]),
        member_of([:admin, :ldap, :password, :sign_in, :username])
      ])

    tree(leaf, fn child ->
      one_of([
        list_of(child, max_length: 3),
        map_of(one_of([child, member_of([:username, :password, :type, :name])]), child,
          max_length: 3
        ),
        tuple({child, child})
      ])
    end)
  end

  defp answered?(:ok), do: true
  defp answered?({:ok, _}), do: true
  defp answered?({:ok, _, _}), do: true
  defp answered?({:error, _}), do: true
  defp answered?(_other), do: false

  @tag verifies: "untrusted-sign-in"
  property "sign-in answers a refusal for any credentials, never a raise" do
    check all(
            credentials <-
              one_of([
                junk(),
                one_of([
                  constant(%{}),
                  fixed_map(%{username: junk()}),
                  fixed_map(%{password: junk()})
                ]),
                fixed_map(%{username: junk(), password: junk()})
              ]),
            max_runs: 150
          ) do
      assert {:error, _} = Native.authenticate(credentials, remote_ip: "192.0.2.10")
      assert {:error, _} = Auth.authenticate(credentials)
    end
  end

  @tag verifies: "untrusted-session"
  property "a session token, an id or a second-factor code of any shape is refused, never a raise" do
    user = "u" |> local_user!("correct horse") |> Native.to_user()
    {:ok, _token, session} = Native.create_session(user, [])

    check all(term <- junk(), max_runs: 150) do
      assert {:error, _} = Auth.fetch(term)
      assert {:error, _} = Auth.fetch_by_id(term)
      if is_binary(term), do: assert({:error, _} = Native.fetch_session(term, []))
      assert {:error, _} = Native.fetch_session_by_id(term, [])
      assert answered?(Auth.verify_second_factor(session.id, term))
      assert answered?(Auth.verify_second_factor(term, "123456"))
      assert {_, _} = Sessions.revoke(term, reason: :test)
    end
  end

  @tag verifies: "untrusted-request"
  property "a request's Plug session and cookies of any shape are signed out, never a raise" do
    check all(id <- junk(), cookie <- one_of([binary(), string(:printable)]), max_runs: 100) do
      conn =
        conn(:get, "/reports")
        |> Map.put(:secret_key_base, @secret_key_base)
        |> put_req_cookie(AuthPlug.remember_cookie(), cookie)
        |> init_test_session(%{AuthPlug.session_key() => id})
        |> AuthPlug.fetch_current_user([])

      assert conn.assigns.current_user == nil
    end
  end

  @tag verifies: "untrusted-config"
  property "a configuration of any shape parses to a value" do
    keys =
      member_of(
        [:repo, :hasher, :sources, :session_idle_days, :session_max_days] ++
          [:totp_issuer, :totp_required, :sealing_key, :nope]
      )

    check all(
            config <-
              one_of([
                list_of(tuple({keys, junk()}), max_length: 4),
                map_of(keys, junk(), max_length: 4)
              ]),
            max_runs: 200
          ) do
      assert answered?(Config.parse([{:repo, Repo} | Enum.to_list(config)], env: %{}))
      assert answered?(Config.parse(config, env: %{}))
    end
  end

  @tag verifies: "untrusted-stored-hash"
  property "a stored password hash of any bytes refuses the sign-in, never a raise (#58)" do
    record = local_user!("hal", "correct horse")
    real = Native.Hasher.Argon2.hash("correct horse")

    check all(
            hash <-
              one_of([
                binary(),
                map(binary(), &("$argon2id$" <> &1)),
                map(binary(), &("$argon2id$v=19$m=256,t=1,p=1$" <> &1)),
                map(binary(), &("$2b$" <> &1)),
                map(binary(), &("$2y$04$" <> &1)),
                # The real hash with one byte changed, or cut short.
                map(integer(1..(byte_size(real) - 1)), fn i ->
                  <<head::binary-size(^i), _, rest::binary>> = real
                  head <> "#" <> rest
                end),
                map(integer(1..(byte_size(real) - 1)), &binary_part(real, 0, &1))
              ]),
            max_runs: 150
          ) do
      # Each run a first attempt: the throttle would refuse the sixth unchecked.
      :ok = Native.Throttle.reset()

      # A varchar on Postgres holds valid text with no NUL, so a table can't have stored
      # other bytes there: the column's text is what any hash reaches the check as.
      hash =
        if Database.postgres?(),
          do: hash |> String.replace_invalid("?") |> String.replace(<<0>>, "?"),
          else: hash

      Repo.update_all(where(Native.UserRecord, id: ^record.id), set: [hashed_password: hash])

      assert {:error, :invalid_credentials} =
               Native.authenticate(%{username: "hal", password: "correct horse"})
    end
  end

  @tag verifies: "config-source-shapes"
  test "a source may be a keyword list; any other non-map is refused by its shape, its secret never printed (#63)" do
    ldap = [
      type: :ldap,
      name: "nas",
      host: "ldap",
      ssl: false,
      allow_plaintext: true,
      search: %{base_dn: "dc=x", bind_dn: "cn=svc", bind_password: "s3cret-bind"}
    ]

    # A keyword list parses as its map does, and string-keyed pairs too.
    assert Config.parse([repo: Repo, sources: [ldap]], env: %{}) ==
             Config.parse([repo: Repo, sources: [Map.new(ldap)]], env: %{})

    pairs = for {k, v} <- ldap, do: {Atom.to_string(k), v}
    assert {:ok, _} = Config.parse([repo: Repo, sources: [pairs]], env: %{})

    for {bad, shape} <- [
          {List.to_tuple(ldap), "a tuple"},
          {[{:type, :ldap}, "s3cret-bind"], "a list"},
          {"s3cret-bind", "a string"},
          {7, "an integer"},
          {:password, "an atom"},
          {[], "a list"}
        ] do
      assert {:error, message} = Config.parse([repo: Repo, sources: [bad]], env: %{})
      assert message == "sources: each source must be a map or a keyword list, got #{shape}"
      refute message =~ "s3cret"
    end

    assert Config.parse([repo: Repo, sources: [ldap ++ [name: "other"]]], env: %{}) ==
             {:error, "sources: a source gives one of its keys twice"}
  end

  @tag verifies: "config-fault-secrets"
  property "no configuration fault holds a source's secret, whatever its shape (#63)" do
    marker = "MARKER-s3cret-#{System.unique_integer([:positive])}"

    # The secret itself, or a value holding it. (A `{:file, path}`'s path is no secret:
    # a fault names it, spec 05 §2, as it names an `{:env, VAR}`'s variable.)
    secret =
      one_of([
        constant(marker),
        constant({:env, "X"}),
        map(junk(), &[&1, marker]),
        map(junk(), &{&1, marker}),
        map(junk(), &%{&1 => marker})
      ])

    keys =
      member_of(~w(type name host port ssl starttls allow_plaintext user_dn_template groups
                   required_group default_role id_attr nope)a)

    check all(
            fields <- map_of(keys, junk(), max_length: 4),
            password <- secret,
            group_password <- secret,
            as <- member_of([:map, :keyword, :tuple, :wrapped]),
            max_runs: 200
          ) do
      source =
        Map.merge(%{type: :ldap, name: "nas"}, fields)
        |> Map.put(:search, %{base_dn: "dc=x", bind_dn: "cn=svc", bind_password: password})
        |> Map.put(:groups, %{base_dn: "cn=g", bind_dn: "cn=svc", bind_password: group_password})

      source =
        case as do
          :map -> source
          :keyword -> Enum.to_list(source)
          :tuple -> source |> Enum.to_list() |> List.to_tuple()
          :wrapped -> [source, marker]
        end

      case Config.parse([repo: Repo, sources: [source]], env: %{}) do
        {:ok, _config} -> :ok
        {:error, message} -> refute message =~ marker
      end
    end
  end

  @tag verifies: "untrusted-ldap"
  property "an LDAP source of any shape parses to a value, and any username builds its filter and DN" do
    keys =
      member_of(
        ~w(type name host port ssl starttls allow_plaintext user_dn_template search groups)a ++
          ~w(required_group role_mapping default_role id_attr username_attr timeout_ms)a
      )

    check all(
            source <- map_of(keys, junk(), max_length: 5),
            username <- one_of([binary(), string(:printable)]),
            max_runs: 200
          ) do
      assert answered?(Ldap.parse(Map.merge(%{type: :ldap, name: "nas"}, source), env: %{}))
      assert {:ok, _filter} = Filter.build("(uid={username})", username)
      assert Escape.dn_unescape(Escape.dn_value(username)) == {:ok, username}
      assert Escape.filter_unescape(Escape.filter_value(username)) == {:ok, username}
      assert answered?(Escape.dn_unescape(username)) or Escape.dn_unescape(username) == :error
    end
  end
end
