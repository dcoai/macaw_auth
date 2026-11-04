defmodule Macaw.Auth.Native.SessionsTest do
  use Macaw.Auth.DataCase, async: false
  use ExUnitProperties

  import Ecto.Query, only: [where: 2]

  alias Macaw.Auth
  alias Macaw.Auth.Native
  alias Macaw.Auth.Native.{SessionRecord, UserRecord}
  alias Macaw.Auth.Session

  @t0 ~U[2026-10-01 12:00:00.000000Z]
  @idle 14 * 86_400

  setup do
    previous = Application.get_env(:macaw_auth, :backend)
    Application.put_env(:macaw_auth, :backend, Native)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:macaw_auth, :backend, previous),
        else: Application.delete_env(:macaw_auth, :backend)
    end)

    :ok
  end

  defp user!(attrs \\ %{}) do
    n = System.unique_integer([:positive])
    "user#{n}" |> local_user!("correct horse #{n}", attrs) |> Native.to_user()
  end

  defp at(seconds), do: DateTime.add(@t0, seconds, :second)

  defp row(session), do: Repo.get!(SessionRecord, session.id)

  # A revocation racing the code under test: `revoke` runs once, right after
  # the first query on `table`, between the code's look-up and its write.
  defp after_first_query(table, revoke) do
    id = make_ref()

    :telemetry.attach(
      id,
      [:macaw, :auth, :test, :repo, :query],
      fn _event, _measurements, %{source: source}, _config ->
        if source == table do
          :telemetry.detach(id)
          revoke.()
        end
      end,
      nil
    )

    on_exit(fn -> :telemetry.detach(id) end)
  end

  defp delete_row(session),
    do: Repo.delete_all(where(SessionRecord, id: ^session.id))

  defp all_values do
    for table <- ["macaw_auth_sessions", "macaw_auth_users"],
        value <- List.flatten(Repo.query!("SELECT * FROM #{table}").rows),
        is_binary(value),
        do: value
  end

  describe "the token" do
    @tag verifies: "sessions-no-token-property"
    property "no form of a token is ever written, in any column of any row" do
      check all(n <- integer(1..6), max_runs: 15) do
        user = user!()

        tokens =
          for i <- 1..n do
            {:ok, token, _} =
              Native.create_session(user,
                remote_ip: "198.51.100.#{i}",
                user_agent: "agent #{i}",
                now: at(i)
              )

            token
          end

        values = all_values()

        for token <- tokens do
          assert byte_size(token) == 32

          forms = [
            token,
            Base.encode64(token),
            Base.url_encode64(token, padding: false),
            Base.encode16(token, case: :lower),
            Base.encode16(token)
          ]

          for value <- values, form <- forms do
            refute :binary.match(value, form) != :nomatch, "a token was written"
          end

          hash = :crypto.hash(:sha256, token)
          assert Repo.aggregate(where(SessionRecord, token_hash: ^hash), :count) == 1
          # The raw read sees the stored hash itself, so it reads what is there.
          assert hash in values
        end
      end
    end

    @tag verifies: "sessions-record-client"
    test "a session records the client, the user agent truncated to 255" do
      user = user!()

      {:ok, token, session} =
        Native.create_session(user,
          remote_ip: {203, 0, 113, 9},
          user_agent: String.duplicate("a", 400),
          now: @t0
        )

      assert %Session{remote_ip: "203.0.113.9", created_at: @t0, last_used_at: @t0} = session
      assert String.length(session.user_agent) == 255
      assert {:ok, _, %Session{user_agent: agent}} = Native.fetch_session(token, now: @t0)
      assert String.length(agent) == 255
    end

    @tag verifies: "sessions-invalid"
    test "a garbage token and an id that is no session are invalid" do
      assert Native.fetch_session(:crypto.strong_rand_bytes(32), []) == {:error, :invalid}
      assert Native.fetch_session_by_id("not-a-uuid", []) == {:error, :invalid}
      assert Native.fetch_session_by_id(Ecto.UUID.generate(), []) == {:error, :invalid}
      assert Native.fetch_session_by_id(nil, []) == {:error, :invalid}
    end

    @tag verifies: "sessions-create-deleted-user"
    test "a user deleted since signing in gets no session" do
      ref = :telemetry_test.attach_event_handlers(self(), [[:macaw_auth, :native, :session]])
      user = user!()
      Repo.delete_all(where(Native.UserRecord, id: ^user.id))

      assert Native.create_session(user, now: @t0) == {:error, :invalid}
      assert Native.create_session(%{user | id: "junk"}, now: @t0) == {:error, :invalid}
      assert Repo.aggregate(SessionRecord, :count) == 0
      refute_received {[:macaw_auth, :native, :session], ^ref, _, _}
    end
  end

  describe "a user's own password change (#31)" do
    @tag verifies: "sessions-change-password"
    test "keeps the session changing it, revokes every other, clears must_change_password" do
      user = user!(%{must_change_password: true})
      {:ok, mine, here} = Native.create_session(user, now: @t0)
      {:ok, theirs, _} = Native.create_session(user, now: @t0)
      :ok = Auth.subscribe(user.id)

      assert Auth.change_password(user.id, "a new password", except: here.id, current: :owed) ==
               :ok

      assert {:ok, %{must_change_password: false}, %{id: id}} =
               Native.fetch_session(mine, now: @t0)

      assert id == here.id
      assert Native.fetch_session(theirs, now: @t0) == {:error, :invalid}
      assert_received {:sessions_revoked, [_]}

      assert {:ok, _} =
               Native.authenticate(%{username: user.username, password: "a new password"})

      assert {:error, :invalid_credentials} =
               Native.authenticate(%{username: user.username, password: "correct horse"})

      # Without :except, every session goes, as set_password's do.
      assert Native.change_password(user.id, "another one",
               announce: false,
               current: "a new password"
             ) == :ok

      assert Native.fetch_session(mine, now: @t0) == {:error, :invalid}
    end

    @tag verifies: "change-password-current"
    test "a voluntary change proves the current password, behind the sign-in's throttle (#60)" do
      user =
        "proving#{System.unique_integer([:positive])}"
        |> local_user!("correct horse")
        |> Native.to_user()

      {:ok, mine, here} = Native.create_session(user, now: @t0)
      {:ok, theirs, _} = Native.create_session(user, now: @t0)
      hash = fn -> Repo.get!(UserRecord, user.id).hashed_password end
      was = hash.()
      at = [now: @t0, remote_ip: "192.0.2.10", except: here.id, announce: false]
      key = Macaw.Auth.Native.Throttle.user_key(user.username)
      failures = fn -> Repo.get_by(Macaw.Auth.Native.ThrottleRecord, subject: elem(key, 1)) end

      # None, a wrong one, and :owed of a user owing nothing: refused, nothing changed.
      for proof <- [[], [current: "wrong"], [current: :owed], [current: nil], [current: 42]] do
        assert Native.change_password(user.id, "new password", proof ++ at) ==
                 {:error, :invalid_credentials},
               inspect(proof)
      end

      assert hash.() == was
      assert {:ok, _, _} = Native.fetch_session(theirs, now: @t0)
      assert failures.().failures == 5

      # The sixth wrong one, and then even the right one: held back, as a sign-in is.
      assert Native.change_password(user.id, "new password", [current: "wrong"] ++ at) ==
               {:error, :throttled}

      assert Native.change_password(user.id, "new password", [current: "correct horse"] ++ at) ==
               {:error, :throttled}

      assert Native.authenticate(%{username: user.username, password: "correct horse"},
               now: @t0,
               remote_ip: "192.0.2.10"
             ) == {:error, :throttled}

      assert hash.() == was

      # After the wait, the right one changes it, resets the count, and ends the others.
      later = DateTime.add(@t0, 3600)
      at = Keyword.put(at, :now, later)

      assert Native.change_password(user.id, "new password", [current: "correct horse"] ++ at) ==
               :ok

      assert failures.() == nil or failures.().failures == 0
      assert {:ok, _, _} = Native.fetch_session(mine, now: later)
      assert Native.fetch_session(theirs, now: later) == {:error, :invalid}
      refute hash.() == was

      # A user owing it needs no proof but that, the password just typed.
      owing = user!(%{must_change_password: true})
      assert Native.change_password(owing.id, "new password", current: :owed) == :ok

      assert Native.change_password(owing.id, "again", current: :owed) ==
               {:error, :invalid_credentials}
    end

    @tag verifies: "session-user-agent-any-bytes"
    property "a user agent of any bytes starts a session, stored as text (#91)" do
      user = user!()

      check all(
              agent <-
                one_of([
                  binary(),
                  string(:printable),
                  constant("a\0b"),
                  constant(<<0xFF, 0xFE>>),
                  constant(String.duplicate("é", 300))
                ]),
              max_runs: 40
            ) do
        assert {:ok, _token, session} = Native.create_session(user, user_agent: agent, now: @t0)
        stored = Repo.get!(SessionRecord, session.id).user_agent
        assert stored == nil or (String.valid?(stored) and String.length(stored) <= 255)
        refute stored != nil and String.contains?(stored, <<0>>)
      end
    end

    @tag verifies: "sessions-change-password-refused"
    test "a refusal is a value, the password and sessions untouched" do
      user = user!()
      {:ok, token, _} = Native.create_session(user, now: @t0)
      hash = Repo.get!(UserRecord, user.id).hashed_password

      for {password, reason} <- [{"", :no_password}, {nil, :no_password}, {"a\0b", :password_nul}] do
        assert Native.change_password(user.id, password,
                 announce: false,
                 current: "correct horse"
               ) ==
                 {:error, reason}
      end

      for id <- [Ecto.UUID.generate(), "junk", nil] do
        assert Native.change_password(id, "new", announce: false) == {:error, :not_found}
      end

      erin = Repo.insert!(%UserRecord{username: "erin", source: "nas"})
      assert Native.change_password(erin.id, "new", announce: false) == {:error, :not_local}

      assert Repo.get!(UserRecord, user.id).hashed_password == hash
      assert {:ok, _, _} = Native.fetch_session(token, now: @t0)
    end
  end

  describe "idle expiry and touch, with an injected clock" do
    @tag verifies: "sessions-idle"
    test "a session idle longer than session_idle_days expires and is deleted" do
      ref = :telemetry_test.attach_event_handlers(self(), [[:macaw_auth, :native, :session]])
      user = user!()
      {:ok, token, session} = Native.create_session(user, now: @t0)

      assert {:ok, _, _} = Native.fetch_session(token, touch: false, now: at(@idle))
      assert Native.fetch_session(token, touch: false, now: at(@idle + 1)) == {:error, :expired}
      assert Repo.get(SessionRecord, session.id) == nil
      assert Native.fetch_session(token, now: at(@idle + 1)) == {:error, :invalid}

      uid = user.id

      assert_received {[:macaw_auth, :native, :session], ^ref, _,
                       %{event: :expired, reason: :idle, user_id: ^uid}}
    end

    @tag verifies: "sessions-idle-configured"
    test "the idle period is configured" do
      configure!(session_idle_days: 1)
      {:ok, token, _} = Native.create_session(user!(), now: @t0)
      assert {:ok, _, _} = Native.fetch_session(token, now: at(86_400))
      assert Native.fetch_session(token, now: at(86_401)) == {:error, :expired}
    end

    @tag verifies: "sessions-max-age"
    test "session_max_days ends a session counted from its sign-in, however often it is used (#31)" do
      ref = :telemetry_test.attach_event_handlers(self(), [[:macaw_auth, :native, :session]])
      configure!(session_idle_days: 2, session_max_days: 3)
      user = user!()
      {:ok, token, session} = Native.create_session(user, now: @t0)
      assert session.expires_at == at(3 * 86_400)

      # Used every day, so never idle: still valid to the second of its bound.
      for day <- 1..3 do
        assert {:ok, _, %Session{expires_at: ends}} =
                 Native.fetch_session(token, touch: true, now: at(day * 86_400))

        assert ends == at(3 * 86_400)
      end

      assert Native.fetch_session(token, touch: true, now: at(3 * 86_400 + 1)) ==
               {:error, :expired}

      assert Repo.get(SessionRecord, session.id) == nil
      uid = user.id

      assert_received {[:macaw_auth, :native, :session], ^ref, _,
                       %{event: :expired, reason: :max_age, user_id: ^uid}}

      # Unset, the default: no bound, only idleness ends a session.
      configure!()
      {:ok, token, session} = Native.create_session(user, now: @t0)
      assert session.expires_at == nil
      assert {:ok, _, %Session{expires_at: nil}} = Native.fetch_session(token, now: at(@idle))
    end

    @tag verifies: "sessions-max-age-config"
    test "session_max_days is nil or 1..3650 days" do
      assert {:ok, %{session_max_days: nil}} = Macaw.Auth.Native.Config.parse(repo: Repo)

      assert {:ok, %{session_max_days: 30}} =
               Macaw.Auth.Native.Config.parse(repo: Repo, session_max_days: 30)

      for bad <- [0, 3651, "30", 1.5] do
        assert Macaw.Auth.Native.Config.parse(repo: Repo, session_max_days: bad) ==
                 {:error,
                  "session_max_days: must be nil or an integer in 1..3650, got #{inspect(bad)}"}
      end
    end

    @tag verifies: "sessions-idle-seconds"
    test "the backend reports its idle limit in seconds" do
      assert Native.session_idle_seconds([]) == @idle
      assert Auth.session_idle_seconds() == @idle
      configure!(session_idle_days: 1)
      assert Native.session_idle_seconds([]) == 86_400
      assert Auth.session_idle_seconds() == 86_400
    end

    @tag verifies: "sessions-touch-hourly"
    test "touch: true writes last_used_at at most hourly, and so extends the session" do
      {:ok, token, session} = Native.create_session(user!(), now: @t0)

      assert {:ok, _, %{last_used_at: @t0}} =
               Native.fetch_session(token, touch: true, now: at(3_599))

      assert row(session).last_used_at == @t0

      later = at(3_600)

      assert {:ok, _, %{last_used_at: ^later}} =
               Native.fetch_session(token, touch: true, now: later)

      assert row(session).last_used_at == later

      assert {:ok, _, %{last_used_at: ^later}} =
               Native.fetch_session(token, touch: true, now: at(3_600 + 60))

      # Idle from the touch, not from creation.
      assert {:ok, _, _} = Native.fetch_session(token, touch: false, now: at(3_600 + @idle))

      assert Native.fetch_session(token, touch: false, now: at(3_600 + @idle + 1)) ==
               {:error, :expired}
    end

    @tag verifies: "sessions-no-touch"
    test "touch: false never extends, by token or by id, and no :touch is touch: false" do
      {:ok, token, session} = Native.create_session(user!(), now: @t0)

      for hours <- [2, 30, 24 * 13] do
        assert {:ok, _, _} = Native.fetch_session(token, touch: false, now: at(hours * 3_600))

        assert {:ok, _, _} =
                 Native.fetch_session_by_id(session.id, touch: false, now: at(hours * 3_600))
      end

      assert row(session).last_used_at == @t0
      assert Native.fetch_session_by_id(session.id, now: at(@idle + 1)) == {:error, :expired}

      # No :touch option at all, by token or by id, at two hours: no write either.
      {:ok, token, session} = Native.create_session(user!(), now: @t0)
      assert {:ok, _, _} = Native.fetch_session(token, now: at(7_200))
      assert {:ok, _, _} = Native.fetch_session_by_id(session.id, now: at(7_200))
      assert row(session).last_used_at == @t0
    end

    @tag verifies: "sessions-touch-revoked"
    test "a touch racing a revocation is :invalid, never a crash" do
      {:ok, token, session} = Native.create_session(user!(), now: @t0)
      # The session is read, then its user: the revocation lands between
      # the look-up and the touch's write.
      after_first_query("macaw_auth_users", fn -> delete_row(session) end)

      assert Native.fetch_session(token, touch: true, now: at(3_600)) == {:error, :invalid}
      assert Repo.get(SessionRecord, session.id) == nil
    end
  end

  describe "a disabled user" do
    @tag verifies: "sessions-disabled"
    test "has their session deleted and refused" do
      ref = :telemetry_test.attach_event_handlers(self(), [[:macaw_auth, :native, :session]])
      user = user!()
      {:ok, token, session} = Native.create_session(user, now: @t0)

      Native.UserRecord
      |> Repo.get!(user.id)
      |> Ecto.Changeset.change(disabled_at: @t0)
      |> Repo.update!()

      assert Native.fetch_session(token, now: @t0) == {:error, :disabled}
      assert Repo.get(SessionRecord, session.id) == nil
      assert Native.fetch_session(token, now: @t0) == {:error, :invalid}

      uid = user.id

      assert_received {[:macaw_auth, :native, :session], ^ref, %{count: 1},
                       %{event: :revoked, reason: :disabled, user_id: ^uid}}
    end
  end

  describe "listing" do
    @tag verifies: "sessions-list"
    test "newest first, by created at and then id when timestamps tie" do
      user = user!()
      {:ok, _, old} = Native.create_session(user, now: at(0))
      tied = for _ <- 1..3, do: elem(Native.create_session(user, now: at(10)), 2)
      {:ok, _, new} = Native.create_session(user, now: at(20))
      {:ok, _, _other} = Native.create_session(user!(), now: at(30))

      ids = Enum.map(Native.list_sessions(user.id, []), & &1.id)
      tied_ids = tied |> Enum.map(& &1.id) |> Enum.sort(:desc)
      assert ids == [new.id] ++ tied_ids ++ [old.id]
    end

    @tag verifies: "sessions-list-junk"
    test "an id that is no user lists nothing" do
      assert Native.list_sessions("nope", []) == []
      assert Native.list_sessions(Ecto.UUID.generate(), []) == []
    end
  end

  describe "revocation" do
    @tag verifies: "sessions-revoke"
    test "one session, or a user's but one; only deleting, no push" do
      user = user!()
      {:ok, _, a} = Native.create_session(user, [])
      {:ok, _, b} = Native.create_session(user, [])
      {:ok, _, c} = Native.create_session(user, [])
      :ok = Auth.subscribe(user.id)

      assert Native.revoke_sessions(a.id, []) == {user.id, [a.id]}
      assert Native.revoke_sessions(a.id, []) == {nil, []}

      assert {uid, [id]} = Native.revoke_sessions({:user, user.id}, except: c.id)
      assert {uid, id} == {user.id, b.id}
      assert Enum.map(Native.list_sessions(user.id, []), & &1.id) == [c.id]
      assert Native.revoke_sessions({:user, user.id}, except: "not-an-id") == {user.id, [c.id]}
      assert Native.revoke_sessions({:user, user.id}, []) == {user.id, []}

      refute_received {:sessions_revoked, _}
    end

    @tag verifies: "sessions-revoke-junk"
    test "an id that is nothing revokes nothing" do
      assert Native.revoke_sessions("junk", []) == {nil, []}
      assert Native.revoke_sessions({:user, "junk"}, []) == {"junk", []}
    end

    @tag verifies: "sessions-revoke-all"
    test "an administrator's change revokes every session and tells the pages, unless told not to" do
      configure!(sealing_key: :crypto.strong_rand_bytes(32))
      record = local_user!("rhea", "correct horse battery")
      user = Native.to_user(record)
      :ok = Auth.subscribe(user.id)

      {:ok, token, _} = Native.create_session(user, [])
      assert {:ok, _} = Native.set_password("rhea", "a new password")
      assert Native.fetch_session(token, []) == {:error, :invalid}
      assert_receive {:sessions_revoked, [_]}

      {:ok, token, _} = Native.create_session(user, [])
      assert Native.admin_reset(user) == :ok
      assert Native.fetch_session(token, []) == {:error, :invalid}
      assert_receive {:sessions_revoked, [_]}

      {:ok, token, _} = Native.create_session(user, [])
      assert {:ok, _} = Native.set_password("rhea", "another password", announce: false)
      assert Native.fetch_session(token, []) == {:error, :invalid}

      {:ok, token, _} = Native.create_session(user, [])
      assert Native.admin_reset(user, announce: false) == :ok
      assert Native.fetch_session(token, []) == {:error, :invalid}
      refute_receive {:sessions_revoked, _}, 50
    end
  end

  describe "revocation reaches an open page, through the facade" do
    defp open_page(user_id) do
      test = self()

      pid =
        spawn_link(fn ->
          :ok = Auth.subscribe(user_id)
          send(test, :subscribed)

          receive do
            message -> send(test, {:page, message})
          end
        end)

      assert_receive :subscribed
      pid
    end

    @tag verifies: "sessions-revoke-pages"
    test "with the local Registry, and then with Phoenix.PubSub" do
      user = user!()
      {:ok, token, session} = Native.create_session(user, [])
      open_page(user.id)

      :ok = Auth.revoke(session.id)

      assert_receive {:page, {:sessions_revoked, [id]}}
      assert id == session.id
      assert Auth.fetch(token) == {:error, :invalid}

      # The same, over the host's PubSub: all but the kept session.
      start_supervised!({Phoenix.PubSub, name: Macaw.Auth.Test.PubSub})
      Application.put_env(:macaw_auth, :pubsub, Macaw.Auth.Test.PubSub)
      on_exit(fn -> Application.delete_env(:macaw_auth, :pubsub) end)

      {:ok, _, keep} = Native.create_session(user, [])
      {:ok, _, gone} = Native.create_session(user, [])
      open_page(user.id)

      :ok = Auth.revoke({:user, user.id}, except: keep.id)

      assert_receive {:page, {:sessions_revoked, [id]}}
      assert id == gone.id
      assert Enum.map(Native.list_sessions(user.id, []), & &1.id) == [keep.id]
    end

    @tag verifies: "revocation-pubsub"
    test "with Phoenix.PubSub" do
      start_supervised!({Phoenix.PubSub, name: Macaw.Auth.Test.PubSub})
      Application.put_env(:macaw_auth, :pubsub, Macaw.Auth.Test.PubSub)
      on_exit(fn -> Application.delete_env(:macaw_auth, :pubsub) end)

      user = user!()
      {:ok, _, keep} = Native.create_session(user, [])
      {:ok, _, gone} = Native.create_session(user, [])
      open_page(user.id)

      :ok = Auth.revoke({:user, user.id}, except: keep.id)

      assert_receive {:page, {:sessions_revoked, [id]}}
      assert id == gone.id
    end
  end

  describe "steps" do
    @tag verifies: "sessions-steps"
    test "the second factor is marked passed; other steps are kept as names" do
      user = user!(%{must_change_password: true})
      {:ok, token, session} = Native.create_session(user, second_factor_passed: false)
      assert %Session{second_factor_passed: false, completed_steps: []} = session

      :ok = Native.complete_step(session.id, :second_factor, [])
      :ok = Native.complete_step(session.id, :password_change, [])
      :ok = Native.complete_step(session.id, :password_change, [])

      assert {:ok, user,
              %Session{second_factor_passed: true, completed_steps: [:password_change]}} =
               Native.fetch_session(token, [])

      assert row(session).completed_steps == ["password_change"]
      assert Auth.pending_step(user, elem(Native.fetch_session(token, []), 2)) == nil
    end

    @tag verifies: "sessions-steps-unknown-name"
    test "a stored name that is no step is dropped, never made an atom" do
      {:ok, token, session} = Native.create_session(user!(), [])

      session
      |> row()
      |> Ecto.Changeset.change(completed_steps: ["password_change", "no_such_step_xyz"])
      |> Repo.update!()

      assert {:ok, _, %Session{completed_steps: [:password_change]}} =
               Native.fetch_session(token, [])

      assert_raise ArgumentError, fn -> String.to_existing_atom("no_such_step_xyz") end
    end

    @tag verifies: "sessions-steps-gone"
    test "completing a step of a session that doesn't exist is :invalid" do
      for step <- Auth.steps(), id <- [Ecto.UUID.generate(), "junk"] do
        assert Native.complete_step(id, step, []) == {:error, :invalid}
      end
    end

    @tag verifies: "sessions-steps-revoked"
    test "a password change racing a revocation is :invalid, and the session stays gone" do
      {:ok, _token, session} = Native.create_session(user!(), [])
      # Revoked between the step's read of the row and its write.
      after_first_query("macaw_auth_sessions", fn -> delete_row(session) end)

      assert Native.complete_step(session.id, :password_change, []) == {:error, :invalid}
      assert Repo.get(SessionRecord, session.id) == nil
    end
  end

  describe "telemetry" do
    @tag verifies: "sessions-telemetry"
    test "creating emits :created with exactly the event, reason and user; a revocation its reason" do
      ref = :telemetry_test.attach_event_handlers(self(), [[:macaw_auth, :native, :session]])
      user = user!()
      uid = user.id
      {:ok, _token, _} = Native.create_session(user, now: @t0)

      assert_received {[:macaw_auth, :native, :session], ^ref, %{count: 1}, meta}
      assert meta == %{event: :created, reason: nil, user_id: uid}

      {:ok, _token, _} = Native.create_session(user, now: @t0)
      :ok = Auth.revoke({:user, user.id}, reason: :password_changed)

      assert_received {[:macaw_auth, :native, :session], ^ref, %{count: 2},
                       %{event: :revoked, reason: :password_changed, user_id: ^uid}}
    end
  end

  # Each section's own text, beside the hints inside it.
  describe "the sections of spec 09" do
    alias Macaw.Auth.Native.Sessions

    # A time with millisecond precision, as a host's clock may give it.
    @ms ~U[2026-10-01 12:00:00.123Z]

    defp events(ref, acc \\ []) do
      receive do
        {[:macaw_auth, :native, :session], ^ref, measurements, meta} ->
          events(ref, [{measurements, meta} | acc])
      after
        0 -> Enum.reverse(acc)
      end
    end

    @tag verifies: "auth-sessions"
    test "the session callbacks are Sessions' functions, and each honors :now at microsecond precision" do
      user = user!()
      at_us = %{@ms | microsecond: {123_000, 6}}

      {:ok, token, session} = Sessions.create(user, now: @ms)
      assert session.created_at == at_us and session.last_used_at == at_us
      assert row(session).inserted_at == at_us

      # The backend's callbacks are these functions.
      assert Native.fetch_session(token, now: @ms) == Sessions.fetch(token, now: @ms)
      assert Native.list_sessions(user.id, []) == Sessions.list(user.id, [])

      later = DateTime.add(@ms, 3_600, :second)
      later_us = %{later | microsecond: {123_000, 6}}
      assert {:ok, _, %{last_used_at: ^later_us}} = Sessions.fetch(token, touch: true, now: later)

      assert {:ok, _, %{last_used_at: ^later_us}} =
               Sessions.fetch_by_id(session.id, now: later)

      # The touch already wrote updated_at at `later`: the step at the same
      # `later` keeps it, never the system clock.
      :ok = Sessions.complete_step(session.id, :password_change, now: later)
      assert row(session).updated_at == later_us

      # :now decides expiry, by token and by id.
      past = DateTime.add(later, @idle + 1, :second)
      assert Sessions.fetch_by_id(session.id, now: past) == {:error, :expired}
      assert Sessions.revoke(session.id, []) == {nil, []}
    end

    @tag verifies: "auth-sessions-token"
    test "the row: the token's SHA-256 alone, unique, and the client, defaults and times" do
      user = user!()
      {:ok, token, session} = Sessions.create(user, remote_ip: "198.51.100.4", now: @t0)
      stored = row(session)

      assert Sessions.hash(token) == :crypto.hash(:sha256, token)
      assert stored.token_hash == Sessions.hash(token)

      assert %SessionRecord{
               user_id: uid,
               remote_ip: "198.51.100.4",
               user_agent: nil,
               second_factor_passed: true,
               completed_steps: [],
               last_used_at: @t0,
               inserted_at: @t0,
               updated_at: @t0
             } = stored

      assert uid == user.id
      assert Sessions.to_session(stored) == session
      assert Sessions.to_session(stored).created_at == stored.inserted_at

      {:ok, _, owing} = Sessions.create(user, second_factor_passed: false, now: @t0)
      assert row(owing).second_factor_passed == false

      # token_hash is unique.
      assert_raise Ecto.ConstraintError, fn ->
        Repo.insert!(%SessionRecord{
          user_id: user.id,
          token_hash: stored.token_hash,
          last_used_at: @t0
        })
      end

      # Deleting the user deletes their sessions.
      Repo.delete_all(where(Native.UserRecord, id: ^user.id))
      assert Repo.aggregate(SessionRecord, :count) == 0
    end

    @tag verifies: "auth-sessions-fetch"
    test "a look-up reports the user as now, a disabled one before an idle one, and a raced delete does nothing" do
      ref = :telemetry_test.attach_event_handlers(self(), [[:macaw_auth, :native, :session]])
      record = local_user!("sid", "correct horse battery")
      user = Native.to_user(record)
      {:ok, token, session} = Sessions.create(user, now: @t0)

      # The user as they are now: their roles changed since signing in.
      {:ok, _} = Native.set_roles("sid", ["editor"])
      assert {:ok, %{roles: ["editor"]}, _} = Sessions.fetch(token, now: @t0)
      assert {:ok, %{roles: ["editor"]}, _} = Sessions.fetch_by_id(session.id, now: @t0)

      # Disabled and idle too long: the disabled user's refusal comes first.
      Native.UserRecord
      |> Repo.get!(user.id)
      |> Ecto.Changeset.change(disabled_at: @t0)
      |> Repo.update!()

      {:ok, token2, raced} = Sessions.create(user, now: @t0)
      _ = events(ref)

      assert Sessions.fetch_by_id(session.id, now: at(@idle + 1)) == {:error, :disabled}
      assert [{%{count: 1}, %{event: :revoked, reason: :disabled}}] = events(ref)

      # A revocation racing the look-up: the delete finds nothing, and does nothing.
      after_first_query("macaw_auth_users", fn -> delete_row(raced) end)
      assert Sessions.fetch(token2, now: @t0) == {:error, :disabled}
      assert events(ref) == []
      assert Sessions.fetch(token2, now: @t0) == {:error, :invalid}
    end

    @tag verifies: "auth-sessions-touch"
    test "idle expiry slides with each touch, which writes last_used_at and updated_at by the row's update" do
      {:ok, token, session} = Sessions.create(user!(), now: @t0)

      # Touched every thirteen days, it lives on past forty.
      for day <- [13, 26, 39] do
        assert {:ok, _, _} = Sessions.fetch(token, touch: true, now: at(day * 86_400))
        assert %{last_used_at: t, updated_at: t} = row(session)
        assert t == at(day * 86_400)
      end

      assert {:ok, _, _} = Sessions.fetch(token, now: at(39 * 86_400 + @idle))
      assert Sessions.fetch(token, now: at(39 * 86_400 + @idle + 1)) == {:error, :expired}
      assert Repo.get(SessionRecord, session.id) == nil
    end

    @tag verifies: "auth-sessions-disabled"
    test "a disabled user's session is refused at the next look-up, and no open page is told" do
      user = user!()
      {:ok, token, _} = Sessions.create(user, now: @t0)
      {:ok, _, by_id} = Sessions.create(user, now: @t0)
      :ok = Auth.subscribe(user.id)

      Native.UserRecord
      |> Repo.get!(user.id)
      |> Ecto.Changeset.change(disabled_at: @t0)
      |> Repo.update!()

      assert Sessions.fetch(token, now: @t0) == {:error, :disabled}
      assert Sessions.fetch_by_id(by_id.id, now: @t0) == {:error, :disabled}
      assert Sessions.list(user.id, []) == []
      refute_receive {:sessions_revoked, _}, 50
    end

    @tag verifies: "auth-sessions-revoke"
    test "list gives the contract's sessions; revoke_all deletes with its reason and answers :ok" do
      ref = :telemetry_test.attach_event_handlers(self(), [[:macaw_auth, :native, :session]])
      user = user!()
      uid = user.id
      {:ok, _, a} = Sessions.create(user, now: at(0))
      {:ok, _, b} = Sessions.create(user, now: at(1))
      assert Sessions.list(user.id, []) == [b, a]
      _ = events(ref)

      assert Sessions.revoke_all(user.id, :password_changed, announce: false) == :ok

      assert [{%{count: 2}, %{event: :revoked, reason: :password_changed, user_id: ^uid}}] =
               events(ref)

      assert Sessions.list(user.id, []) == []
      # Nothing left: :ok, and no event.
      assert Sessions.revoke_all(user.id, :password_changed, announce: false) == :ok
      assert events(ref) == []
    end

    @tag verifies: "auth-sessions-steps"
    test "the second-factor step passes it; a completed step is :ok without a write; names are stored as text" do
      user = user!()
      {:ok, _, session} = Sessions.create(user, second_factor_passed: false, now: @t0)
      :ok = Sessions.complete_step(session.id, :second_factor, now: at(1))
      assert %{second_factor_passed: true, updated_at: updated} = row(session)
      assert updated == at(1)

      :ok = Sessions.complete_step(session.id, :password_change, now: at(2))
      assert Sessions.complete_step(session.id, :password_change, now: at(3)) == :ok
      assert row(session).updated_at == at(2)

      # JSON text on SQLite, as the column type stores an array of strings there; an array on
      # Postgres.
      %{rows: [[raw]]} =
        Repo.query!(
          Database.sql("SELECT completed_steps FROM macaw_auth_sessions WHERE id = ?"),
          [Database.id(session.id)]
        )

      assert Database.array(raw) == ["password_change"]
    end

    @tag verifies: "auth-sessions-telemetry"
    test "every event has exactly event, reason and user_id, and none carries the token or its hash" do
      ref = :telemetry_test.attach_event_handlers(self(), [[:macaw_auth, :native, :session]])
      user = user!()
      {:ok, idle, _} = Sessions.create(user, now: @t0)
      {:ok, token, _} = Sessions.create(user, now: @t0)
      {:error, :expired} = Sessions.fetch(idle, now: at(@idle + 1))
      :ok = Auth.revoke({:user, user.id}, reason: :signed_out)

      seen = events(ref)

      assert Enum.map(seen, fn {_, meta} -> {meta.event, meta.reason} end) ==
               [{:created, nil}, {:created, nil}, {:expired, :idle}, {:revoked, :signed_out}]

      for {measurements, meta} <- seen, token <- [idle, token] do
        assert Map.keys(meta) |> Enum.sort() == [:event, :reason, :user_id]
        assert Map.keys(measurements) == [:count]
        text = inspect({measurements, meta}, limit: :infinity)

        for form <- [token, Sessions.hash(token), Base.encode64(token), Base.encode16(token)],
            do: refute(text =~ inspect(form) or text =~ form)
      end
    end
  end
end
