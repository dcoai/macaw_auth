defmodule Macaw.Auth.Native.UserCommandsTest do
  use Macaw.Auth.DataCase, async: false

  import ExUnit.CaptureIO

  alias Macaw.Auth.Native
  alias Macaw.Auth.Native.{Config, Release, UserCommands, UserRecord}
  alias Mix.Tasks.MacawAuth.User, as: UserTask

  @opts [password_var: "THE_PASSWORD", announce: false]

  setup do
    configure!(sealing_key: :crypto.strong_rand_bytes(32))
    :ok
  end

  defp run(words, password \\ nil), do: UserCommands.run(words, password, @opts)

  @tag verifies: "users-password-as-name"
  test "the password standing where NAME goes is refused and never repeated, whatever the command (#33)" do
    local_user!("hunter2", "its own pw")

    for words <- [
          ["password", "hunter2"],
          ["add", "hunter2", "--role", "admin"],
          ["disable", "hunter2"],
          ["roles", "hunter2", "--role", "admin"]
        ] do
      assert {:error, message} = run(words, "hunter2")
      assert message =~ "a word on the command line is the password THE_PASSWORD holds"
      refute message =~ "hunter2", inspect(words)
    end

    assert {:error, message} =
             UserCommands.bootstrap(["hunter2", "--role", "admin"], "hunter2", @opts)

    refute message =~ "hunter2"

    # A real name with a different password is the ordinary command.
    assert {:ok, _} = run(["password", "hunter2"], "a different pw")
  end

  @tag verifies: "users-no-user-echo"
  test "only a valid username is repeated in \"no user named\" (#33)" do
    assert run(["disable", "Nobody"]) == {:error, "no user named nobody"}

    for name <- ["s3cr3t pass!", "x;rm -rf", "-oops"] do
      assert run(["disable", name]) ==
               {:error, "no user named that (not a valid username, not repeated)"}
    end

    assert run(["reset-second-factor", "not a name!"]) ==
             {:error, "no user named that (not a valid username, not repeated)"}
  end

  @tag verifies: "users-password-fault"
  test "a password holding NUL, or past the hasher's bytes, is refused as a value, nothing stored (#26)" do
    long = String.duplicate("a", 72) <> "XYZ"
    words = "must be at most 72 bytes (Macaw.Auth.Native.Hasher.Bcrypt reads no more)"

    # create_user: an error on :password, no row.
    assert {:error, nul} = Native.create_user(%{username: "nul", password: "abc\0zzz"})
    assert {"must not contain a NUL byte", [fault: :password_nul]} = nul.errors[:password]
    assert {:error, too_long} = Native.create_user(%{username: "long", password: long})
    assert {^words, [fault: :password_too_long]} = too_long.errors[:password]
    assert Repo.aggregate(UserRecord, :count) == 0

    # The first admin, through the command line: the changeset's words.
    assert UserCommands.bootstrap(["root", "--role", "admin"], long, @opts) ==
             {:error, "password: " <> words}

    # set_password: the fault, the stored hash untouched.
    carol = local_user!("carol", "old pw")
    assert Native.set_password("carol", "a\0b", announce: false) == {:error, :password_nul}
    assert Native.set_password("carol", long, announce: false) == {:error, :password_too_long}
    assert Repo.get!(UserRecord, carol.id).hashed_password == carol.hashed_password
    assert run(["password", "carol"], long) == {:error, "the password " <> words}

    # Argon2 reads every byte: the long one is accepted; a NUL still isn't.
    configure!(
      hasher: Macaw.Auth.Native.Hasher.Argon2,
      sealing_key: :crypto.strong_rand_bytes(32)
    )

    assert {:ok, _} = Native.set_password("carol", long, announce: false)
    assert Native.set_password("carol", "a\0b", announce: false) == {:error, :password_nul}
  end

  # Each section's own text, beside the hints inside it.
  describe "the sections of spec 13" do
    @tag verifies: "auth-users"
    test "the mix task and the release entry point answer as the one implementation does" do
      local_user!("alice", "correct horse battery", %{roles: ["admin"]})
      Repo.insert!(%UserRecord{username: "erin", source: "nas", roles: ["viewer"]})
      {:ok, objects} = run(["list"])
      expected = objects |> JSON.encode!() |> JSON.decode!()

      Mix.shell(Mix.Shell.Process)
      on_exit(fn -> Mix.shell(Mix.Shell.IO) end)
      UserTask.run(["list"])

      from_task =
        for _ <- objects do
          assert_received {:mix_shell, :info, [line]}
          JSON.decode!(line)
        end

      prefix = "UCT#{System.unique_integer([:positive])}"
      System.put_env(prefix <> "_CTL_ARGS", ~s(["list"]))
      on_exit(fn -> System.delete_env(prefix <> "_CTL_ARGS") end)

      from_release =
        capture_io(fn -> Release.user(prefix) end)
        |> String.split("\n", trim: true)
        |> Enum.map(&JSON.decode!/1)

      assert length(expected) == 2
      assert from_task == expected
      assert from_release == expected
    end

    @tag verifies: "auth-users-commands"
    test "answers, never raises; names as stored; roles are words; nothing typed becomes an atom" do
      local_user!("dave", "correct horse battery")

      assert {:ok, [%{ok: true, disabled: "dave"}]} = run(["disable", " DAVE "])
      assert {:ok, [%{ok: true, enabled: "dave"}]} = run(["enable", "Dave"])

      for words <- [
            ["add", "bob", "--role", "-admin"],
            ["add", "bob", "--role", ""],
            ["roles", "dave", "--admin"],
            ["roles", "dave", ""],
            ["disable"],
            ["list", "extra"]
          ] do
        assert run(words, "pw") == {:error, "usage: " <> UserCommands.usage()}, inspect(words)
      end

      assert UserCommands.usage() ==
               "list | add NAME --role R [--role R…] | disable NAME | enable NAME | " <>
                 "delete NAME | password NAME | roles NAME R… | reset-second-factor NAME | " <>
                 "second-factor-keys"

      word = "frobnicate#{System.unique_integer([:positive])}"
      assert {:error, "usage: " <> _} = run([word, word])
      assert_raise ArgumentError, fn -> String.to_existing_atom(word) end

      # The configuration is read first: a fault is an answer, not a raise.
      configured = Application.get_env(:macaw_auth, Macaw.Auth.Native)
      on_exit(fn -> Application.put_env(:macaw_auth, Macaw.Auth.Native, configured) end)
      Application.put_env(:macaw_auth, Macaw.Auth.Native, repo: Repo, shade: 1)
      :persistent_term.erase(Config)

      assert run(["list"]) ==
               {:error,
                "config :macaw_auth, Macaw.Auth.Native: :shade: is not a Macaw.Auth.Native setting"}

      # With the repo already running, start/0 uses it as it is.
      Application.put_env(:macaw_auth, Macaw.Auth.Native, configured)
      :persistent_term.erase(Config)
      assert UserCommands.start() == :ok
      assert {:ok, [_dave]} = run(["list"])
    end

    @tag verifies: "auth-users-passwords"
    test "bootstrap refuses a password among its words too; no answer repeats a password or a stray word" do
      for words <- [
            ["root", "--role", "admin", "--password", "hunter2"],
            ["root", "--role", "admin", "--password=hunter2"],
            ["-p", "hunter2", "root", "--role", "admin"]
          ] do
        assert {:error, message} = UserCommands.bootstrap(words, "env pw", @opts)

        assert message ==
                 "a password is never read from the command line: set THE_PASSWORD to it instead"
      end

      assert UserCommands.bootstrap(["root", "--role", "admin"], nil, @opts) ==
               {:error,
                "set THE_PASSWORD to the password (it is never read from the command line)"}

      assert Repo.aggregate(UserRecord, :count) == 0

      assert {:ok, answer} = UserCommands.bootstrap(["root", "--role", "admin"], "boot pw", @opts)
      refute inspect(answer) =~ "boot pw"
      assert {:ok, answer} = run(["add", "carol", "--role", "admin"], "add pw")
      refute inspect(answer) =~ "add pw"
      assert {:ok, answer} = run(["password", "carol"], "new pw")
      refute inspect(answer) =~ "new pw"

      # A stray word may be a password typed in the wrong place.
      for words <- [
            ["add", "dan", "hunter2", "--role", "admin"],
            ["password", "carol", "hunter2"],
            ["disable", "carol", "hunter2"],
            ["hunter2"]
          ] do
        assert {:error, message} = run(words, "env pw")
        refute message =~ "hunter2", inspect(words)
      end

      assert {:error, message} = UserCommands.bootstrap(["root", "hunter2"], "env pw", @opts)
      refute message =~ "hunter2"
    end
  end

  describe "delete" do
    @tag verifies: "users-delete-command"
    test "deletes the user with their sessions, answering the stored name" do
      nora = local_user!("nora", "correct horse battery")
      {:ok, _token, _} = Macaw.Auth.Native.create_session(Macaw.Auth.Native.to_user(nora), [])

      assert run(["delete", " Nora "]) == {:ok, [%{ok: true, deleted: "nora"}]}
      assert Repo.get(UserRecord, nora.id) == nil
      assert Macaw.Auth.Native.list_sessions(nora.id, []) == []

      assert run(["delete", "nobody"]) == {:error, "no user named nobody"}

      for words <- [["delete"], ["delete", ""], ["delete", "nora", "nina"]] do
        assert run(words) == {:error, "usage: " <> UserCommands.usage()}, inspect(words)
      end
    end
  end
end
