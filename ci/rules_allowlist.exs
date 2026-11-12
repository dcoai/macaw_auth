# The uses of a call spec/00 §4.4 bans that . keeps, read by ci/rules.exs
# (dco-tek/macaw/macaw#280). Each use names the file, the call, how many sites it allows,
# and why; a test_code entry names a file under lib/ that is test code that ships:
#
#   %{file: "test/x_test.exs", call: "Process.sleep", count: 1, reason: "..."}
#   %{test_code: "lib/x/conformance.ex", reason: "..."}
#
# More or fewer sites than `count` fail the check, so the list shrinks as uses go.
[
  %{
    test_code: "lib/macaw/auth/conformance.ex",
    reason:
      "the conformance kit is test code that ships in lib/, held to the test rules as ci/no_timing.exs and ci/no_sleep.exs held it (#15, #12)"
  },
  %{
    file: "lib/macaw/auth.ex",
    call: "Application.fetch_env!",
    count: 1,
    reason:
      "backend/0 reads the configured backend (rule 3); macaw_auth's removal proposal (macaw#316) decides how a host passes it"
  },
  %{
    file: "lib/macaw/auth.ex",
    call: "Application.get_env",
    count: 5,
    reason:
      "reads :paths, :pubsub (twice), :endpoint and :authorizer (rule 3); macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/application.ex",
    call: "Application.get_env",
    count: 2,
    reason:
      "the application starts the configured backend and its throttle (rule 3); macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/conformance.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "the kit saves the configured backend to restore it after a run (rule 3); goes when the backend is passed in (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/live.ex",
    call: "Application.get_env",
    count: 1,
    reason: "reads :revalidate_ms (rule 3); macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/native/config.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "reads the native backend's configuration (rule 3); macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/native/hasher/argon2.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "reads argon2_elixir's own settings, as that library documents them; exception or removal is decided in macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/native/hasher/bcrypt.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "reads bcrypt_elixir's own :log_rounds, as that library documents it; exception or removal is decided in macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/native/release.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "the release task reads its :env_prefix (rule 3); macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/plug.ex",
    call: "Application.get_env",
    count: 2,
    reason:
      "reads :public_url and :remember_cookie (rule 3); macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/mix/tasks/macaw_auth.gen.migration.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "a Mix task reads the host's configured repo, at the host's own edge; exception or removal is decided in macaw_auth's removal proposal (macaw#316)"
  },
  %{
    file: "lib/mix/tasks/macaw_auth.ldap.check.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "a Mix task reads the host's configured directory, at the host's own edge; exception or removal is decided in macaw_auth's removal proposal (macaw#316)"
  }
]
