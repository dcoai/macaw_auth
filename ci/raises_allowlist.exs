# The raises macaw_auth keeps, read by ci/raises.exs (dco-tek/macaw/macaw_auth#21, spec/00 §6).
# Each entry names one function that raises, its class and why:
#
#   %{at: {Module, :fun, arity}, class: :bang | :compile | :mix_task | :invariant, reason: "..."}
#
# A raise outside the list fails the check, and so does an entry that matches no raise.
# Prefer answering a value.
[
  %{
    at: {Macaw.Auth, :path!, 1},
    class: :bang,
    reason: "path/1's twin; the library calls it for its own names, which always have defaults"
  },
  %{
    at: {Macaw.Auth.Plug, :public_scheme!, 0},
    class: :bang,
    reason: "public_scheme/0's twin, for a host that wants the raise"
  },
  %{
    at: {Macaw.Auth.Native.Config, :load!, 0},
    class: :bang,
    reason: "load/0's twin; the backend's check_config!/0 calls it at boot, by contract"
  },
  %{
    at: {Macaw.Auth.Native.Seal, :key!, 1},
    class: :bang,
    reason: "key/1's twin, for a host that wants the raise; no request path calls it"
  },
  %{
    at: {Mix.Tasks.MacawAuth.Gen.Migration, :run, 1},
    class: :mix_task,
    reason: "how mix macaw_auth.gen.migration refuses: no repo, an unknown migration name"
  },
  %{
    at: {Mix.Tasks.MacawAuth.Gen.Migration, :configured_repo, 0},
    class: :mix_task,
    reason: "the task's refusal when the host has no ecto_repos"
  },
  %{
    at: {Mix.Tasks.MacawAuth.Ldap.Check, :run, 1},
    class: :mix_task,
    reason: "the task's usage error and unknown source, and its exit status when a step fails"
  },
  %{
    at: {Mix.Tasks.MacawAuth.User, :run, 1},
    class: :mix_task,
    reason: "the task's exit status 1 after it prints the error line"
  }
]
