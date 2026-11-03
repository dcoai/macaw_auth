defmodule Macaw.Auth.PendingConformanceTest do
  # The kit, run against the in-memory backend with its second factor named
  # pending, as a backend still being built would: the eight tests that need
  # it are skipped, visibly, and the other seventeen run.
  use Macaw.Auth.Conformance,
    backend: Macaw.Auth.Test.MemoryBackend,
    fixtures: Macaw.Auth.Test.MemoryBackend,
    pending: [second_factor: "a reason", throttle: "the in-memory backend has no throttle"]

  defp kit_tests do
    for %ExUnit.Test{name: name} = test <- __ex_unit__().tests,
        String.starts_with?(Atom.to_string(name), "test conformance: "),
        do: test
  end

  @tag verifies: "kit-pending"
  test "the nine second-factor tests and the throttle's are skipped with their reasons, and the other nineteen run" do
    {skipped, run} = Enum.split_with(kit_tests(), & &1.tags[:skip])

    {second_factor, throttle} =
      Enum.split_with(skipped, &(&1.tags.describe == "conformance: second factor"))

    assert length(second_factor) == 9
    assert Enum.all?(second_factor, &(&1.tags.skip == "pending (second factor): a reason"))

    assert [%{tags: %{skip: "pending (throttle): the in-memory backend has no throttle"}}] =
             throttle

    assert length(run) == 19
  end

  @tag verifies: "auth-kit-pending"
  test "pending second factor skips exactly the second factor group" do
    {skipped, run} = Enum.split_with(kit_tests(), & &1.tags[:skip])

    assert Enum.all?(
             skipped,
             &(&1.tags.describe in ["conformance: second factor", "conformance: throttle"])
           )

    refute Enum.any?(
             run,
             &(&1.tags.describe in ["conformance: second factor", "conformance: throttle"])
           )
  end
end
