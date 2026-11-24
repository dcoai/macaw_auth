# stress.exs — run the suite many times at once, so a flake shows itself rather than on a
# loaded runner (dco-tek/macaw/macaw#280, spec/00 §4.4). The Macaw family's reference copy
# is claude-tools' macaw_ci/stress.exs, vendored into each project's ci/ byte for byte.
#
#   elixir ci/stress.exs                       # 3 rounds of 6 concurrent `mix test`, random seeds
#   elixir ci/stress.exs --rounds 5 --at-once 4
#   elixir ci/stress.exs -- mix test --only db # the command each run is, after --
#   elixir ci/stress.exs --transitions PATH    # where the runs' test flips are combined
#   elixir ci/stress.exs --clean-stale         # remove the copies of runs no longer running
#   elixir ci/stress.exs --self-test           # the runner's own cases
#
# Six concurrent suites found macaw#279 within minutes. Each run gets its own seed, passed
# as `--seed N`, so a failure names the seed that reproduces it. A pipeline schedule runs
# this as the project's `stress` job: a failed run fails the job, and a failed scheduled
# pipeline is red on the project and notifies its owner.
#
# Each of the runs at once has its own copy of the checkout, a slot, compiled once before
# the first round. Suites that share a directory share what they write in it (ExUnit's
# `tmp_dir` is a fixed path under the working directory), which no host running one suite
# does, so a failure there would be the runner's, not the code's.
#
# A failed run's report names the tests that failed in it: ExUnit's failure blocks, found
# anywhere in its whole output (log lines can bury them past any tail), then the tail. The
# report ends with a tally, each failing test once with the number of runs it failed in, so
# a flake failing in several runs reads as one line (dco-tek/macaw/macaw#320).
#
# Each run keeps its test flips (surfex 0.13.0's transitions: a test that passed and now
# fails, or the reverse) in its own file, `SURFEX_TRANSITIONS_OUT=<dir>/run-<i>.out`, outside
# its slot: a slot's `.surfex/transitions.log` would go with the slot. After the runs they
# are combined, in run order, into one file, `_build/surfex/stress-transitions.out` or
# `--transitions PATH`, written even when no test flipped, so a CI job can keep it as an
# artifact. The summary names it and the `mix surfex.failures --ingest FILE` that brings a
# flake found under stress into the committed failure history, where `--judge` can judge
# it (dco-tek/macaw/macaw#390).
#
# The slots live under one root in the system's tmp, `stress-<os pid>-<random hex>`, made
# with `File.mkdir`: a root that already exists is refused, never reused, and another
# random suffix is tried. Several stress runs at once, from several worktrees or projects,
# so never share a root, never copy into each other's slots, and never delete each other's
# copies. A run removes its own root, and only its own, however it ends: every run passes,
# one fails, a slot doesn't compile, the runner itself crashes, or SIGTERM. The summary
# names it. A run killed outright (SIGKILL, Ctrl-C) leaves its root, about a gigabyte: each
# run lists the roots whose pid no longer runs, and `--clean-stale` removes them, never
# done by default (dco-tek/macaw/macaw#395).
#
# Exit 0 when every run passes, 1 naming each failed run's seed, failing tests and output's
# tail, 2 on bad arguments.

defmodule Stress do
  @tail 40
  @ansi ~r/\e\[[0-9;]*m/
  @transitions "_build/surfex/stress-transitions.out"
  @heading ~r/^ {2,}\d+\) ((?:test|doctest|property) .+ \(.+\)|.+: failure on setup_all callback.*)$/

  @doc """
  Run `rounds` rounds of `at_once` concurrent runs of `command` (a list: the executable
  and its arguments), each with `--seed N` appended from `seeds`. `run` executes one
  command in a slot, `run.(command, slot, i)` with `slot` in `0..at_once - 1`, no two runs
  of a round in one slot, and `i` the run's number, `1..rounds * at_once` in run order, and
  answers `{output, status}`. Answers `[]` when every run passed, else
  `[%{seed:, status:, failures:, tail:}]`, `failures` as `failures/1` answers them.
  """
  def stress(command, rounds, at_once, seeds, run) do
    seeds
    |> Enum.take(rounds * at_once)
    |> Enum.with_index(1)
    |> Enum.chunk_every(at_once)
    |> Enum.flat_map(fn round ->
      round
      |> Enum.with_index()
      |> Task.async_stream(
        fn {{seed, i}, slot} ->
          {seed, run.(command ++ ["--seed", Integer.to_string(seed)], slot, i)}
        end,
        max_concurrency: at_once,
        timeout: :infinity,
        ordered: true
      )
      |> Enum.map(fn {:ok, result} -> result end)
    end)
    |> Enum.flat_map(fn
      {_seed, {_output, 0}} ->
        []

      {seed, {output, status}} ->
        [%{seed: seed, status: status, failures: failures(output), tail: tail(output)}]
    end)
  end

  defp tail(output),
    do: output |> String.split("\n") |> Enum.take(-@tail) |> Enum.join("\n")

  @doc """
  The failure blocks ExUnit wrote in `output`, in order: `[%{test:, block:}]`, `test` the
  heading without its number (`test a name (Module)`), `block` the heading and the indented
  lines under it (location, assertion, code, left, right, stacktrace). Colors are stripped,
  and a line that isn't indented, such as a log line, ends a block.
  """
  def failures(output) do
    output
    |> String.replace(@ansi, "")
    |> String.split("\n")
    |> Enum.reduce([], fn line, blocks ->
      case {Regex.run(@heading, line), blocks} do
        {[_, test], blocks} ->
          [%{test: test, lines: [line], open: true} | blocks]

        {nil, [%{open: true} = block | rest]} ->
          if line == "" or String.starts_with?(line, " "),
            do: [%{block | lines: [line | block.lines]} | rest],
            else: [%{block | open: false} | rest]

        {nil, blocks} ->
          blocks
      end
    end)
    |> Enum.reverse()
    |> Enum.map(fn %{test: test, lines: lines} ->
      block = lines |> Enum.drop_while(&(String.trim(&1) == "")) |> Enum.reverse()
      %{test: test, block: Enum.join(block, "\n")}
    end)
  end

  @doc """
  Each test that failed in `failed` runs, once, with the number of runs it failed in: most
  first, then by name, `[{test, runs}]`.
  """
  def tally(failed) do
    failed
    |> Enum.flat_map(fn run -> run.failures |> Enum.map(& &1.test) |> Enum.uniq() end)
    |> Enum.frequencies()
    |> Enum.sort_by(fn {test, runs} -> {-runs, test} end)
  end

  @doc "One failed run's report: its seed, its failing tests' blocks, then its output's tail."
  def report(%{seed: seed, status: status, failures: failures, tail: tail}, command) do
    named =
      case failures do
        [] -> "no failing test named in its output"
        failures -> Enum.map_join(failures, "\n\n", & &1.block)
      end

    "--- seed #{seed} failed (exit #{status}); reproduce: #{Enum.join(command, " ")} --seed #{seed}\n" <>
      "#{named}\n--- its output's last #{@tail} lines:\n#{tail}\n"
  end

  @doc """
  Copy the checkout at `from` into `n` slots under `root`, every entry but `tmp/` (ExUnit's
  directories, which each slot makes its own), and answer their paths.
  """
  def slots(from, root, n) do
    entries = File.ls!(from) -- ["tmp"]

    for i <- 0..(n - 1) do
      slot = Path.join(root, "slot-#{i}")
      File.mkdir_p!(slot)
      for entry <- entries, do: File.cp_r!(Path.join(from, entry), Path.join(slot, entry))
      slot
    end
  end

  @doc "Run `i`'s own transitions file under `dir`, its `SURFEX_TRANSITIONS_OUT`."
  def run_out(dir, i), do: Path.join(dir, "run-#{i}.out")

  @doc """
  Combine the runs' transitions `files`, in order, into `target`: each file's lines, a file
  that doesn't exist (its run had no flip) giving none. `target` and its directory are
  written even when no run flipped. Answers the number of lines.
  """
  def combine(files, target) do
    lines =
      Enum.flat_map(files, fn file ->
        case File.read(file) do
          {:ok, text} -> String.split(text, "\n", trim: true)
          {:error, :enoent} -> []
        end
      end)

    File.mkdir_p!(Path.dirname(target))
    File.write!(target, Enum.map(lines, &[&1, "\n"]))
    length(lines)
  end

  @doc "The summary's word on the combined transitions: the file, and how to keep its flips."
  def transitions_summary(0, target),
    do: "stress: no test flipped; the runs' transitions are in #{target}, empty"

  def transitions_summary(flips, target) do
    "stress: #{flips} test flip(s) in #{target}; to add them to the failure history, run\n" <>
      "  mix surfex.failures --ingest #{target}"
  end

  @doc """
  The options and the command, `{:ok, %{rounds:, at_once:, transitions:}, command}`, or
  `{:error, words}`.
  """
  def parse(argv) do
    {flags, command} =
      case Enum.split_while(argv, &(&1 != "--")) do
        {flags, ["--" | command]} -> {flags, command}
        {flags, []} -> {flags, ["mix", "test"]}
      end

    strict = [rounds: :integer, at_once: :integer, transitions: :string]

    case OptionParser.parse(flags, strict: strict) do
      {opts, [], []} when command != [] ->
        rounds = Keyword.get(opts, :rounds, 3)
        at_once = Keyword.get(opts, :at_once, 6)
        transitions = Keyword.get(opts, :transitions, @transitions)

        cond do
          rounds <= 0 or at_once <= 0 -> {:error, "--rounds and --at-once are positive"}
          transitions == "" -> {:error, "--transitions names a file"}
          true -> {:ok, %{rounds: rounds, at_once: at_once, transitions: transitions}, command}
        end

      _other ->
        {:error,
         "usage: elixir ci/stress.exs [--rounds N] [--at-once N] [--transitions PATH] " <>
           "[-- COMMAND...] | --self-test"}
    end
  end

  @doc "Run `command` in `dir`, with `env` added to its environment."
  def system([exe | args], dir, env),
    do: System.cmd(exe, args, cd: dir, env: env, stderr_to_stdout: true)

  @root ~r/^stress-(?:self-test-)?(\d+)-[0-9a-f]+$/

  @doc "A root's random suffix: 6 random bytes, lowercase hex."
  def suffix, do: :crypto.strong_rand_bytes(6) |> Base.encode16(case: :lower)

  @doc """
  Make a root of this run's own under `tmp`, `<prefix>-<os pid>-<suffix>`, with
  `File.mkdir`, so a root that already exists is refused rather than shared: on `:eexist`
  another suffix is drawn from `suffix` (a fun) and tried, the refused one never reused.
  Answers `{:ok, root}` or `{:error, {root, reason}}`.
  """
  def make_root(tmp, prefix, suffix \\ &suffix/0) do
    root = Path.join(tmp, "#{prefix}-#{System.pid()}-#{suffix.()}")

    case File.mkdir(root) do
      :ok -> {:ok, root}
      {:error, :eexist} -> make_root(tmp, prefix, suffix)
      {:error, reason} -> {:error, {root, reason}}
    end
  end

  @doc """
  Make a root (`make_root/3`), answer `body.(root)` and remove the root, the one this run
  made and no other, however `body` ends. `body` runs in a process of its own, so a crash in
  it still reaches the removal: then the answer is `{:crashed, reason}`. A SIGTERM while
  `body` runs removes the root and halts with status 143. Answers `{:ok, root, answer}` or
  `{:error, {root, reason}}` when no root could be made.
  """
  def with_root(tmp, prefix, body, suffix \\ &suffix/0) do
    with {:ok, root} <- make_root(tmp, prefix, suffix) do
      {:ok, trap} = System.trap_signal(:sigterm, fn -> terminated(root) end)
      parent = self()
      token = make_ref()
      {pid, ref} = spawn_monitor(fn -> send(parent, {token, body.(root)}) end)

      answer =
        receive do
          {^token, answer} ->
            Process.demonitor(ref, [:flush])
            answer

          {:DOWN, ^ref, :process, ^pid, reason} ->
            {:crashed, reason}
        end

      remove(root)
      System.untrap_signal(:sigterm, trap)
      {:ok, root, answer}
    end
  end

  defp remove(root) do
    File.rm_rf!(root)
    :ok
  end

  # SIGTERM: the root goes, then the VM, with a shell's status for the signal, 128 + 15.
  defp terminated(root) do
    remove(root)
    IO.puts(:stderr, "stress: SIGTERM; this run's copies were in #{root}, now removed")
    System.halt(143)
  end

  @doc """
  How this host tells whether a pid runs: `{:proc, dir}` where `dir` (`/proc`) is a
  procfs, else `{:ps, exe}` where `find.("ps")` finds one on PATH, else `:none`. A slim
  image has /proc and no ps (procps), so /proc is read first (dco-tek/macaw/macaw_data#420).
  """
  def probe(proc \\ "/proc", find \\ &System.find_executable/1) do
    cond do
      File.dir?(Path.join(proc, "self")) -> {:proc, proc}
      exe = find.("ps") -> {:ps, exe}
      true -> :none
    end
  end

  @doc """
  Whether the OS process `pid` (a string) is running, read with `probe`: `{:ok, boolean}`,
  or `{:error, why}` on a host with neither /proc nor ps, never a crash.
  """
  def alive(pid, probe \\ probe())
  def alive(pid, {:proc, proc}), do: {:ok, File.dir?(Path.join(proc, pid))}

  def alive(pid, {:ps, exe}),
    do: {:ok, match?({_, 0}, System.cmd(exe, ["-p", pid], stderr_to_stdout: true))}

  def alive(_pid, :none),
    do: {:error, "no /proc and no ps on PATH: can't tell whether a run's pid still runs"}

  @doc """
  The roots under `tmp` whose run is gone: named `stress-<pid>-<hex>` (or a self-test's
  `stress-self-test-<pid>-<hex>`), with `alive.(pid)` `{:ok, false}`. `{:ok, sorted
  paths}`, or the first `{:error, why}` `alive` answers, once, however many roots there are.
  """
  def stale_roots(tmp, alive \\ &alive/1) do
    roots =
      for name <- Enum.sort(File.ls!(tmp)),
          [_, pid] <- [Regex.run(@root, name)],
          File.dir?(Path.join(tmp, name)),
          do: {Path.join(tmp, name), pid}

    Enum.reduce_while(roots, {:ok, []}, fn {root, pid}, {:ok, stale} ->
      case alive.(pid) do
        {:ok, true} -> {:cont, {:ok, stale}}
        {:ok, false} -> {:cont, {:ok, [root | stale]}}
        {:error, why} -> {:halt, {:error, why}}
      end
    end)
    |> case do
      {:ok, stale} -> {:ok, Enum.reverse(stale)}
      error -> error
    end
  end

  @doc """
  The summary's word on stale roots, `stale_roots/2`'s answer: `nil` when there are none,
  and the reason when they can't be told.
  """
  def stale_summary({:ok, stale}), do: stale_summary(stale)
  def stale_summary({:error, why}), do: "stress: can't list stale roots: #{why}"
  def stale_summary([]), do: nil

  def stale_summary(stale) do
    "stress: #{length(stale)} root(s) left by runs no longer running; " <>
      "remove them with elixir ci/stress.exs --clean-stale\n" <>
      Enum.map_join(stale, "\n", &"  #{&1}")
  end

  @doc """
  One stress run, in `root`: the slots, their compiles, the runs and the combined
  transitions, printing as it goes. Answers the exit status, 0 or 1.
  """
  def run(root, command, %{rounds: rounds, at_once: at_once, transitions: transitions}) do
    IO.puts("stress: this run's copies are in #{root}, removed when it ends")
    slots = slots(File.cwd!(), Path.join(root, "slots"), at_once)
    # Each run's flips, outside its slot (dco-tek/macaw/macaw#390).
    outs = Path.join(root, "transitions")
    target = Path.expand(transitions)

    # Each slot is compiled once, one at a time, so no run compiles and none races another.
    case Enum.find_value(slots, &compile_failure/1) do
      nil ->
        runs(slots, outs, target, command, rounds, at_once)

      output ->
        IO.puts(output)
        1
    end
  end

  defp compile_failure(slot) do
    case System.cmd("mix", ["compile"],
           cd: slot,
           env: [{"MIX_ENV", System.get_env("MIX_ENV", "test")}],
           stderr_to_stdout: true
         ) do
      {_output, 0} -> nil
      {output, _status} -> output
    end
  end

  defp runs(slots, outs, target, command, rounds, at_once) do
    seeds = Stream.repeatedly(fn -> :rand.uniform(1_000_000) end)

    run = fn command, slot, i ->
      system(command, Enum.at(slots, slot), [{"SURFEX_TRANSITIONS_OUT", run_out(outs, i)}])
    end

    failed = stress(command, rounds, at_once, seeds, run)
    runs = rounds * at_once
    flips = combine(Enum.map(1..runs, &run_out(outs, &1)), target)

    case failed do
      [] ->
        IO.puts(
          "stress: #{runs} runs of #{Enum.join(command, " ")}, #{at_once} at once, each in its own copy: all passed"
        )

        IO.puts(transitions_summary(flips, target))
        0

      failed ->
        for run <- failed, do: IO.puts(report(run, command))

        IO.puts("stress: the failing tests, each with the number of runs it failed in")

        case tally(failed) do
          [] -> IO.puts("  none named; read each run's output above")
          tally -> for {test, runs} <- tally, do: IO.puts("  #{runs}× #{test}")
        end

        IO.puts("stress: #{length(failed)} of #{runs} runs failed")
        IO.puts(transitions_summary(flips, target))
        1
    end
  end

  @doc "The script: `argv` in, the exit status out."
  def main(["--self-test"]) do
    case self_test() do
      [] ->
        IO.puts("stress.exs self-test: ok")
        0

      failures ->
        Enum.each(failures, &IO.puts(:stderr, &1))
        1
    end
  end

  def main(["--clean-stale"]) do
    case stale_roots(System.tmp_dir!()) do
      {:ok, stale} ->
        Enum.each(stale, &File.rm_rf!/1)
        IO.puts("stress: removed #{length(stale)} stale root(s)")
        Enum.each(stale, &IO.puts("  #{&1}"))
        0

      {:error, _why} = error ->
        IO.puts(:stderr, stale_summary(error))
        1
    end
  end

  def main(argv) do
    case parse(argv) do
      {:error, words} ->
        IO.puts(:stderr, words)
        2

      {:ok, opts, command} ->
        tmp = System.tmp_dir!()
        stale = stale_roots(tmp)

        case with_root(tmp, "stress", &run(&1, command, opts)) do
          {:ok, root, status} ->
            status = ended(status)
            IO.puts(removed_summary(root))
            if summary = stale_summary(stale), do: IO.puts(summary)
            status

          {:error, {root, reason}} ->
            IO.puts(:stderr, "stress: can't make #{root}: #{:file.format_error(reason)}")
            1
        end
    end
  end

  @doc "The summary's word on this run's root."
  def removed_summary(root), do: "stress: this run's copies were in #{root}, now removed"

  defp ended(status) when is_integer(status), do: status

  defp ended({:crashed, reason}) do
    IO.puts(:stderr, "stress: the runner crashed: #{inspect(reason)}")
    1
  end

  @doc "The runner's own cases: `[]` when every case holds, else one line per failure."
  def self_test do
    seeds = Stream.iterate(1, &(&1 + 1))
    echo = fn command, _slot, _i -> {Enum.join(command, " "), 0} end

    odd = fn command, _slot, _i ->
      if rem(String.to_integer(List.last(command)), 2) == 1, do: {"boom", 1}, else: {"ok", 0}
    end

    me = self()

    seen = fn command, slot, i ->
      send(me, {:ran, command, slot, i})
      {"", 0}
    end

    # The cases that write files, in a root of the self-test's own, removed after.
    {:ok, root, files} = with_root(System.tmp_dir!(), "stress-self-test", &file_cases/1)
    root_removed? = not File.exists?(root)
    %{copies?: copies?, combines?: combines?, empty?: empty?} = files

    buried =
      Enum.join(
        [
          "12:00:00.001 [info] starting",
          "",
          "\e[31m  1) test a (A)\e[0m",
          "     test/a_test.exs:3",
          "     left:  1",
          "     right: 2",
          "",
          "12:00:00.002 [error] a log line between blocks",
          "  2) test b in a describe (B)",
          "     test/b_test.exs:9",
          "     ** (RuntimeError) x",
          "",
          "Finished in 1.0 seconds",
          "12 tests, 2 failures"
        ],
        "\n"
      )

    cases = [
      {"every run passing is []", stress(["t"], 3, 6, seeds, echo) == []},
      {"each failed run names its seed and status",
       stress(["t"], 1, 4, seeds, odd) == [
         %{seed: 1, status: 1, failures: [], tail: "boom"},
         %{seed: 3, status: 1, failures: [], tail: "boom"}
       ]},
      {"failure blocks buried in log lines are found, colors stripped",
       failures(buried) == [
         %{
           test: "test a (A)",
           block: "  1) test a (A)\n     test/a_test.exs:3\n     left:  1\n     right: 2"
         },
         %{
           test: "test b in a describe (B)",
           block:
             "  2) test b in a describe (B)\n     test/b_test.exs:9\n     ** (RuntimeError) x"
         }
       ]},
      {"a run with no heading names none, and its report says so",
       failures("** (CompileError) lib/x.ex:1\nboom") == [] and
         report(%{seed: 7, status: 1, failures: [], tail: "boom"}, ["mix", "test"]) =~
           "no failing test named in its output"},
      {"the tally counts a test failing in two runs once, with 2, most first",
       tally([
         %{failures: [%{test: "test a (A)"}, %{test: "test b (B)"}]},
         %{failures: [%{test: "test a (A)"}]},
         %{failures: []}
       ]) == [{"test a (A)", 2}, {"test b (B)", 1}]},
      {"rounds × at_once runs, each with its own --seed and number, a round's in distinct slots",
       stress(["mix", "test"], 2, 3, seeds, seen) == [] and
         Enum.sort(for(_ <- 1..6, do: receive(do: ({:ran, c, slot, i} -> {c, slot, i})))) ==
           Enum.sort(for n <- 1..6, do: {["mix", "test", "--seed", "#{n}"], rem(n - 1, 3), n})},
      {"each slot is a copy of the checkout without its tmp/", copies?},
      {"each run's transitions file is run-<i>.out in the directory",
       run_out("/t", 4) == "/t/run-4.out"},
      {"the runs' transitions combine into one file, in run order, a run without one adding none",
       combines?},
      {"no run flipping still writes the combined file, empty", empty?},
      {"two invocations at once get distinct roots, stress-<os pid>-<12 hex>", files.distinct?},
      {"a root that already exists is refused, not reused: another suffix is tried",
       files.refused?},
      {"a failed run's root, and a crashed one's, is removed, and no other root", files.removed?},
      {"the self-test's own root is removed", root_removed?},
      {"stale roots are those whose pid no longer runs, self-tests' too", files.stale?},
      {"a running pid is alive, an exited one is not, by this host's probe", files.alive?},
      {"/proc is read where it is a procfs, else ps on PATH, else neither", files.probes?},
      {"by /proc, a pid with a directory there runs and one without doesn't", files.proc?},
      {"by ps, its exit status says whether the pid runs", files.ps?},
      {"with neither, alive answers an error and stale roots answer it once, never a crash",
       files.neither?},
      {"the summary names the reason stale roots can't be told",
       stale_summary({:error, "no ps"}) =~ "can't list stale roots: no ps" and
         stale_summary({:ok, []}) == nil},
      {"the summary names the stale roots and --clean-stale, and says nothing of none",
       stale_summary([]) == nil and stale_summary(["/t/stress-1-0a"]) =~ "--clean-stale" and
         stale_summary(["/t/stress-1-0a"]) =~ "/t/stress-1-0a"},
      {"the summary names this run's root",
       removed_summary("/t/stress-1-0a") =~ "/t/stress-1-0a"},
      {"the summary names the combined file, and the ingest to run when a test flipped",
       transitions_summary(2, "/p/t.out") =~ "2 test flip(s) in /p/t.out" and
         transitions_summary(2, "/p/t.out") =~ "mix surfex.failures --ingest /p/t.out" and
         transitions_summary(0, "/p/t.out") =~ "no test flipped" and
         transitions_summary(0, "/p/t.out") =~ "/p/t.out"},
      {"the defaults are 3 rounds of 6 of mix test, flips to _build/surfex/stress-transitions.out",
       parse([]) ==
         {:ok, %{rounds: 3, at_once: 6, transitions: "_build/surfex/stress-transitions.out"},
          ["mix", "test"]}},
      {"a command after --, and --transitions PATH",
       parse(["--rounds", "1", "--transitions", "x.out", "--", "mix", "test", "--only", "db"]) ==
         {:ok, %{rounds: 1, at_once: 6, transitions: "x.out"}, ["mix", "test", "--only", "db"]}},
      {"a bad flag, a zero count or an empty --transitions is an error",
       match?({:error, _}, parse(["--nope"])) and match?({:error, _}, parse(["--rounds", "0"])) and
         match?({:error, _}, parse(["--transitions", ""]))}
    ]

    for {name, false} <- cases, do: "self-test failed: #{name}"
  end

  defp file_cases(root) do
    from = Path.join(root, "from")
    File.mkdir_p!(Path.join([from, "tmp", "x"]))
    File.mkdir_p!(Path.join([from, "lib"]))
    File.write!(Path.join(from, "mix.exs"), "x")
    File.write!(Path.join([from, "lib", "a.ex"]), "a")
    copied = slots(from, Path.join(root, "slots"), 2)

    copies? =
      length(copied) == 2 and
        Enum.all?(copied, &(File.read(Path.join(&1, "mix.exs")) == {:ok, "x"})) and
        Enum.all?(copied, &(File.read(Path.join([&1, "lib", "a.ex"])) == {:ok, "a"})) and
        not Enum.any?(copied, &File.exists?(Path.join(&1, "tmp")))

    # Three runs' transitions: the first and third flipped, the second wrote no file.
    outs = Path.join(root, "transitions")
    File.mkdir_p!(outs)
    File.write!(run_out(outs, 1), ~s({"test":"a","to":"failed"}\n{"test":"b","to":"failed"}\n))
    File.write!(run_out(outs, 3), ~s({"test":"a","to":"passed"}\n))
    combined = Path.join([root, "build", "surfex", "stress-transitions.out"])
    flips = combine(Enum.map(1..3, &run_out(outs, &1)), combined)

    combines? =
      flips == 3 and
        File.read(combined) ==
          {:ok,
           ~s({"test":"a","to":"failed"}\n{"test":"b","to":"failed"}\n{"test":"a","to":"passed"}\n)}

    empty = Path.join([root, "none", "stress-transitions.out"])
    empty? = combine([run_out(outs, 2)], empty) == 0 and File.read(empty) == {:ok, ""}

    Map.merge(%{copies?: copies?, combines?: combines?, empty?: empty?}, root_cases(root))
  end

  # The roots' cases, under `tmp`, a root of the self-test's own standing in for the
  # system's tmp.
  defp root_cases(tmp) do
    pid = System.pid()
    named = ~r/^stress-#{pid}-[0-9a-f]{12}$/

    # Two invocations at once.
    [{:ok, a}, {:ok, b}] =
      [fn -> make_root(tmp, "stress") end, fn -> make_root(tmp, "stress") end]
      |> Enum.map(&Task.async/1)
      |> Enum.map(&Task.await/1)

    distinct? =
      a != b and File.dir?(a) and File.dir?(b) and Path.basename(a) =~ named and
        Path.basename(b) =~ named

    # A root that already exists, another run's, is refused: the next suffix is drawn.
    theirs = Path.join(tmp, "stress-#{pid}-0000")
    File.mkdir!(theirs)
    File.write!(Path.join(theirs, "theirs"), "theirs")
    {:ok, suffixes} = Agent.start_link(fn -> ["0000", "0000", "0001"] end)
    next = fn -> Agent.get_and_update(suffixes, fn [s | rest] -> {s, rest} end) end
    mine = make_root(tmp, "stress", next)

    refused? =
      mine == {:ok, Path.join(tmp, "stress-#{pid}-0001")} and
        File.read(Path.join(theirs, "theirs")) == {:ok, "theirs"} and
        File.mkdir(theirs) == {:error, :eexist}

    # A failed run, and a crashed one, remove their root, and only theirs.
    {:ok, failed, 1} =
      with_root(tmp, "stress", fn root ->
        File.mkdir_p!(Path.join([root, "slots", "slot-0"]))
        1
      end)

    {:ok, crashed, {:crashed, :boom}} =
      with_root(tmp, "stress", fn root ->
        File.mkdir_p!(Path.join([root, "slots", "slot-0"]))
        exit(:boom)
      end)

    removed? =
      not File.exists?(failed) and not File.exists?(crashed) and failed != crashed and
        File.read(Path.join(theirs, "theirs")) == {:ok, "theirs"} and File.dir?(a)

    # Stale roots: a root whose pid runs is not stale; one whose pid doesn't is, a
    # self-test's too; a name that isn't a root's, or a file, is never one.
    stale = Path.join(tmp, "stale")
    File.mkdir!(stale)
    gone = "4194305"

    for name <- [
          "stress-#{pid}-0a",
          "stress-#{gone}-0b",
          "stress-self-test-#{gone}-0c",
          "stress-#{gone}-zz",
          "stress-#{gone}",
          "other"
        ],
        do: File.mkdir!(Path.join(stale, name))

    File.write!(Path.join(stale, "stress-#{gone}-0d"), "")
    alive = fn p -> {:ok, p == pid} end

    stale? =
      stale_roots(stale, alive) ==
        {:ok,
         [Path.join(stale, "stress-#{gone}-0b"), Path.join(stale, "stress-self-test-#{gone}-0c")]}

    # A shell's pid, once it has exited, no longer runs, by whichever probe this host has.
    {shell, 0} = System.cmd("sh", ["-c", "echo $$"])
    alive_real? = alive(pid) == {:ok, true} and alive(String.trim(shell)) == {:ok, false}

    Map.merge(
      %{
        distinct?: distinct?,
        refused?: refused?,
        removed?: removed?,
        stale?: stale?,
        alive?: alive_real?
      },
      probe_cases(tmp, stale, pid, gone)
    )
  end

  # Each probe on a host of the self-test's making, so every one is tried on every host: a
  # procfs that is a directory holding `self`, a ps that is a script, and neither.
  defp probe_cases(tmp, stale, pid, gone) do
    proc = Path.join(tmp, "proc")
    File.mkdir_p!(Path.join(proc, "self"))
    File.mkdir!(Path.join(proc, pid))
    bare = Path.join(tmp, "bare")
    File.mkdir!(bare)
    ps = Path.join(tmp, "ps")
    File.write!(ps, "#!/bin/sh\n[ \"$1\" = -p ] && [ \"$2\" = #{pid} ]\n")
    File.chmod!(ps, 0o755)
    found = fn "ps" -> ps end
    none = fn "ps" -> nil end

    probes? =
      probe(proc, none) == {:proc, proc} and probe(proc, found) == {:proc, proc} and
        probe(bare, found) == {:ps, ps} and probe(bare, none) == :none

    proc? =
      alive(pid, {:proc, proc}) == {:ok, true} and alive(gone, {:proc, proc}) == {:ok, false}

    ps? = alive(pid, {:ps, ps}) == {:ok, true} and alive(gone, {:ps, ps}) == {:ok, false}

    neither? =
      match?({:error, "no /proc and no ps" <> _}, alive(pid, :none)) and
        stale_roots(stale, &alive(&1, :none)) == alive(pid, :none) and
        stale_roots(bare, &alive(&1, :none)) == {:ok, []}

    %{probes?: probes?, proc?: proc?, ps?: ps?, neither?: neither?}
  end
end

System.halt(Stress.main(System.argv()))
