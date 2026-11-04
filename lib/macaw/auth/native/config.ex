defmodule Macaw.Auth.Native.Config do
  @moduledoc """
  The native backend's configuration, read once and parsed into structs,
  every fault named (exio's `AuthConfig` approach):

      config :macaw_auth, Macaw.Auth.Native,
        repo: MyApp.Repo,
        hasher: Macaw.Auth.Native.Hasher.Bcrypt,
        sources: [
          %{type: :password},
          %{type: :ldap, name: "nas", host: "nas.example.test", ...}
        ]

  - `repo` (required): the host's `Ecto.Repo`, holding `macaw_auth_users`.
  - `hasher`: `Macaw.Auth.Native.Hasher.Bcrypt` (the default) or
    `Macaw.Auth.Native.Hasher.Argon2`; refused when its library isn't a
    dependency.
  - `sources`: the chain, tried in order (`Macaw.Auth.Native.Source`);
    default `[%{type: :password}]`. Types: `:password`
    (`Macaw.Auth.Native.Source.Password`) and `:ldap`
    (`Macaw.Auth.Native.Source.Ldap.Config`). Names are unique: a name is
    the `source` of the rows it provisions.
  - `session_idle_days`: how long a session may go unused before it
    expires (`Macaw.Auth.Native.Sessions`), 1–3650; default 14.
  - `session_max_days`: how old a session may grow, however often it is
    used, 1–3650; default `nil`, no bound (#31). It ends a session counted
    from its sign-in, so a token in use every day still expires.
  - `totp_issuer`: the name an authenticator app shows for this site's
    codes (`Macaw.Auth.Native.Totp`); default `"Macaw"`.
  - `totp_required`: whether policy requires a second factor: `false`
    (the default), `true` (everyone), or a list of roles (a user with any
    of them). A user it requires who hasn't enrolled owes enrollment
    (`second_factor: :required`).
  - `sealing_key`: what TOTP secrets are sealed with at rest
    (`Macaw.Auth.Native.Seal`): a binary of at least 32 bytes, or
    `{module, function, args}` returning one, or to rotate it a non-empty
    list of those, the current one first. A literal shorter key is
    refused here; a missing one, or a function's short result, at first
    use. Never shown by `inspect`.

  A source map may use string keys and a string `type`, as a JSON or
  `config.exs` file writes it; those become atoms only by lookup among the
  known ones. `load!/0` raises `Macaw.Auth.Native.Config.Error` with the
  fault (`sources[nas].host: is required`); it runs when the application
  starts with `backend: Macaw.Auth.Native`, so a bad configuration refuses
  boot rather than a sign-in, and the result is kept in
  `:persistent_term` for `get/0`.
  """

  alias Macaw.Auth.Native.{Hasher, Seal, Settings, Source, UserRecord}

  @enforce_keys [:repo, :hasher, :sources]
  @derive {Inspect, except: [:sealing_key]}
  defstruct [
    :repo,
    :hasher,
    :sources,
    :sealing_key,
    :session_max_days,
    session_idle_days: 14,
    totp_issuer: "Macaw",
    totp_required: false
  ]

  @type t :: %__MODULE__{
          repo: module(),
          hasher: module(),
          sources: [Source.t()],
          session_idle_days: pos_integer(),
          session_max_days: pos_integer() | nil,
          totp_issuer: String.t(),
          totp_required: boolean() | [String.t()],
          sealing_key: Seal.key_source()
        }

  @keys [
    :repo,
    :hasher,
    :sources,
    :session_idle_days,
    :session_max_days,
    :totp_issuer,
    :totp_required,
    :sealing_key
  ]
  @types %{password: Source.Password, ldap: Source.Ldap}

  defmodule Error do
    @moduledoc "A fault in the native backend's configuration, named."
    defexception [:message]
  end

  @doc """
  Parses a configuration (a keyword list or map): `{:ok, config}` or
  `{:error, message}`. Options: `:env` (the environment for `{:env, VAR}`
  secrets, default the process's).
  """
  @spec parse(keyword() | map(), keyword()) :: {:ok, t()} | {:error, String.t()}
  def parse(config, opts \\ []) do
    config = Map.new(config)

    with :ok <- known(config),
         {:ok, repo} <- repo(config[:repo]),
         {:ok, hasher} <- hasher(Map.get(config, :hasher, Hasher.Bcrypt)),
         {:ok, sources} <-
           sources(
             Map.get(config, :sources, [%{type: :password}]),
             Keyword.merge(opts, repo: repo, hasher: hasher)
           ),
         {:ok, idle_days} <- idle_days(Map.get(config, :session_idle_days, 14)),
         {:ok, max_days} <- max_days(Map.get(config, :session_max_days)),
         {:ok, issuer} <- issuer(Map.get(config, :totp_issuer, "Macaw")),
         {:ok, required} <- required(Map.get(config, :totp_required, false)),
         {:ok, sealing_key} <- sealing_key(Map.get(config, :sealing_key)),
         :ok <- key_required(required, sealing_key) do
      {:ok,
       %__MODULE__{
         repo: repo,
         hasher: hasher,
         sources: sources,
         session_idle_days: idle_days,
         session_max_days: max_days,
         totp_issuer: issuer,
         totp_required: required,
         sealing_key: sealing_key
       }}
    end
  end

  # The issuer is the otpauth label's prefix, where a colon separates it
  # from the account name.
  defp issuer(issuer) when is_binary(issuer) and issuer != "" do
    if String.contains?(issuer, ":"),
      do: {:error, "totp_issuer: must not contain a colon"},
      else: {:ok, issuer}
  end

  defp issuer(other),
    do: {:error, "totp_issuer: must be a non-empty string, got #{inspect(other)}"}

  defp required(required) when is_boolean(required), do: {:ok, required}

  defp required(roles) when is_list(roles) do
    if roles != [] and UserRecord.valid_roles?(roles),
      do: {:ok, roles},
      else: {:error, "totp_required: a list of roles must be non-empty role names (strings)"}
  end

  defp required(other),
    do: {:error, "totp_required: must be false, true or a list of roles, got #{inspect(other)}"}

  # A policy that requires a second factor enrolls users, and enrolling seals their
  # secret: without a key every such sign-in would fail, the first admin's too (#27).
  defp key_required(false, _key), do: :ok

  defp key_required(_required, nil),
    do: {:error, "sealing_key: is required when totp_required is set"}

  defp key_required(_required, _key), do: :ok

  # Never inspected: a value here may be the key itself.
  defp sealing_key(nil), do: {:ok, nil}

  defp sealing_key(key) when is_binary(key) do
    if byte_size(key) >= Seal.min_bytes(),
      do: {:ok, key},
      else: {:error, "sealing_key: must be at least #{Seal.min_bytes()} bytes"}
  end

  defp sealing_key({module, function, args} = mfa)
       when is_atom(module) and is_atom(function) and is_list(args),
       do: {:ok, mfa}

  # A list's first is the current key. Never nil inside: a key that isn't there can't be
  # one to read under.
  defp sealing_key([_ | _] = list) do
    if not List.improper?(list) and not Enum.any?(list, &is_nil/1) do
      Enum.reduce_while(list, {:ok, list}, fn key, ok ->
        case sealing_key(key) do
          {:ok, _key} when not is_list(key) -> {:cont, ok}
          {:ok, _nested} -> {:halt, sealing_key(:not_a_key)}
          fault -> {:halt, fault}
        end
      end)
    else
      sealing_key(:not_a_key)
    end
  end

  defp sealing_key(_other),
    do:
      {:error,
       "sealing_key: must be a binary of at least #{Seal.min_bytes()} bytes, " <>
         "or {module, function, args} returning one, or a non-empty list of those"}

  defp max_days(nil), do: {:ok, nil}
  defp max_days(days) when is_integer(days) and days in 1..3650, do: {:ok, days}

  defp max_days(other),
    do: {:error, "session_max_days: must be nil or an integer in 1..3650, got #{inspect(other)}"}

  defp idle_days(days) when is_integer(days) and days in 1..3650, do: {:ok, days}

  defp idle_days(other),
    do: {:error, "session_idle_days: must be an integer in 1..3650, got #{inspect(other)}"}

  defp known(config) do
    case Enum.reject(Map.keys(config), &(&1 in @keys)) do
      [] -> :ok
      [key | _] -> {:error, "#{inspect(key)}: is not a Macaw.Auth.Native setting"}
    end
  end

  defp repo(repo) when is_atom(repo) and repo not in [nil, true, false], do: {:ok, repo}
  defp repo(nil), do: {:error, "repo: is required (the host's Ecto.Repo)"}
  defp repo(other), do: {:error, "repo: must be a module, got #{inspect(other)}"}

  defp hasher(module) do
    with :ok <- Hasher.check(module), do: {:ok, module}
  end

  defp sources([_ | _] = sources, context) do
    sources
    |> Enum.reduce_while({:ok, []}, fn source, {:ok, acc} ->
      with {:ok, source} <- source_map(source),
           {:ok, module} <- type(source),
           {:ok, parsed} <- module.parse(source, context),
           :ok <- unique(parsed.name, acc) do
        {:cont, {:ok, [parsed | acc]}}
      else
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, parsed} -> {:ok, Enum.reverse(parsed)}
      error -> error
    end
  end

  defp sources(_, _context), do: {:error, "sources: must be a non-empty list of source maps"}

  defp type(%{} = source) do
    type = Map.get(source, :type, Map.get(source, "type"))
    found = Enum.find(@types, fn {t, _} -> t == type or Atom.to_string(t) == type end)

    case found do
      {_, module} -> {:ok, module}
      nil -> {:error, "sources: unknown type #{inspect(type)}; one of :password, :ldap"}
    end
  end

  # A source is a map, or a keyword list (or a list of pairs keyed by strings), as the
  # rest of the configuration is written (#63). Anything else is refused by its shape
  # alone: the value is a source's settings, and may hold its bind password, which no
  # fault message prints (the rule of `Macaw.Auth.Native.Settings`).
  defp source_map(%{} = source), do: {:ok, source}

  defp source_map(source) when is_list(source) do
    if source != [] and Enum.all?(source, &pair?/1) do
      keys = Enum.map(source, &elem(&1, 0))

      if length(Enum.uniq(keys)) == length(keys),
        do: {:ok, Map.new(source)},
        else: {:error, "sources: a source gives one of its keys twice"}
    else
      not_a_source(source)
    end
  end

  defp source_map(other), do: not_a_source(other)

  defp pair?({key, _value}) when is_atom(key) or is_binary(key), do: true
  defp pair?(_), do: false

  defp not_a_source(value),
    do: {:error, "sources: each source must be a map or a keyword list, got #{shape(value)}"}

  # What a value is, never what it holds.
  defp shape(value) when is_list(value), do: "a list"
  defp shape(value) when is_binary(value), do: "a string"
  defp shape(value) when is_integer(value), do: "an integer"
  defp shape(value) when is_float(value), do: "a float"
  defp shape(value) when is_atom(value), do: "an atom"
  defp shape(value) when is_tuple(value), do: "a tuple"
  defp shape(_value), do: "a term of another kind"

  defp unique(name, parsed) do
    if Enum.any?(parsed, &(&1.name == name)),
      do: Settings.fail(name, :name, "is used by two sources"),
      else: :ok
  end

  @doc """
  Reads and parses the application's configuration, and records it for
  this node: `{:ok, config}` or `{:error, message}` naming the fault.
  """
  @spec load() :: {:ok, t()} | {:error, String.t()}
  def load do
    with {:ok, config} <- read(), do: {:ok, put(config)}
  end

  @doc "`load/0`'s configuration; raises `Error` with its message where it errs."
  @spec load!() :: t()
  def load! do
    case load() do
      {:ok, config} -> config
      {:error, message} -> raise Error, message
    end
  end

  @doc """
  The configuration as `get/0` has it, but a fault is `{:error, message}`,
  not raised: for a command line (`mix macaw_auth.user`, a release's
  entry point), which answers it as one line.
  """
  @spec fetch() :: {:ok, t()} | {:error, String.t()}
  def fetch do
    case :persistent_term.get(__MODULE__, nil) do
      nil -> with {:ok, config} <- read(), do: {:ok, put(config)}
      config -> {:ok, config}
    end
  end

  # A function's key is called once here, so one that returns no key refuses boot rather
  # than the first enrollment (#27). A literal key was judged by `parse/2`.
  defp read do
    with {:ok, config} <- parse(Application.get_env(:macaw_auth, Macaw.Auth.Native, [])),
         :ok <- function_key(config.sealing_key) do
      {:ok, config}
    else
      {:error, message} -> {:error, "config :macaw_auth, Macaw.Auth.Native: " <> message}
    end
  end

  defp function_key({_module, _function, _args} = source) do
    with {:ok, _key} <- Seal.key(source), do: :ok
  end

  defp function_key([_ | _] = list) do
    with {:ok, _keys} <- Seal.keys(list), do: :ok
  end

  defp function_key(_literal_or_nil), do: :ok

  @doc "Records a parsed configuration for this node (tests swap it)."
  @spec put(t()) :: t()
  def put(%__MODULE__{} = config) do
    :persistent_term.put(__MODULE__, config)
    config
  end

  @doc "The parsed configuration, read at first use when boot didn't."
  @spec get() :: t()
  def get do
    case :persistent_term.get(__MODULE__, nil) do
      nil -> load!()
      config -> config
    end
  end
end
