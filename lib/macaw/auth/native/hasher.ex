defmodule Macaw.Auth.Native.Hasher do
  @moduledoc """
  How `Macaw.Auth.Native` hashes passwords: a behavior with two
  implementations, `Macaw.Auth.Native.Hasher.Bcrypt` and
  `Macaw.Auth.Native.Hasher.Argon2`. Each library is an optional
  dependency, and each implementation is compiled only when its library is,
  so a host carries only the NIF it chose.

      config :macaw_auth, Macaw.Auth.Native, hasher: Macaw.Auth.Native.Hasher.Argon2

  The default is Bcrypt. A configured hasher whose library is missing is
  refused when the configuration is read (`Macaw.Auth.Native.Config`),
  naming the dependency to add, never at the first sign-in.

  **Rehashing.** A stored hash is replaced at a successful sign-in when it
  `needs_rehash?/2`: made with other parameters (a raised bcrypt cost), or
  by the other algorithm. A hash carries its algorithm's prefix, so moving
  from bcrypt to argon2 needs no flag day: a bcrypt hash still verifies
  with bcrypt (when `:bcrypt_elixir` is still loaded) and is rehashed with
  argon2 on that user's next sign-in.

  **No enumeration.** `no_user_verify/0` spends a verification's time and
  returns false, so refusing an unknown user takes as long as refusing a
  wrong password.

  **What a password may hold** (`password_fault/2`, #26): never a NUL byte,
  for any hasher (bcrypt stops reading at one, so `"abc\0zzz"` would be
  `"abc"`), and at most the hasher's `max_bytes/0` (bcrypt reads 72 and
  ignores the rest; argon2 has no limit). A password breaking either is
  refused when it is set, never silently shortened.
  """

  @doc "A new hash of `password`, with the configured parameters."
  @callback hash(password :: String.t()) :: String.t()

  @doc "Whether `password` matches `hash` (constant time)."
  @callback verify(password :: String.t(), hash :: String.t()) :: boolean()

  @doc "Spends a verification's time and returns false."
  @callback no_user_verify() :: false

  @doc "Whether `hash`, one of this algorithm's, was made with other parameters than now."
  @callback needs_rehash?(hash :: String.t()) :: boolean()

  @doc "Whether `hash` is one of this algorithm's (by its prefix)."
  @callback owns?(hash :: String.t()) :: boolean()

  @doc "The most bytes of a password this algorithm reads, or `:infinity`."
  @callback max_bytes() :: pos_integer() | :infinity

  @known [Macaw.Auth.Native.Hasher.Bcrypt, Macaw.Auth.Native.Hasher.Argon2]

  @doc """
  Whether `module` can hash here: compiled (its library is loaded) and
  implementing this behavior, every callback of it. `:ok` or
  `{:error, message}`.
  """
  @spec check(module()) :: :ok | {:error, String.t()}
  def check(module) when is_atom(module) do
    cond do
      Code.ensure_loaded?(module) and hasher?(module) ->
        :ok

      module == Macaw.Auth.Native.Hasher.Bcrypt ->
        {:error, missing(module, ~s({:bcrypt_elixir, "~> 3.2"}))}

      module == Macaw.Auth.Native.Hasher.Argon2 ->
        {:error, missing(module, ~s({:argon2_elixir, "~> 4.1"}))}

      true ->
        {:error, "hasher: #{inspect(module)} is not a Macaw.Auth.Native.Hasher"}
    end
  end

  def check(other), do: {:error, "hasher: must be a module, got #{inspect(other)}"}

  # Every callback, not just `hash/1`: a module that only hashes would fail
  # at the first sign-in instead of at boot.
  defp hasher?(module) do
    Enum.all?(__MODULE__.behaviour_info(:callbacks), fn {name, arity} ->
      function_exported?(module, name, arity)
    end)
  end

  defp missing(module, dep),
    do: "hasher: #{inspect(module)} needs its library; add #{dep} to the host's deps"

  @doc """
  Verifies `password` against a stored `hash` with whichever available
  algorithm made it. A hash no available algorithm owns (or none at all)
  spends the configured hasher's time and is false.
  """
  @spec verify(module(), String.t(), String.t() | nil) :: boolean()
  def verify(configured, password, hash) when is_binary(hash) do
    case owner(configured, hash) do
      {:ok, module} -> module.verify(password, hash) or spent(configured, hash)
      :error -> configured.no_user_verify()
    end
  end

  def verify(configured, _password, nil), do: configured.no_user_verify()

  # A refusal pays at least the configured hasher's work (#28): a hash made by another
  # algorithm, or at other parameters (a legacy row), may be cheaper to check than the
  # configured one an unknown name spends, which would tell the two apart. Such a
  # refusal spends a configured verification too: longer than an unknown name's, never
  # shorter. A hash at the configured parameters already cost what it should.
  defp spent(configured, hash) do
    if needs_rehash?(configured, hash), do: configured.no_user_verify(), else: false
  end

  @doc """
  Whether `password` may be set under `hasher`: `:ok`, or `{:error,
  :password_nul}` for a NUL byte, `{:error, :password_too_long}` past the
  hasher's `max_bytes/0`.
  """
  @spec password_fault(module(), String.t()) ::
          :ok | {:error, :password_nul | :password_too_long}
  def password_fault(hasher, password) when is_binary(password) do
    cond do
      String.contains?(password, <<0>>) ->
        {:error, :password_nul}

      hasher.max_bytes() != :infinity and byte_size(password) > hasher.max_bytes() ->
        {:error, :password_too_long}

      true ->
        :ok
    end
  end

  @doc "A password fault (`password_fault/2`) as a person reads it."
  @spec words(:password_nul | :password_too_long, module()) :: String.t()
  def words(:password_nul, _hasher), do: "must not contain a NUL byte"

  def words(:password_too_long, hasher),
    do: "must be at most #{hasher.max_bytes()} bytes (#{inspect(hasher)} reads no more)"

  @doc "Whether `hash` should be replaced by a `configured` one."
  @spec needs_rehash?(module(), String.t()) :: boolean()
  def needs_rehash?(configured, hash),
    do: not configured.owns?(hash) or configured.needs_rehash?(hash)

  # The configured hasher first, then any other available one.
  defp owner(configured, hash) do
    case Enum.find([configured | @known], &(check(&1) == :ok and &1.owns?(hash))) do
      nil -> :error
      module -> {:ok, module}
    end
  end
end
