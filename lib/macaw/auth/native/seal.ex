defmodule Macaw.Auth.Native.Seal do
  @moduledoc """
  Sealing: what the native backend stores that must not be read back from
  the table (a TOTP secret), and what it hands the client to bring back
  (an enrollment ticket, `Macaw.Auth.Native.Ticket`), is sealed with
  AES-256-GCM, OTP's `:crypto`, under a key from the configuration
  (`sealing_key:`, `Macaw.Auth.Native.Config`).

  - **The key.** `sealing_key` is a binary of at least 32 bytes, or
    `{module, function, args}` returning one, called at each use (so a
    host can keep it in its data directory, or derive it from its
    `secret_key_base`, without this library depending on how), and
    checked to be defined before it is called: one that isn't is an
    error naming the function, never its arguments (#64). Pass the
    function a name to look up, never the secret itself. It is
    never logged and never in telemetry; the configuration's `inspect`
    leaves it out. A missing or short key is `Macaw.Auth.Native.SealingKeyError`
    at first use, naming the fault and never the value.
  - **Derived, not used as is.** The AES key is HMAC-SHA256 of a fixed
    label under the configured key, so a host may pass a longer secret it
    also uses elsewhere (its `secret_key_base`) and the two uses never
    share a key.
  - **A key of its own for recovery codes.** `recovery_key/1` is HMAC-SHA256
    of another label under the same configured key, and `recovery_hash/2`
    keys a code's hash with it (#61): a recovery code is 50 bits, too few
    to survive an offline search of a copied table unkeyed.
  - **Bound to its row.** Each sealed value carries associated data (the
    purpose and the user's id), so a sealed secret copied onto another
    user's row does not unseal there.
  - **The format.** `<<1, iv::12 bytes, tag::16 bytes, ciphertext>>`, the
    first byte a version, so a later scheme can be told apart. A fresh
    random IV for every seal.

  `unseal/3` returns `{:error, :wrong_key}` for anything that fails to
  authenticate: a different key, a tampered value, another row's value.
  """

  @version 1
  @label "macaw_auth sealing v1"
  @recovery_label "macaw_auth recovery_code"
  @min_bytes 32

  @type key_source :: binary() | {module(), atom(), list()} | nil

  @doc "The smallest key accepted, in bytes."
  @spec min_bytes() :: pos_integer()
  def min_bytes, do: @min_bytes

  @doc """
  The AES key from the configured `sealing_key`: `{:ok, key}`, or
  `{:error, message}` when it is missing, short, or its function returns
  something that isn't a key. The configuration calls it at boot for a
  function's key (#27), so a key that can't be had refuses boot.
  """
  @spec key(key_source()) :: {:ok, binary()} | {:error, String.t()}
  def key(source), do: with({:ok, secret} <- secret(source), do: {:ok, derive(secret, @label)})

  @doc """
  The key recovery codes are hashed under, from the configured
  `sealing_key`: `{:ok, key}`, or `{:error, message}` as `key/1` errs.
  """
  @spec recovery_key(key_source()) :: {:ok, binary()} | {:error, String.t()}
  def recovery_key(source),
    do: with({:ok, secret} <- secret(source), do: {:ok, derive(secret, @recovery_label)})

  @doc "A normalized recovery code's stored hash, under `recovery_key/1`'s key."
  @spec recovery_hash(binary(), binary()) :: binary()
  def recovery_hash(code, key) when byte_size(key) == 32,
    do: :crypto.mac(:hmac, :sha256, key, code)

  # The configured secret, whichever form it takes, judged.
  defp secret(nil) do
    {:error,
     "sealing_key is not set; the second factor's secrets are sealed with it (a binary " <>
       "of at least #{@min_bytes} bytes, or {module, function, args} returning one)"}
  end

  defp secret({module, function, args} = source)
       when is_atom(module) and is_atom(function) and is_list(args) do
    if defined?(source) do
      case apply(module, function, args) do
        key when is_binary(key) and byte_size(key) >= @min_bytes ->
          {:ok, key}

        _ ->
          {:error,
           "sealing_key #{describe(source)} did not return a binary of at least #{@min_bytes} bytes"}
      end
    else
      {:error, "sealing_key #{describe(source)} is not defined"}
    end
  end

  defp secret(key) when is_binary(key) and byte_size(key) >= @min_bytes, do: {:ok, key}

  defp secret(_short), do: {:error, "sealing_key must be at least #{@min_bytes} bytes"}

  @doc """
  `key/1`'s key, raising `Macaw.Auth.Native.SealingKeyError` with its
  message where it errs.
  """
  @spec key!(key_source()) :: binary()
  def key!(source) do
    case key(source) do
      {:ok, key} ->
        key

      {:error, message} ->
        raise Macaw.Auth.Native.SealingKeyError,
              "config :macaw_auth, Macaw.Auth.Native: " <> message
    end
  end

  # Checked before it is applied (#64): applying an undefined one raises
  # `UndefinedFunctionError`, whose report prints the call, its arguments included.
  defp defined?({module, function, args}),
    do: Code.ensure_loaded?(module) and function_exported?(module, function, length(args))

  # The function's name, never its arguments: they may hold a secret.
  defp describe({module, function, args}),
    do: "#{inspect(module)}.#{function}/#{length(args)}"

  defp derive(secret, label), do: :crypto.mac(:hmac, :sha256, secret, label)

  @doc "Seals `plaintext` under `key` (from `key!/1`), bound to `aad`."
  @spec seal(binary(), binary(), binary()) :: binary()
  def seal(plaintext, key, aad) when byte_size(key) == 32 do
    iv = :crypto.strong_rand_bytes(12)
    {ciphertext, tag} = :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, plaintext, aad, true)
    <<@version, iv::binary-12, tag::binary-16, ciphertext::binary>>
  end

  @doc "Unseals: `{:ok, plaintext}`, or `{:error, :wrong_key}` when it doesn't authenticate."
  @spec unseal(binary(), binary(), binary()) :: {:ok, binary()} | {:error, :wrong_key}
  def unseal(<<@version, iv::binary-12, tag::binary-16, ciphertext::binary>>, key, aad)
      when byte_size(key) == 32 do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, aad, tag, false) do
      plaintext when is_binary(plaintext) -> {:ok, plaintext}
      :error -> {:error, :wrong_key}
    end
  end

  def unseal(_other, _key, _aad), do: {:error, :wrong_key}
end

defmodule Macaw.Auth.Native.SealingKeyError do
  @moduledoc """
  The sealing key is missing, too short, or not the one a stored value was
  sealed with. The message names the fault, never the key.
  """
  defexception [:message]
end
