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
  - **A list rotates it** (#62). `sealing_key` may be a list of keys, each
    of those forms, the current one first: a seal uses the first, and
    `unseal/3` reads under any, so a key can change with nothing stored
    made unreadable. `keys/1` and `recovery_keys/1` give every one.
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
  - **The format.** `<<2, key id::4 bytes, iv::12 bytes, tag::16 bytes,
    ciphertext>>`, the first byte a version, the key id (`key_id/1`) saying
    which key it is under, so `unseal/3` tries that one. A fresh random IV
    for every seal. Format 1, the same without the key id, is what an
    earlier release wrote: it is read, trying each key, and never written.

  `unseal/3` returns `{:error, :wrong_key}` for anything that fails to
  authenticate: a different key, a tampered value, another row's value.
  """

  @label "macaw_auth sealing v1"
  @key_id_label "macaw_auth key id"
  @recovery_label "macaw_auth recovery_code"
  @min_bytes 32
  @list_fault "sealing_key must be one key or a non-empty list of keys, the current one first"

  @type one_key :: binary() | {module(), atom(), list()}
  @type key_source :: one_key() | [one_key()] | nil

  @doc "The smallest key accepted, in bytes."
  @spec min_bytes() :: pos_integer()
  def min_bytes, do: @min_bytes

  @doc """
  The current AES key from the configured `sealing_key` (a list's first):
  `{:ok, key}`, or `{:error, message}` when it is missing, short, or its
  function returns something that isn't a key. The configuration reads every
  listed key at boot where one is a function (#27), so a key that can't be
  had refuses boot.
  """
  @spec key(key_source()) :: {:ok, binary()} | {:error, String.t()}
  def key(source), do: with({:ok, [key | _]} <- keys(source), do: {:ok, key})

  @doc "Every AES key, the current one first: `{:ok, keys}`, or `{:error, message}` as `key/1` errs."
  @spec keys(key_source()) :: {:ok, [binary(), ...]} | {:error, String.t()}
  def keys(source), do: derived(source, @label)

  @doc """
  The current key recovery codes are hashed under, from the configured
  `sealing_key`: `{:ok, key}`, or `{:error, message}` as `key/1` errs.
  """
  @spec recovery_key(key_source()) :: {:ok, binary()} | {:error, String.t()}
  def recovery_key(source), do: with({:ok, [key | _]} <- recovery_keys(source), do: {:ok, key})

  @doc "Every key a recovery code may be hashed under, the current one first."
  @spec recovery_keys(key_source()) :: {:ok, [binary(), ...]} | {:error, String.t()}
  def recovery_keys(source), do: derived(source, @recovery_label)

  @doc """
  A derived key's id: the first 4 bytes of HMAC-SHA256 of a fixed label under
  it. Says which key a value is under, and shows nothing of the key.
  """
  @spec key_id(binary()) :: <<_::32>>
  def key_id(key) when byte_size(key) == 32,
    do: binary_part(:crypto.mac(:hmac, :sha256, key, @key_id_label), 0, 4)

  @doc "A normalized recovery code's stored hash, under `recovery_key/1`'s key."
  @spec recovery_hash(binary(), binary()) :: binary()
  def recovery_hash(code, key) when byte_size(key) == 32,
    do: :crypto.mac(:hmac, :sha256, key, code)

  defp derived(source, label) do
    with {:ok, secrets} <- secrets(source), do: {:ok, Enum.map(secrets, &derive(&1, label))}
  end

  # Every configured secret, whichever form each takes, judged: a fault in any is a fault,
  # so a list with a bad key is seen at once and not when a row under it is reached.
  defp secrets([_ | _] = list) do
    if List.improper?(list) do
      {:error, @list_fault}
    else
      Enum.reduce_while(list, {:ok, []}, fn source, {:ok, secrets} ->
        case one(source) do
          {:ok, secret} -> {:cont, {:ok, secrets ++ [secret]}}
          {:error, _message} = fault -> {:halt, fault}
        end
      end)
    end
  end

  defp secrets([]), do: {:error, @list_fault}
  defp secrets(source), do: with({:ok, secret} <- one(source), do: {:ok, [secret]})

  defp one(nil) do
    {:error,
     "sealing_key is not set; the second factor's secrets are sealed with it (a binary " <>
       "of at least #{@min_bytes} bytes, or {module, function, args} returning one)"}
  end

  defp one({module, function, args} = source)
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

  defp one(key) when is_binary(key) and byte_size(key) >= @min_bytes, do: {:ok, key}

  defp one(_short), do: {:error, "sealing_key must be at least #{@min_bytes} bytes"}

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
    <<2, key_id(key)::binary-4, iv::binary-12, tag::binary-16, ciphertext::binary>>
  end

  @doc """
  Unseals under `key`, or under whichever of a list of keys it is sealed with:
  `{:ok, plaintext}`, or `{:error, :wrong_key}` when it doesn't authenticate.
  """
  @spec unseal(binary(), binary() | [binary()], binary()) ::
          {:ok, binary()} | {:error, :wrong_key}
  def unseal(sealed, key, aad) when is_binary(key), do: unseal(sealed, [key], aad)

  def unseal(<<2, id::binary-4, iv::binary-12, tag::binary-16, ciphertext::binary>>, keys, aad) do
    keys |> Enum.filter(&(key_id(&1) == id)) |> open(iv, tag, ciphertext, aad)
  end

  def unseal(<<1, iv::binary-12, tag::binary-16, ciphertext::binary>>, keys, aad),
    do: open(keys, iv, tag, ciphertext, aad)

  def unseal(_other, _keys, _aad), do: {:error, :wrong_key}

  @doc """
  The derived key among `keys` that `sealed` is under, bound to `aad`, or `nil`
  when none reads it: what a report of sealed rows asks.
  """
  @spec under(binary(), [binary()], binary()) :: binary() | nil
  def under(sealed, keys, aad),
    do: Enum.find(keys, &match?({:ok, _}, unseal(sealed, &1, aad)))

  @doc "Whether `sealed` carries `key`'s id: a value in format 2, under that key."
  @spec carries?(binary(), binary()) :: boolean()
  def carries?(<<2, id::binary-4, _rest::binary>>, key), do: id == key_id(key)
  def carries?(_other, _key), do: false

  defp open(keys, iv, tag, ciphertext, aad) do
    Enum.find_value(keys, {:error, :wrong_key}, fn key ->
      case :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, ciphertext, aad, tag, false) do
        plaintext when is_binary(plaintext) -> {:ok, plaintext}
        :error -> nil
      end
    end)
  end
end

defmodule Macaw.Auth.Native.SealingKeyError do
  @moduledoc """
  The sealing key is missing, too short, or not the one a stored value was
  sealed with. The message names the fault, never the key.
  """
  defexception [:message]
end
