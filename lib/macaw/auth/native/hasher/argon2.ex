if Code.ensure_loaded?(Argon2) do
  defmodule Macaw.Auth.Native.Hasher.Argon2 do
    @moduledoc """
    Argon2 (`:argon2_elixir`), compiled only when that library is loaded.
    The parameters are argon2_elixir's own settings (`config :argon2_elixir,
    t_cost: 3, m_cost: 16, parallelism: 4, argon2_type: 2`); a hash made
    with others is rehashed at sign-in.
    """

    @behaviour Macaw.Auth.Native.Hasher

    @impl true
    def hash(password), do: Argon2.hash_pwd_salt(password)

    # A hash of argon2's shape only reaches argon2_elixir, which raises on one it can't
    # decode (#58): anything else is false, and `Macaw.Auth.Native.Hasher.verify/3` then
    # spends the configured hasher's work as for any hash no algorithm reads.
    @impl true
    def verify(password, hash) do
      if well_formed?(hash), do: Argon2.verify_pass(password, hash), else: false
    end

    @doc false
    # The PHC string argon2_elixir reads: `$argon2(d|i|id)$[v=N$]m=M,t=T,p=P$salt$digest`,
    # the salt (at least 8 bytes) and digest (at least 4) unpadded base64, and the costs in
    # bounds a stored hash could have been made with, so a row can't make a check
    # allocate without limit (m is in KiB: at most 4 GiB).
    @spec well_formed?(term()) :: boolean()
    def well_formed?(hash) when is_binary(hash) do
      case String.split(hash, "$") do
        ["", type, "v=" <> v, params, salt, digest] ->
          version?(v) and phc?(type, params, salt, digest)

        ["", type, params, salt, digest] ->
          phc?(type, params, salt, digest)

        _ ->
          false
      end
    end

    def well_formed?(_hash), do: false

    defp version?(v), do: v =~ ~r/\A[0-9]{1,3}\z/

    defp phc?(type, params, salt, digest) do
      type in ~w(argon2d argon2i argon2id) and costs?(params) and bytes(salt, 8) and
        bytes(digest, 4)
    end

    defp costs?(params) do
      case Regex.run(~r/\Am=([0-9]{1,7}),t=([0-9]{1,4}),p=([0-9]{1,3})\z/, params) do
        [_, m, t, p] ->
          String.to_integer(m) in 8..4_194_304 and String.to_integer(t) in 1..1000 and
            String.to_integer(p) in 1..255

        nil ->
          false
      end
    end

    defp bytes(text, min) do
      case Base.decode64(text, padding: false) do
        {:ok, raw} -> byte_size(raw) >= min and Base.encode64(raw, padding: false) == text
        :error -> false
      end
    end

    @impl true
    def no_user_verify, do: Argon2.no_user_verify()

    # "$argon2id$v=19$m=65536,t=3,p=4$salt$hash": the type and parameters.
    @impl true
    def needs_rehash?(hash) do
      case String.split(hash, "$") do
        ["", type, _version, params | _] -> {type, params} != expected()
        _ -> true
      end
    end

    @impl true
    def owns?(hash), do: String.starts_with?(hash, "$argon2")

    @impl true
    def max_bytes, do: :infinity

    defp expected do
      type = Enum.at(~w(argon2d argon2i argon2id), setting(:argon2_type, 2))

      params =
        "m=#{Integer.pow(2, setting(:m_cost, 16))},t=#{setting(:t_cost, 3)}," <>
          "p=#{setting(:parallelism, 4)}"

      {type, params}
    end

    defp setting(key, default), do: Application.get_env(:argon2_elixir, key, default)
  end
end
