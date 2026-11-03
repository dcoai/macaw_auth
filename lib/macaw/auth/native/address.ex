defmodule Macaw.Auth.Native.Address do
  @moduledoc false
  # A client's address as the native backend keeps it (spec/10 §1, #32): what a caller
  # passes as `:remote_ip`, a tuple or a string, parsed and written back by OTP, so one
  # address has one spelling (`::1`, never `0:0:0:0:0:0:0:1`) and nothing but an
  # address is ever stored or counted. A value that isn't an address is no address,
  # `nil`, and said once per node: it means a caller passed something else (a header's
  # raw text, say), which would let a client choose its own key.

  require Logger

  @doc false
  @spec canonical(term()) :: String.t() | nil
  def canonical(nil), do: nil

  def canonical(ip) when is_tuple(ip) do
    case :inet.ntoa(ip) do
      {:error, _} -> refused()
      text -> to_string(text)
    end
  end

  def canonical(ip) when is_binary(ip) and byte_size(ip) <= 64 do
    case :inet.parse_strict_address(String.to_charlist(ip)) do
      {:ok, tuple} -> canonical(tuple)
      {:error, _} -> refused()
    end
  end

  def canonical(_other), do: refused()

  @doc false
  # The throttle's key for an address: an IPv4 address as it is; an IPv6 address by its
  # /64, the smallest network a client is given, so one client can't step through its
  # own prefix to try again (`2001:db8::/64`).
  @spec key(String.t()) :: String.t()
  def key(address) when is_binary(address) do
    case :inet.parse_strict_address(String.to_charlist(address)) do
      {:ok, {a, b, c, d, _, _, _, _}} -> "#{:inet.ntoa({a, b, c, d, 0, 0, 0, 0})}/64"
      _ipv4_or_other -> address
    end
  end

  @doc false
  # Whether an address is the machine's own or a private network's: what a reverse
  # proxy's address is, so a throttle counting it counts every client as one.
  @spec private?(String.t()) :: boolean()
  def private?(address) when is_binary(address) do
    case :inet.parse_strict_address(String.to_charlist(address)) do
      {:ok, {127, _, _, _}} -> true
      {:ok, {10, _, _, _}} -> true
      {:ok, {172, b, _, _}} when b in 16..31 -> true
      {:ok, {192, 168, _, _}} -> true
      {:ok, {169, 254, _, _}} -> true
      {:ok, {0, 0, 0, 0, 0, 0, 0, 1}} -> true
      {:ok, {a, _, _, _, _, _, _, _}} when Bitwise.band(a, 0xFE00) == 0xFC00 -> true
      _ -> false
    end
  end

  defp refused do
    unless :persistent_term.get({__MODULE__, :warned}, false) do
      :persistent_term.put({__MODULE__, :warned}, true)

      Logger.warning(
        "macaw_auth: a :remote_ip that is no address was passed and is counted as none; " <>
          "pass conn.remote_ip (behind a proxy, after Macaw.Plug.ClientIp), never a header's text"
      )
    end

    nil
  end
end
