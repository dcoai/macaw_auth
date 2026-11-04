defmodule Macaw.Auth.Test.MemoryBackend do
  @moduledoc """
  A backend that keeps users and sessions in ETS: the smallest correct
  implementation of `Macaw.Auth.Backend`, which proves the contract, the
  plugs and the hooks without a database. Tokens are stored as SHA-256.

  Its second factor is TOTP (`NimbleTOTP`, ±1 step) with the same replay
  guard as the native backend's: the last accepted step is replaced only
  by a later one, atomically (`:ets.select_replace/2`). No throttle and no
  recovery codes: the kit doesn't ask for them.

  Enrollment owed at sign-in is by ticket, as the native backend's: the
  pending secret travels in a term sealed with `Macaw.Auth.Native.Seal`
  under this backend's own key, ten minutes long, and nothing is stored
  until a code confirms it; the factor's row is inserted only when none
  exists (`:ets.insert_new/2`), so a ticket enrolls once.
  """

  @behaviour Macaw.Auth.Backend
  @behaviour Macaw.Auth.Conformance.Fixtures

  alias Macaw.Auth.{Session, User}
  alias Macaw.Auth.Native.Seal

  @users __MODULE__.Users
  @sessions __MODULE__.Sessions
  @factors __MODULE__.Factors
  @idle 3_600
  @touch_every 300
  @ticket_ttl 600
  @ticket_key :crypto.strong_rand_bytes(32)
  @ticket_aad "memory backend enrollment ticket"

  # ── Fixtures ──────────────────────────────────────────────────────────

  @doc """
  Starts the process that owns the tables, once, from `test_helper.exs`. A table dies with
  its owner, so no test may own one: a table made in a test's process went when that process
  exited, which could be during the next test (#83).
  """
  def start do
    {:ok, _owner} =
      Agent.start(
        fn ->
          for t <- [@users, @sessions, @factors], do: :ets.new(t, [:named_table, :public, :set])
        end,
        name: __MODULE__.TableOwner
      )

    :ok
  end

  @impl Macaw.Auth.Conformance.Fixtures
  def reset! do
    for t <- [@users, @sessions, @factors], do: :ets.delete_all_objects(t)
    :ok
  end

  @impl Macaw.Auth.Conformance.Fixtures
  def user!(attrs) do
    n = System.unique_integer([:positive])
    password = "correct horse #{n}"

    user = %User{
      id: n,
      username: Map.get(attrs, :username, "user#{n}"),
      roles: Map.get(attrs, :roles, ["viewer"]),
      source: "local",
      second_factor: Map.get(attrs, :second_factor, :none),
      must_change_password: Map.get(attrs, :must_change_password, false)
    }

    :ets.insert(@users, {user.username, user, :crypto.hash(:sha256, password)})
    {user, %{username: user.username, password: password}}
  end

  @impl Macaw.Auth.Conformance.Fixtures
  def disable!(%User{username: name}) do
    [{^name, user, hash}] = :ets.lookup(@users, name)
    :ets.insert(@users, {name, %{user | disabled: true}, hash})
    :ok
  end

  @impl Macaw.Auth.Conformance.Fixtures
  def delete!(%User{username: name}) do
    :ets.delete(@users, name)
    :ok
  end

  @doc "Changes a user's fields (`:roles`, `:must_change_password`), as an admin would."
  def update_user!(%User{username: name}, changes) do
    [{^name, user, hash}] = :ets.lookup(@users, name)
    :ets.insert(@users, {name, struct!(user, changes), hash})
    :ok
  end

  @impl Macaw.Auth.Conformance.Fixtures
  def enroll_second_factor!(%User{username: name, id: id}) do
    secret = NimbleTOTP.secret()
    # Confirmed with the previous step's code, so the current one is unspent.
    :ets.insert(@factors, {id, secret, step(System.os_time(:second)) - 1})
    [{^name, user, hash}] = :ets.lookup(@users, name)
    :ets.insert(@users, {name, %{user | second_factor: :enrolled}, hash})
    fn -> NimbleTOTP.verification_code(secret) end
  end

  defp step(seconds), do: div(seconds, 30)

  @impl Macaw.Auth.Conformance.Fixtures
  def idle_seconds, do: @idle

  @doc """
  Moves session `id`'s last use `seconds` into the past, as if it had sat
  unused that long: a request on the real clock then finds a touch due.
  """
  def age_session!(id, seconds) do
    {h, s} = Enum.find(:ets.tab2list(@sessions), fn {_, s} -> s.id == id end)
    :ets.insert(@sessions, {h, %{s | last_used_at: DateTime.add(s.last_used_at, -seconds)}})
    :ok
  end

  @doc """
  Gives session `id` the bound on its age `at`, as a backend with one
  reports it (`expires_at`, #31): what the remember cookie lives by.
  """
  def expire_at!(id, at) do
    {h, s} = Enum.find(:ets.tab2list(@sessions), fn {_, s} -> s.id == id end)
    :ets.insert(@sessions, {h, %{s | expires_at: at}})
    :ok
  end

  @impl Macaw.Auth.Conformance.Fixtures
  def stored_session_values,
    do: for({hash, _session} <- :ets.tab2list(@sessions), do: hash)

  # ── Backend ───────────────────────────────────────────────────────────

  @impl Macaw.Auth.Backend
  def authenticate(%{username: name, password: password}, _opts)
      when is_binary(name) and is_binary(password) do
    given = :crypto.hash(:sha256, password)

    case :ets.lookup(@users, name) do
      [{_, user, hash}] ->
        # A disabled user is told so only with the right password, so
        # disabled accounts can't be probed (spec 01 §2.1).
        cond do
          not Plug.Crypto.secure_compare(hash, given) -> {:error, :invalid_credentials}
          user.disabled -> {:error, :disabled}
          true -> {:ok, user}
        end

      [] ->
        # The same work as a wrong password, so an unknown user takes the same time.
        Plug.Crypto.secure_compare(given, :crypto.hash(:sha256, "no such user"))
        {:error, :invalid_credentials}
    end
  end

  # Credentials of any other shape are a refusal, never a raise (the kit's #36).
  def authenticate(_credentials, _opts), do: {:error, :invalid_credentials}

  # A user deleted since signing in gets no session.
  @impl Macaw.Auth.Backend
  def create_session(%User{} = user, opts) do
    case user_by_id(user.id) do
      nil -> {:error, :invalid}
      _user -> start_session(user, opts)
    end
  end

  defp start_session(user, opts) do
    token = :crypto.strong_rand_bytes(32)
    now = Keyword.get_lazy(opts, :now, &DateTime.utc_now/0)

    session = %Session{
      id: System.unique_integer([:positive, :monotonic]),
      user_id: user.id,
      created_at: now,
      last_used_at: now,
      remote_ip: Keyword.get(opts, :remote_ip),
      user_agent: Keyword.get(opts, :user_agent),
      second_factor_passed: Keyword.get(opts, :second_factor_passed, true)
    }

    :ets.insert(@sessions, {:crypto.hash(:sha256, token), session})
    {:ok, token, session}
  end

  @impl Macaw.Auth.Backend
  def fetch_session(token, opts) do
    case :ets.lookup(@sessions, :crypto.hash(:sha256, token)) do
      [{hash, session}] -> validate(hash, session, opts)
      [] -> {:error, :invalid}
    end
  end

  @impl Macaw.Auth.Backend
  def fetch_session_by_id(id, opts) do
    case Enum.find(:ets.tab2list(@sessions), fn {_, s} -> s.id == id end) do
      {hash, session} -> validate(hash, session, opts)
      nil -> {:error, :invalid}
    end
  end

  defp validate(hash, session, opts) do
    now = Keyword.get_lazy(opts, :now, &DateTime.utc_now/0)
    user = user_by_id(session.user_id)
    idle = DateTime.diff(now, session.last_used_at)

    cond do
      user == nil or user.disabled ->
        :ets.delete(@sessions, hash)
        {:error, :disabled}

      idle > @idle ->
        :ets.delete(@sessions, hash)
        {:error, :expired}

      Keyword.get(opts, :touch, false) and idle >= @touch_every ->
        session = %{session | last_used_at: now}
        :ets.insert(@sessions, {hash, session})
        {:ok, user, session}

      true ->
        {:ok, user, session}
    end
  end

  @impl Macaw.Auth.Backend
  def session_idle_seconds(_opts), do: @idle

  # Nothing to check: its users, sessions and idle limit are its own.
  @impl Macaw.Auth.Backend
  def check_config! do
    if :persistent_term.get({__MODULE__, :broken}, false),
      do: raise(ArgumentError, "the memory backend's configuration is broken (break_config!/0)"),
      else: :ok
  end

  @impl Macaw.Auth.Conformance.Fixtures
  def break_config! do
    :persistent_term.put({__MODULE__, :broken}, true)
    fn -> :persistent_term.erase({__MODULE__, :broken}) && :ok end
  end

  @impl Macaw.Auth.Backend
  def list_sessions(user_id, _opts) do
    for({_, s} <- :ets.tab2list(@sessions), s.user_id == user_id, do: s)
    |> Enum.sort_by(& &1.id, :desc)
  end

  @impl Macaw.Auth.Backend
  def revoke_sessions({:user, user_id}, opts) do
    except = Keyword.get(opts, :except)

    gone =
      for {h, s} <- :ets.tab2list(@sessions), s.user_id == user_id, s.id != except, do: {h, s.id}

    Enum.each(gone, fn {h, _} -> :ets.delete(@sessions, h) end)
    {user_id, Enum.map(gone, &elem(&1, 1))}
  end

  def revoke_sessions(id, _opts) do
    case Enum.find(:ets.tab2list(@sessions), fn {_, s} -> s.id == id end) do
      {h, s} ->
        :ets.delete(@sessions, h)
        {s.user_id, [id]}

      nil ->
        {nil, []}
    end
  end

  @impl Macaw.Auth.Backend
  def complete_step(id, step, _opts) do
    case Enum.find(:ets.tab2list(@sessions), fn {_, s} -> s.id == id end) do
      {h, s} ->
        :ets.insert(@sessions, {h, with_step(s, step)})
        :ok

      nil ->
        {:error, :invalid}
    end
  end

  @impl Macaw.Auth.Backend
  def change_password(user_id, password, opts) do
    case Enum.find(:ets.tab2list(@users), fn {_, u, _} -> u.id == user_id end) do
      nil ->
        {:error, :not_found}

      _found when not is_binary(password) or password == "" ->
        {:error, :no_password}

      {name, user, hash} ->
        if proven?(user, hash, Keyword.get(opts, :current)) do
          :ets.insert(
            @users,
            {name, %{user | must_change_password: false}, :crypto.hash(:sha256, password)}
          )

          {_, ids} = revoke_sessions({:user, user_id}, except: Keyword.get(opts, :except))

          if Keyword.get(opts, :announce, true),
            do: Macaw.Auth.announce_revoked(user_id, ids),
            else: :ok
        else
          {:error, :invalid_credentials}
        end
    end
  end

  # `lax_password_change/0` makes this test's process a backend that takes a session's word
  # for it, so a test can show the kit fails such a backend.
  defp proven?(user, hash, current) do
    cond do
      Process.get(:lax_password_change, false) -> true
      current == :owed -> user.must_change_password
      is_binary(current) -> :crypto.hash(:sha256, current) == hash
      true -> false
    end
  end

  @doc "Makes this test's process a backend that accepts a change with no proof."
  def lax_password_change, do: Process.put(:lax_password_change, true)

  defp with_step(s, :second_factor), do: %{s | second_factor_passed: true}

  defp with_step(s, step), do: %{s | completed_steps: Enum.uniq([step | s.completed_steps])}

  @impl Macaw.Auth.Backend
  def verify_second_factor(session_id, code, opts) do
    with {:ok, user, _session} <- fetch_session_by_id(session_id, touch: false),
         [{_, secret, last}] <- :ets.lookup(@factors, user.id),
         {:ok, step} <- matching_step(secret, code, opts, last),
         1 <-
           :ets.select_replace(@factors, [
             {{user.id, secret, :"$1"}, [{:<, :"$1", step}], [{{user.id, secret, step}}]}
           ]) do
      complete_step(session_id, :second_factor, opts)
    else
      {:error, reason} when reason in [:invalid, :expired, :disabled] -> {:error, reason}
      _ -> {:error, :invalid_code}
    end
  end

  defp matching_step(secret, code, opts, last) when is_binary(code) do
    now = Keyword.get_lazy(opts, :now, &DateTime.utc_now/0) |> DateTime.to_unix()

    Enum.find_value([-1, 0, 1], :error, fn offset ->
      step = step(now) + offset

      if step > last and
           Plug.Crypto.secure_compare(NimbleTOTP.verification_code(secret, time: step * 30), code),
         do: {:ok, step}
    end)
  end

  defp matching_step(_secret, _code, _opts, _last), do: :error

  @impl Macaw.Auth.Backend
  def enrollment_ticket(%User{} = user, opts) do
    case user_by_id(user.id) do
      %User{second_factor: :required, disabled: false} = owing ->
        term = %{
          account_id: owing.id,
          purpose: :owed,
          issued_at: unix(opts),
          secret: NimbleTOTP.secret()
        }

        {:ok, Seal.seal(:erlang.term_to_binary(term), @ticket_key, @ticket_aad)}

      _not_owing ->
        {:error, :invalid}
    end
  end

  @impl Macaw.Auth.Backend
  def enrollment(ticket, opts) do
    with {:ok, %{secret: secret}, user} <- open_ticket(ticket, opts) do
      label = "Memory:" <> user.username
      {:ok, %{secret: secret, uri: NimbleTOTP.otpauth_uri(label, secret, issuer: "Memory")}}
    end
  end

  @impl Macaw.Auth.Backend
  def enroll_second_factor(ticket, code, opts) do
    with {:ok, %{secret: secret}, user} <- open_ticket(ticket, opts),
         {:ok, step} <- confirming_step(secret, code, opts) do
      if :ets.insert_new(@factors, {user.id, secret, step}) do
        enrolled = %{user | second_factor: :enrolled}
        [{name, _user, hash}] = :ets.lookup(@users, user.username)
        :ets.insert(@users, {name, enrolled, hash})
        {:ok, enrolled, []}
      else
        {:error, :invalid_ticket}
      end
    end
  end

  defp confirming_step(secret, code, opts) do
    case matching_step(secret, code, opts, -1) do
      {:ok, step} -> {:ok, step}
      :error -> {:error, :invalid_code}
    end
  end

  defp open_ticket(ticket, opts) when is_binary(ticket) do
    with {:ok, plain} <- Seal.unseal(ticket, @ticket_key, @ticket_aad),
         %{account_id: id, purpose: :owed, issued_at: at} = term <-
           :erlang.binary_to_term(plain, [:safe]),
         true <- unix(opts) < at + @ticket_ttl,
         %User{second_factor: :required, disabled: false} = user <- user_by_id(id) do
      {:ok, term, user}
    else
      _refused -> {:error, :invalid_ticket}
    end
  end

  defp open_ticket(_ticket, _opts), do: {:error, :invalid_ticket}

  defp unix(opts), do: opts |> Keyword.get_lazy(:now, &DateTime.utc_now/0) |> DateTime.to_unix()

  defp user_by_id(id) do
    Enum.find_value(:ets.tab2list(@users), fn {_, u, _} -> if u.id == id, do: u end)
  end
end
