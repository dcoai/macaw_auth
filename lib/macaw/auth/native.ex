defmodule Macaw.Auth.Native do
  @moduledoc """
  The native backend: users and sessions in the host's database,
  passwords checked by a chain of sources (local password hashes, LDAP
  directories), sign-in failures throttled.

      config :macaw_auth, backend: Macaw.Auth.Native
      config :macaw_auth, Macaw.Auth.Native,
        repo: MyApp.Repo,
        sources: [%{type: :password}, %{type: :ldap, name: "nas", ...}],
        session_idle_days: 14

  and `mix macaw_auth.gen.migration` for the tables. The pieces:

  - `Macaw.Auth.Native.Config`: the configuration, parsed once, every
    fault named;
  - `Macaw.Auth.Native.Source`: the chain (the first source that knows the
    user decides) and its two sources, `Password` and `Ldap`;
  - `Macaw.Auth.Native.Provision`: directory users' rows, made at their
    first sign-in and their roles re-derived at every one;
  - `Macaw.Auth.Native.Hasher`: bcrypt or argon2, rehashing at sign-in;
  - `Macaw.Auth.Native.Throttle`: backoff after repeated failures, per
    account and per client address, kept in the database;
  - `Macaw.Auth.Native.Sessions`: hashed session tokens, idle expiry,
    steps;
  - `Macaw.Auth.Native.Totp`: the second factor, TOTP and recovery codes,
    its secret sealed at rest (`Macaw.Auth.Native.Seal`), an enrollment
    carried by a sealed ticket (`Macaw.Auth.Native.Ticket`);
  - `Macaw.Auth.Native.UserRecord`, `Macaw.Auth.Native.SessionRecord`,
    `Macaw.Auth.Native.RecoveryCodeRecord` and
    `Macaw.Auth.Native.ThrottleRecord`: the `macaw_auth_users`,
    `macaw_auth_sessions`, `macaw_auth_recovery_codes` and
    `macaw_auth_throttle` schemas.

  **One refusal.** Whatever a source's reason, the caller sees
  `:invalid_credentials`, or `:disabled` for a disabled user who gave
  the right password, or `:throttled` while a wait runs. The specific
  reason, and the source, go to telemetry
  (`[:macaw_auth, :native, :authenticate]`) and to
  `mix macaw_auth.ldap.check`.

  **The second factor.** A user's `second_factor` is `:enrolled` once they
  confirm a TOTP enrollment, else `:required` when policy
  (`totp_required`) requires one, else `:none`; `Macaw.Auth.pending_step/2`
  turns that into the step a session owes. A `:required` account gets no
  session: signing in gives it an enrollment ticket
  (`enrollment_ticket/2`), sealed, ten minutes long, carrying the pending
  secret, and completing the enrollment from the ticket
  (`enroll_second_factor/3`) is what lets a session start. The enrollment and
  verification functions here put every code check behind the throttle:
  a wrong code is a failure for the account's second-factor key and the
  client's address, with the same backoff as a wrong password, so six
  digits can't be guessed. The second factor's user key is its own
  (a password success doesn't reset it, or each sign-in would buy a
  guesser who has the password five more free guesses at the code); the
  address key is the one sign-in uses. Configure it with:

      config :macaw_auth, Macaw.Auth.Native,
        totp_issuer: "My App",
        totp_required: ["admin"],            # or true, or false (the default)
        sealing_key: {MyApp.Secrets, :sealing_key, []}
  """

  @behaviour Macaw.Auth.Backend

  import Ecto.Query, only: [order_by: 2, where: 2]

  alias Macaw.Auth.Native.{Config, Hasher, Sessions, Source, Throttle, Totp, UserRecord}
  alias Macaw.Auth.User

  @doc """
  Checks `%{username: _, password: _}` through the source chain:
  `{:ok, %Macaw.Auth.User{}}`, or `{:error, :invalid_credentials |
  :disabled | :throttled}`. Options: `:remote_ip` (a string or an address
  tuple; the client's, for the throttle's address key), `:now` (a
  `DateTime`, for the throttle's clock).

  **Throttled.** While the user key (the account the username names, or
  the name when none does: `Macaw.Auth.Native.Throttle.user_key/1`) or
  the address waits, the password is not checked, but a
  hash's time is still spent (the hasher's `no_user_verify/0`), so a
  blocked attempt takes as long as a checked one and the response time
  doesn't tell a guesser when the block starts or ends. A throttled
  refusal is not counted; every checked refusal counts as a failure, and
  a success resets the user key's count.

  Emits `[:macaw_auth, :native, :authenticate]` with `%{count: 1}` and
  `%{result: :ok | :error, reason: atom | nil, source: name | nil,
  user_id: id | nil}`; never the username or password.
  """
  @impl Macaw.Auth.Backend
  @spec authenticate(term(), keyword()) ::
          {:ok, User.t()} | {:error, :invalid_credentials | :disabled | :throttled}
  def authenticate(credentials, opts \\ []) do
    config = Config.get()
    username = text(field(credentials, :username))
    password = text(field(credentials, :password))
    key = Throttle.user_key(username)
    ip = address(Keyword.get(opts, :remote_ip))
    now = clock(opts)

    case Throttle.check(key, ip, now) do
      {:delay, _ms} ->
        config.hasher.no_user_verify()
        event(:error, :throttled, nil, nil)
        {:error, :throttled}

      :ok ->
        case Source.run(config.sources, config.repo, username, password, opts) do
          {:ok, record, source} ->
            Throttle.success(key)
            event(:ok, nil, source, record.id)
            {:ok, to_user(record)}

          {:error, reason, source} ->
            spend_unless_hashed(config, source)
            Throttle.failure(key, ip, now)
            event(:error, reason, source, nil)
            {:error, if(reason == :disabled, do: :disabled, else: :invalid_credentials)}
        end
    end
  end

  # Every refusal pays at least the configured hasher's work (#28). A Password source
  # that decided spent it (a verification, or one against nothing); a refusal another
  # source decided (a directory's, final) spent none there, while a name that source
  # doesn't know goes on to the Password source and pays one, which would tell the
  # directory's names from the rest. A Password source before the deciding one spent its
  # own already, for every name alike, so the count stays the same for all.
  defp spend_unless_hashed(_config, %Source.Password{}), do: :ok

  defp spend_unless_hashed(config, _directory_or_none) do
    config.hasher.no_user_verify()
    :ok
  end

  # Credentials are what a request sent: a map, a keyword list, or anything else, which
  # holds no username or password and is refused as such, never a raise (#55).
  defp field(credentials, key) when is_map(credentials), do: Map.get(credentials, key)

  defp field(credentials, key) when is_list(credentials) do
    case List.keyfind(credentials, key, 0) do
      {^key, value} -> value
      nil -> nil
    end
  end

  defp field(_credentials, _key), do: nil

  defp text(value) when is_binary(value), do: value
  defp text(_), do: ""

  defp address(ip), do: Macaw.Auth.Native.Address.canonical(ip)

  defp clock(opts) do
    case Keyword.get(opts, :now) do
      %DateTime{} = now -> DateTime.to_unix(now, :millisecond)
      nil -> Throttle.now()
    end
  end

  defp event(result, reason, source, user_id) do
    :telemetry.execute([:macaw_auth, :native, :authenticate], %{count: 1}, %{
      result: result,
      reason: reason,
      source: source && source.name,
      user_id: user_id
    })
  end

  @impl Macaw.Auth.Backend
  defdelegate create_session(user, opts), to: Sessions, as: :create

  @impl Macaw.Auth.Backend
  defdelegate fetch_session(token, opts), to: Sessions, as: :fetch

  @impl Macaw.Auth.Backend
  defdelegate fetch_session_by_id(id, opts), to: Sessions, as: :fetch_by_id

  @doc "The idle limit, `session_idle_days` in seconds."
  @impl Macaw.Auth.Backend
  @spec session_idle_seconds(keyword()) :: pos_integer()
  def session_idle_seconds(_opts), do: Config.get().session_idle_days * 86_400

  @impl Macaw.Auth.Backend
  defdelegate list_sessions(user_id, opts), to: Sessions, as: :list

  @impl Macaw.Auth.Backend
  defdelegate revoke_sessions(target, opts), to: Sessions, as: :revoke

  @impl Macaw.Auth.Backend
  defdelegate complete_step(session_id, step, opts), to: Sessions

  @doc """
  Reads and checks the configuration, and keeps it
  (`Macaw.Auth.Native.Config.load!/0`): `:ok`, or
  `Macaw.Auth.Native.Config.Error` naming the fault. The application
  calls it at start, so a bad configuration refuses boot.
  """
  @impl Macaw.Auth.Backend
  @spec check_config!() :: :ok
  def check_config! do
    %Config{} = Config.load!()
    :ok
  end

  # ── The second factor ─────────────────────────────────────────────────

  @doc """
  Checks a second-factor code (TOTP, or a recovery code) for the user of
  session `session_id`, behind the throttle; on success the session's
  `:second_factor` step is completed. `:ok`, or `{:error, :invalid_code |
  :throttled}`, or the session's own refusal (`:invalid | :expired |
  :disabled`). Options: `:remote_ip`, `:now`.
  """
  @impl Macaw.Auth.Backend
  @spec verify_second_factor(term(), term(), keyword()) ::
          :ok | {:error, :invalid_code | :throttled | :invalid | :expired | :disabled}
  def verify_second_factor(session_id, code, opts \\ []) do
    with {:ok, user, _session} <-
           Sessions.fetch_by_id(session_id, Keyword.put(opts, :touch, false)),
         :ok <- throttled(user.id, opts, fn -> Totp.verify(user, code, opts) end) do
      Sessions.complete_step(session_id, :second_factor, opts)
    end
  end

  # ── Enrollment by ticket ──────────────────────────────────────────────
  #
  # Nothing unconfirmed is stored: the pending secret travels sealed in an
  # enrollment ticket (`Macaw.Auth.Native.Ticket`), which the client holds.

  @doc """
  The ticket an account that owes enrollment at sign-in gets instead of a
  session (`Macaw.Auth.Plug.log_in/3`): `{:ok, ticket}`, purpose `:owed`,
  for an enabled account that policy requires to enroll and that hasn't;
  `{:error, :invalid}` for any other. Option `:now`.
  """
  @impl Macaw.Auth.Backend
  @spec enrollment_ticket(User.t(), keyword()) :: {:ok, binary()} | {:error, :invalid}
  def enrollment_ticket(%User{} = user, opts \\ []) do
    case Totp.enroll_begin(user, :owed, opts) do
      {:ok, %{ticket: ticket}} -> {:ok, ticket}
      {:error, :second_factor_unavailable} = unavailable -> unavailable
      {:error, _not_owed} -> {:error, :invalid}
    end
  end

  @doc """
  What an enrollment page shows of a ticket, of either purpose:
  `{:ok, %{secret, uri}}`, the `otpauth://` URI for its QR code, or
  `{:error, :invalid_ticket}` (`Macaw.Auth.Native.Totp.enrollment/2`). A
  `:chosen` ticket needs option `user:`, the signed-in user it was begun for.
  """
  @impl Macaw.Auth.Backend
  @spec enrollment(term(), keyword()) ::
          {:ok, %{secret: binary(), uri: String.t()}}
          | {:error, :invalid_ticket | :second_factor_unavailable}
  def enrollment(ticket, opts \\ []), do: Totp.enrollment(ticket, opts)

  @doc """
  Completes the enrollment an `:owed` ticket carries, from the ticket
  alone, behind the throttle (the account's second-factor key):
  `{:ok, user, recovery_codes}`, the user now `:enrolled` and the codes to
  show once; the caller starts the session (`Macaw.Auth.Plug.enroll_second_factor/2`).
  Or `{:error, :invalid_code | :throttled | :invalid_ticket}`: a ticket
  expired, tampered, of the other purpose, spent (its account enrolled
  since), or whose account is gone, disabled or no longer required to
  enroll. Options: `:remote_ip`, `:now`.
  """
  @impl Macaw.Auth.Backend
  @spec enroll_second_factor(term(), term(), keyword()) ::
          {:ok, User.t(), [String.t()]} | {:error, :invalid_code | :throttled | :invalid_ticket}
  def enroll_second_factor(ticket, code, opts \\ []) do
    %Config{repo: repo} = Config.get()

    with {:ok, term, record} <- Totp.open_ticket(ticket, [:owed], opts),
         {:ok, codes} <-
           throttled(record.id, opts, fn -> Totp.enroll_confirm({term, record}, code, opts) end) do
      case repo.get(UserRecord, record.id) do
        %UserRecord{} = enrolled -> {:ok, to_user(enrolled), codes}
        nil -> {:error, :invalid_ticket}
      end
    end
  end

  @doc """
  Begins an enrollment `user` chooses (a signed-in user's account page):
  `{:ok, %{ticket, secret, uri}}`, the ticket (purpose `:chosen`) for the
  page to keep, and the secret and `otpauth://` URI to show; a reload
  shows the ticket's again with `enrollment/2`, given `user:`. Nothing is stored until
  `enroll_confirm/4`. `{:error, :already_enrolled | :not_found |
  :disabled}`. See `Macaw.Auth.Native.Totp.enroll_begin/3`.
  """
  @spec enroll_begin(User.t(), keyword()) ::
          {:ok, %{ticket: binary(), secret: binary(), uri: String.t()}}
          | {:error, :already_enrolled | :not_found | :disabled | :second_factor_unavailable}
  def enroll_begin(%User{} = user, opts \\ []), do: Totp.enroll_begin(user, :chosen, opts)

  @doc """
  Confirms `user`'s chosen enrollment, from its `:chosen` ticket, with a
  valid code, behind the throttle: `{:ok, recovery_codes}` to show once,
  or `{:error, :invalid_code | :throttled | :invalid_ticket}`, the ticket
  refused as `enroll_second_factor/3` refuses one, and also when it is
  another account's.
  """
  @spec enroll_confirm(User.t(), term(), term(), keyword()) ::
          {:ok, [String.t()]}
          | {:error, :invalid_code | :throttled | :invalid_ticket | :second_factor_unavailable}
  def enroll_confirm(%User{id: id}, ticket, code, opts \\ []) do
    case Totp.open_ticket(ticket, [:chosen], opts) do
      {:ok, %{account_id: ^id} = term, record} ->
        throttled(id, opts, fn -> Totp.enroll_confirm({term, record}, code, opts) end)

      {:error, :second_factor_unavailable} = unavailable ->
        unavailable

      _refused ->
        {:error, :invalid_ticket}
    end
  end

  @doc """
  The user turns their second factor off with a current code or a recovery
  code, behind the throttle: `:ok`, or `{:error, :invalid_code |
  :throttled | :required}`.
  """
  @spec disable(User.t(), term(), keyword()) ::
          :ok | {:error, :invalid_code | :throttled | :required}
  def disable(%User{} = user, code, opts \\ []),
    do: throttled(user.id, opts, fn -> Totp.disable(user, code, opts) end)

  @doc """
  An administrator clears a user's second factor and revokes their sessions,
  telling their open pages unless option `announce: false`
  (`Macaw.Auth.Native.Totp.admin_reset/2`).
  """
  @spec admin_reset(User.t() | term(), keyword()) :: :ok
  defdelegate admin_reset(user, opts \\ []), to: Totp

  @doc """
  Replaces an enrolled user's recovery codes: `{:ok, codes}`, or
  `{:error, :not_enrolled | :second_factor_unavailable}`.
  """
  @spec regenerate_recovery_codes(User.t(), keyword()) ::
          {:ok, [String.t()]} | {:error, :not_enrolled | :second_factor_unavailable}
  defdelegate regenerate_recovery_codes(user, opts \\ []), to: Totp

  @doc """
  What is under which sealing key, for retiring one: `Macaw.Auth.Native.Totp.key_report/0`.
  """
  @spec second_factor_keys() ::
          {:ok, map()} | {:error, :second_factor_unavailable}
  defdelegate second_factor_keys(), to: Totp, as: :key_report

  @doc "How many unspent recovery codes the user has."
  @spec recovery_codes_left(User.t() | term()) :: non_neg_integer()
  defdelegate recovery_codes_left(user), to: Totp

  # A code check behind the throttle: refused unchecked while the account's
  # second-factor key or the address waits; a wrong code is a failure, an
  # accepted one resets the account's second-factor key.
  defp throttled(id, opts, check) do
    key = {:second_factor, id}
    ip = address(Keyword.get(opts, :remote_ip))
    now = clock(opts)

    case Throttle.check(key, ip, now) do
      {:delay, _ms} ->
        {:error, :throttled}

      :ok ->
        case check.() do
          {:error, :invalid_code} = refused ->
            Throttle.failure(key, ip, now)
            refused

          {:error, _other} = error ->
            error

          success ->
            Throttle.success(key)
            success
        end
    end
  end

  @doc """
  A users row as the contract's `%Macaw.Auth.User{}`, its `second_factor`
  from the row and the configured policy.
  """
  @spec to_user(UserRecord.t()) :: User.t()
  def to_user(%UserRecord{} = r) do
    %User{
      second_factor: Totp.status(r, Config.get()),
      id: r.id,
      username: r.username,
      display_name: r.display_name,
      source: r.source,
      roles: r.roles || [],
      disabled: r.disabled_at != nil,
      must_change_password: r.must_change_password,
      extra: r.extra || %{}
    }
  end

  @doc """
  Makes a local user (`:username`, `:password`, and optionally
  `:display_name`, `:roles`, `:must_change_password`, `:extra`), the
  password hashed with the configured hasher: `{:ok, record}` or
  `{:error, changeset}`. A password the hasher can't hold whole
  (`Macaw.Auth.Native.Hasher.password_fault/2`) is an error on
  `:password`, nothing hashed or stored.
  """
  @spec create_user(map()) :: {:ok, UserRecord.t()} | {:error, Ecto.Changeset.t()}
  def create_user(%{password: password} = attrs) when is_binary(password) and password != "" do
    config = Config.get()
    attrs = Map.delete(attrs, :password)

    case Hasher.password_fault(config.hasher, password) do
      :ok ->
        %UserRecord{}
        |> UserRecord.changeset(Map.put(attrs, :source, local_name(config)))
        |> Ecto.Changeset.put_change(:hashed_password, config.hasher.hash(password))
        |> config.repo.insert()

      {:error, fault} ->
        %UserRecord{}
        |> UserRecord.changeset(attrs)
        |> Ecto.Changeset.add_error(:password, Hasher.words(fault, config.hasher), fault: fault)
        |> Ecto.Changeset.apply_action(:insert)
    end
  end

  defp local_name(config),
    do: Enum.find_value(config.sources, "local", &(match?(%Source.Password{}, &1) && &1.name))

  # ── Administering users ───────────────────────────────────────────────
  #
  # What `mix macaw_auth.user` and the release entry points
  # (`Macaw.Auth.Native.UserCommands`) run. Users are named by username, as
  # typed: trimmed and lower-cased like sign-in's.

  @doc """
  Makes the first user, a local one with role `:role`, **only when no user
  exists**: `{:ok, record}` when it made one, `:exists` when any user is
  there (local or a directory's, whoever it is), so it is safe to call at
  every boot. Takes `:username`, `:password` and `:role`, and optionally
  `:display_name` and `:must_change_password`.

  With no user yet, the password and the role are required:
  `{:error, :no_password}`, `{:error, :no_role}`, or `{:error, changeset}`
  (an invalid username). When users exist neither is looked at, so a host
  may stop providing the password once its admin exists.

  Two first boots at once with the same username make one user: the other
  call's insert meets the unique index and answers `:exists`.
  """
  @spec bootstrap_admin(map()) ::
          {:ok, UserRecord.t()} | :exists | {:error, :no_password | :no_role | Ecto.Changeset.t()}
  def bootstrap_admin(attrs) when is_map(attrs) do
    %Config{repo: repo} = Config.get()

    cond do
      repo.exists?(UserRecord) -> :exists
      not filled?(attrs[:password]) -> {:error, :no_password}
      not filled?(attrs[:role]) -> {:error, :no_role}
      true -> bootstrap_insert(attrs)
    end
  end

  defp bootstrap_insert(attrs) do
    user =
      attrs
      |> Map.take([:username, :password, :display_name, :must_change_password])
      |> Map.put(:roles, [attrs.role])

    case create_user(user) do
      {:ok, record} ->
        {:ok, record}

      {:error, changeset} ->
        if taken?(changeset), do: :exists, else: {:error, changeset}
    end
  end

  defp filled?(value), do: is_binary(value) and value != ""

  defp taken?(%Ecto.Changeset{errors: errors}) do
    case errors[:username] do
      {_message, opts} -> opts[:constraint] == :unique
      nil -> false
    end
  end

  @doc "Every user, local and directory, by username."
  @spec list_users() :: [UserRecord.t()]
  def list_users do
    %Config{repo: repo} = Config.get()
    repo.all(order_by(UserRecord, :username))
  end

  @doc """
  The user named `username` (trimmed and lower-cased, as sign-in matches
  it), or nil, also for a string that can't be a username.
  """
  @spec get_user(term()) :: UserRecord.t() | nil
  def get_user(username) do
    case UserRecord.normalize_username(username) do
      {:ok, name} -> Config.get().repo.get_by(UserRecord, username: name)
      {:error, :invalid_username} -> nil
    end
  end

  @doc """
  Disables a user: their sign-in is refused, and each of their sessions at
  its next look-up (`Macaw.Auth.Native.Sessions`), so open pages leave at
  their next re-check. A user already disabled keeps when it was first
  done. `{:ok, record}` or `{:error, :not_found}`.
  """
  @spec disable_user(String.t()) :: {:ok, UserRecord.t()} | {:error, :not_found}
  def disable_user(username) do
    with {:ok, record} <- fetch_user(username) do
      case record.disabled_at do
        nil -> update(record, %{disabled_at: DateTime.utc_now()})
        %DateTime{} -> {:ok, record}
      end
    end
  end

  @doc "Enables a disabled user again: `{:ok, record}` or `{:error, :not_found}`."
  @spec enable_user(String.t()) :: {:ok, UserRecord.t()} | {:error, :not_found}
  def enable_user(username) do
    with {:ok, record} <- fetch_user(username), do: update(record, %{disabled_at: nil})
  end

  @doc """
  Deletes a user, local or directory: every session of theirs revoked
  first (reason `:user_deleted`), then the row, its sessions and recovery
  codes going with it by the schema's cascade (and a host's own rows that
  reference it, as the host declared them). Signing in as them is then
  refused as an unknown user's is. `{:ok, record}`, the row as it was, or
  `{:error, :not_found}`, also when another deletion took it in between.

  A directory user deleted here is made again at their next sign-in that
  the directory accepts (`Macaw.Auth.Native.Provision`): to keep them out,
  remove them from the directory, or disable them instead.

  Option `:announce` as `set_password/3`'s.
  """
  @spec delete_user(String.t(), keyword()) :: {:ok, UserRecord.t()} | {:error, :not_found}
  def delete_user(username, opts \\ []) do
    with {:ok, record} <- fetch_user(username) do
      :ok = Sessions.revoke_all(record.id, :user_deleted, opts)

      case Config.get().repo.delete_all(where(UserRecord, id: ^record.id)) do
        {1, _} -> {:ok, record}
        {0, _} -> {:error, :not_found}
      end
    end
  end

  @doc """
  Replaces a local user's password, hashed with the configured hasher, and
  revokes every session of theirs (reason `:password_changed`), so whoever
  held the old one is signed out. `{:ok, record}`, or `{:error, :not_found
  | :not_local | :no_password | :password_nul | :password_too_long}`: a
  directory user's password is the directory's, and is never set here; a
  password the hasher can't hold whole is refused
  (`Macaw.Auth.Native.Hasher.password_fault/2`).

  Option `:announce` (default `true`): tell the user's open pages, which
  disconnect (`Macaw.Auth.announce_revoked/2`). A process that is not the
  app's node, such as a release's `eval` or a mix task, passes `false`:
  there is no page there to tell, and the pages leave at their next
  re-check.
  """
  @spec set_password(String.t(), term(), keyword()) ::
          {:ok, UserRecord.t()}
          | {:error, :not_found | :not_local | :no_password | :password_nul | :password_too_long}
  def set_password(username, password, opts \\ []) do
    config = Config.get()

    with {:ok, record} <- fetch_user(username),
         :ok <- local(config, record),
         :ok <- if(filled?(password), do: :ok, else: {:error, :no_password}),
         :ok <- Hasher.password_fault(config.hasher, password),
         {:ok, record} <- update(record, %{hashed_password: config.hasher.hash(password)}) do
      :ok = Sessions.revoke_all(record.id, :password_changed, opts)
      {:ok, record}
    end
  end

  @doc """
  A user's own password change (`Macaw.Auth.Backend.change_password/3`,
  #31): as `set_password/3` (local users only, the hasher's rules), and
  `must_change_password` cleared, but the session `:except` names is kept
  while every other of theirs is revoked. **`:current` proves it (#60):** the
  current password, behind the throttle as a sign-in's is (the user key and
  the address), or `:owed`, believed only of a user whose
  `must_change_password` is set. `:ok`, or `{:error, :not_found | :not_local
  | :no_password | :password_nul | :password_too_long |
  :invalid_credentials | :throttled}`. Options: `:current`, `:except`,
  `:announce` (default `true`), `:remote_ip`, `:now`.
  """
  @impl Macaw.Auth.Backend
  @spec change_password(term(), term(), keyword()) ::
          :ok
          | {:error,
             :not_found
             | :not_local
             | :no_password
             | :password_nul
             | :password_too_long
             | :invalid_credentials
             | :throttled}
  def change_password(user_id, password, opts \\ []) do
    config = Config.get()

    with {:ok, record} <- user_by_id(config, user_id),
         :ok <- local(config, record),
         :ok <- if(filled?(password), do: :ok, else: {:error, :no_password}),
         :ok <- Hasher.password_fault(config.hasher, password),
         :ok <- proven(config, record, Keyword.get(opts, :current), opts),
         {:ok, record} <-
           update(record, %{
             hashed_password: config.hasher.hash(password),
             must_change_password: false
           }) do
      Sessions.revoke_all(record.id, :password_changed, Keyword.take(opts, [:except, :announce]))
    end
  end

  # The session asked is no proof (#60). `:owed` is believed only of a row that owes it, so
  # it can't be claimed for anyone else; anything else is held to the current password,
  # behind the sign-in's throttle keys, and a wrong one counts as a sign-in's does.
  defp proven(_config, %UserRecord{must_change_password: true}, :owed, _opts), do: :ok

  defp proven(config, record, current, opts) do
    key = Throttle.user_key(record.username)
    ip = address(Keyword.get(opts, :remote_ip))
    now = clock(opts)

    case Throttle.check(key, ip, now) do
      {:delay, _ms} ->
        config.hasher.no_user_verify()
        {:error, :throttled}

      :ok ->
        if current_password?(config, record, current) do
          Throttle.success(key)
          :ok
        else
          Throttle.failure(key, ip, now)
          {:error, :invalid_credentials}
        end
    end
  end

  defp current_password?(config, %UserRecord{hashed_password: hash}, current)
       when is_binary(current) and is_binary(hash),
       do: Hasher.verify(config.hasher, current, hash)

  # No password to check, or none given: the same work as checking one.
  defp current_password?(config, _record, _current) do
    config.hasher.no_user_verify()
    false
  end

  defp user_by_id(%Config{repo: repo}, id) do
    with {:ok, id} <- Ecto.UUID.cast(id),
         %UserRecord{} = record <- repo.get(UserRecord, id) do
      {:ok, record}
    else
      _none -> {:error, :not_found}
    end
  end

  @doc """
  Replaces a local user's roles with `roles`, a list of roles by
  `UserRecord.valid_role?/1`: `{:ok, record}`, or
  `{:error, :not_found | :not_local | :invalid_roles}`.
  A directory user's roles are re-derived from the directory at each
  sign-in (`Macaw.Auth.Native.Provision`), so they are never set here.
  """
  @spec set_roles(String.t(), [String.t()]) ::
          {:ok, UserRecord.t()} | {:error, :not_found | :not_local | :invalid_roles}
  def set_roles(username, roles) do
    with :ok <- if(UserRecord.valid_roles?(roles), do: :ok, else: {:error, :invalid_roles}),
         {:ok, record} <- fetch_user(username),
         :ok <- local(Config.get(), record) do
      update(record, %{roles: roles})
    end
  end

  defp fetch_user(username) do
    case get_user(username) do
      %UserRecord{} = record -> {:ok, record}
      nil -> {:error, :not_found}
    end
  end

  defp local(config, %UserRecord{source: source}),
    do: if(source == local_name(config), do: :ok, else: {:error, :not_local})

  # A changeset of a row that loaded, with values checked above, can only
  # fail through a bug: raised.
  defp update(record, changes),
    do: {:ok, record |> Ecto.Changeset.change(changes) |> Config.get().repo.update!()}
end
