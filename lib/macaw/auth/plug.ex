defmodule Macaw.Auth.Plug do
  @moduledoc """
  The request side of `Macaw.Auth`, for a Phoenix router.

      import Macaw.Auth.Plug

      pipeline :browser do
        plug :accepts, ["html"]
        plug :fetch_session
        plug :fetch_flash
        plug :protect_from_forgery
        plug :put_secure_browser_headers
        plug Macaw.Plug.ClientIp, trusted_proxies: [...]
        plug :fetch_current_user
      end

  **Forgery protection is the pipeline's** (#29): `log_in/3`, `log_out/1`,
  `verify_second_factor/2`, `enroll_second_factor/2` and `complete_step/2`
  change who is signed in, so reach them only by a state-changing method
  (`post`, `delete`) behind `protect_from_forgery`; a forged sign-in or
  sign-out is otherwise one cross-site request away. `log_out/1` refuses a
  `GET`.

      pipeline :signed_in do
        plug :require_authenticated
      end

  `fetch_current_user/2` assigns `:current_user`, `:current_session` and
  `:pending_step` (all nil when signed out). `require_authenticated/2` sends
  a signed-out visitor to the sign-in page (remembering where a `GET` was
  going) and a session that owes a step to that step's page; only the
  step's page and sign-out are reachable meanwhile.

  The second factor's page calls `verify_second_factor/2` with the
  submitted code. **Enrollment owed at sign-in has no session:**
  `log_in/3` gives a user whom policy requires to enroll
  (`second_factor: :required`) an enrollment ticket in the session instead
  of a session, and sends them to the enrollment page
  (`path(:second_factor_enroll)`), a signed-out page (outside
  `require_authenticated/2`), whose controller shows `enrollment/1` and
  submits the code with `enroll_second_factor/2`, which starts the
  session only once the second factor exists.

  Run `Macaw.Plug.ClientIp` before these, so a session records, and the
  throttle counts, the client's address, not a proxy's. Run `fetch_flash`
  before `require_role/2` and `authorize/2`, or their refusal goes home
  without saying why.

  **Remembering a browser.** `log_in(conn, user, remember: true)` (a
  "remember me" box) also sets a signed cookie holding the session's token
  (`remember_cookie/0`, `config :macaw_auth, remember_cookie:`), which
  `fetch_current_user/2` reads when the session has none, after the
  browser closed. It lives for the backend's idle limit, set again each
  time the backend records the session's use, is `http_only`
  and `same_site: "Lax"`, and is `secure` when the request is https or
  the host declares an https public URL (`config :macaw_auth, public_url:
  "https://…"`, `public_scheme/0`); no setting turns that off. It dies
  with its session: a revoked or expired session's token no longer
  resolves, and `log_out/1` deletes it. Behind a TLS-terminating proxy,
  declare the public URL, or make the request's scheme the client's
  (`Plug.RewriteOn` with `:x_forwarded_proto`), or the cookie goes out
  without `secure`. The session cookie is the host's (its endpoint's
  `Plug.Session` options); set `secure: true` there for an https site, as
  this cookie does by itself.

  **LiveView sockets.** `log_in/3` puts the session's `live_socket_id`
  (`Macaw.Auth.live_socket_id/1`) in the session, so Phoenix names the
  session's LiveView sockets by it. With `config :macaw_auth, endpoint:
  MyAppWeb.Endpoint`, every revocation (`Macaw.Auth.revoke/2`, `log_out/1`)
  broadcasts `"disconnect"` on it and Phoenix drops those sockets; without
  `:endpoint` the hooks' own guard (`Macaw.Auth.Live`) takes the pages away.

  Redirects are `Phoenix.Controller.redirect/2`'s, behind this module's own
  check that the target is a path on this site (`site_path?/1`). A
  remembered path came from a request, and Phoenix raises on one that
  isn't safe, so anything else goes home instead: it neither leaves the
  site nor fails the request.
  """

  import Plug.Conn

  require Logger

  alias Macaw.Auth

  @session_key "macaw_auth_session"
  @remember_cookie "_macaw_auth_remember"
  @return_key "macaw_auth_return_to"
  @ticket_key "macaw_auth_enrollment_ticket"
  @ticket_remember_key "macaw_auth_enrollment_remember"

  @doc """
  Assigns the signed-in user, session and pending step, or nils.

  The Plug session holds the signed-in session's **id**, never its token
  (#30): the session cookie is signed, so the id can't be forged there, and a
  LiveView page, whose token carries the Plug session signed but readable,
  then holds only the id, which is no bearer. Only when the Plug session
  holds none is the remember cookie's token read, and then, if it resolves,
  the session renewed and cleared, its id and `live_socket_id` put in, and
  the cookie re-issued for another idle limit. A refused id is deleted from
  the session, and a refused remembered token from the cookie too.

  When the backend records the session's use on this request (its touch,
  at most its interval), a remember cookie the browser sent for this
  session is set again too, for a fresh idle limit: a browser kept open
  past the idle limit keeps its cookie as long as its session lives. A
  browser that sent none never gets one here.
  """
  def fetch_current_user(conn, _opts) do
    now = DateTime.utc_now()

    case current(conn, now) do
      {conn, {:ok, user, session}, :session} ->
        conn
        |> refresh_remember_cookie(session, touched?(session, now))
        |> signed_in(user, session)

      {conn, {:ok, user, session}, {:cookie, token}} ->
        conn
        |> configure_session(renew: true)
        |> clear_session()
        |> put_session(@session_key, session.id)
        |> put_session(:live_socket_id, Auth.live_socket_id(session.id))
        |> put_remember_cookie(token, session)
        |> signed_in(user, session)

      {conn, {:error, _}, {:cookie, _token}} ->
        conn |> delete_remember_cookie() |> signed_out()

      {conn, {:error, _}, _none_or_session} ->
        conn |> delete_session(@session_key) |> signed_out()
    end
  end

  # The session this request carries: by the id in the Plug session, else by
  # the remember cookie's token.
  defp current(conn, now) do
    case get_session(conn, @session_key) do
      nil ->
        conn = fetch_cookies(conn, signed: [remember_cookie()])

        case conn.cookies[remember_cookie()] do
          token when is_binary(token) ->
            {conn, Auth.fetch(token, touch: true, now: now), {:cookie, token}}

          _ ->
            {conn, {:error, :invalid}, :none}
        end

      id ->
        {conn, Auth.fetch_by_id(id, touch: true, now: now), :session}
    end
  end

  # The backend touched the session on this request: its last use is the
  # clock this request gave it (every backend honors `:now`).
  defp touched?(%{last_used_at: %DateTime{} = used}, now), do: DateTime.compare(used, now) == :eq
  defp touched?(_session, _now), do: false

  # Only a browser that opted in, and only with this session's own token: the
  # cookie's token resolves to this very session (one lookup, and only when
  # the backend touched the session on this request).
  defp refresh_remember_cookie(conn, session, true = _touched) do
    conn = fetch_cookies(conn, signed: [remember_cookie()])
    token = conn.cookies[remember_cookie()]

    case is_binary(token) and Auth.fetch(token, touch: false) do
      {:ok, _user, %{id: id}} when id == session.id -> put_remember_cookie(conn, token, session)
      _other -> conn
    end
  end

  defp refresh_remember_cookie(conn, _session, false), do: conn

  defp signed_in(conn, user, session) do
    conn
    |> assign(:current_user, user)
    |> assign(:current_session, session)
    |> assign(:pending_step, Auth.pending_step(user, session))
  end

  defp signed_out(conn) do
    conn
    |> assign(:current_user, nil)
    |> assign(:current_session, nil)
    |> assign(:pending_step, nil)
  end

  @doc """
  Sends a signed-out visitor to sign in, and a session owing a step to that
  step's page.
  """
  def require_authenticated(conn, _opts) do
    case {conn.assigns[:current_user], conn.assigns[:pending_step]} do
      {nil, _} ->
        conn |> remember_return() |> redirect(Auth.path!(:sign_in))

      {_user, nil} ->
        conn

      {_user, step} ->
        if conn.request_path in Auth.allowed_paths(step),
          do: conn,
          else: redirect(conn, Auth.path!(step))
    end
  end

  @doc """
  Sends a user with none of `roles` home, with an error flash when the
  pipeline ran `fetch_flash` (without it, home with no message). A
  signed-out visitor is sent to sign in instead, remembering where a `GET`
  was going, as `require_authenticated/2` does, and a session owing a step to
  that step's page, as `require_authenticated/2` sends one, so this alone
  guards a page. What a role allows is the app's to decide; this only checks
  membership.
  """
  def require_role(conn, roles) when is_list(roles),
    do: admit(conn, fn user -> Enum.any?(user.roles, &(&1 in roles)) end)

  @doc """
  Asks the app's authorizer (`Macaw.Auth.authorize/3`) whether the current
  user may do `action`, and refuses as `require_role/2` does: home, with an
  error flash when the pipeline ran `fetch_flash`. A signed-out visitor is
  sent to sign in, as `require_role/2` sends one, remembering where a `GET`
  was going, and a session owing a step to that step's page. With no
  authorizer configured, every request is refused.

      plug :authorize, :manage
      plug :authorize, {:edit, resource: &MyAppWeb.Posts.post/1}

  The resource is what the `:resource` option's function (a remote capture,
  `&Mod.fun/1`, so the plug's options compile) gives of the conn, else nil.
  It is asked only of a signed-in request.
  """
  def authorize(conn, action) when is_atom(action), do: authorize(conn, {action, []})

  def authorize(conn, {action, opts}) when is_atom(action) and is_list(opts) do
    resource = opts |> Keyword.validate!(resource: nil) |> Keyword.fetch!(:resource)
    admit(conn, &Auth.authorize(&1, action, resource(resource, conn)))
  end

  # The hooks' order (spec/03 §2): signed in, then no step owed (outside the
  # step's own pages), then the role or the authorizer, asked only of a
  # session admitted so far.
  defp admit(conn, allowed?) do
    case {conn.assigns[:current_user], conn.assigns[:pending_step]} do
      {nil, _} ->
        conn |> remember_return() |> redirect(Auth.path!(:sign_in))

      {user, step} ->
        cond do
          step != nil and conn.request_path not in Auth.allowed_paths(step) ->
            redirect(conn, Auth.path!(step))

          allowed?.(user) ->
            conn

          true ->
            refuse(conn)
        end
    end
  end

  defp resource(nil, _conn), do: nil
  defp resource(fun, conn) when is_function(fun, 1), do: fun.(conn)

  defp refuse(conn) do
    conn
    |> flash(:error, "You are not allowed to do that.")
    |> redirect(Auth.path!(:home))
  end

  defp flash(%Plug.Conn{assigns: %{flash: _}} = conn, kind, message),
    do: Phoenix.Controller.put_flash(conn, kind, message)

  defp flash(conn, _kind, _message), do: conn

  @doc """
  Checks credentials as `Macaw.Auth.authenticate/2` does, passing the
  client's address (`conn.remote_ip`, the client's after
  `Macaw.Plug.ClientIp`) as `:remote_ip`, for the backend's throttle.
  """
  def authenticate(conn, credentials, opts \\ []),
    do: Auth.authenticate(credentials, Keyword.put_new(opts, :remote_ip, client_ip(conn)))

  defp client_ip(conn), do: conn.remote_ip |> :inet.ntoa() |> to_string()

  @doc "Sends a signed-in visitor away from the sign-in page."
  def redirect_if_signed_in(conn, _opts) do
    if conn.assigns[:current_user], do: redirect(conn, Auth.path!(:home)), else: conn
  end

  @doc """
  Signs in a user who passed `Macaw.Auth.authenticate/2`: the old session
  is renewed (no fixation) and cleared, keeping only where the browser
  was going, and then, by what the user owes:

  - **a user who owes enrollment** (`second_factor: :required`) gets
    **no session**: the enrollment ticket (`Macaw.Auth.enrollment_ticket/2`)
    is put in the session instead, under `"macaw_auth_enrollment_ticket"`,
    a remember cookie the browser sent is deleted, nothing is assigned,
    and the browser goes to the enrollment page (`path(:second_factor_enroll)`),
    whose controller calls `enrollment/1` and `enroll_second_factor/2`;
  - **any other user** gets a session: its token stored with its
    `live_socket_id` (`Macaw.Auth.live_socket_id/1`), and the browser
    sent to the step the session owes, else where it was going, else
    home.

  `remember: true` also sets the remember cookie (`remember_cookie/0`),
  for an enrolling user once their enrollment starts the session:
  signed, holding the token, for the backend's idle limit
  (`Macaw.Auth.session_idle_seconds/1`), `http_only`, `same_site: "Lax"`,
  and `secure` when the request is https or the declared public URL is
  (`public_scheme/0`). Without it, a remember cookie the browser sent is
  deleted. Other `opts` go to `Macaw.Auth.create_session/2` (or
  `Macaw.Auth.enrollment_ticket/2`).

  When the backend refuses the session or the ticket (`{:error, :invalid}`:
  the user no longer exists, or no longer owes enrollment), the sign-in
  fails: back to the sign-in page, with an error flash when the pipeline
  ran `fetch_flash`, and neither the session nor any cookie touched.
  """
  def log_in(conn, user, opts \\ []) do
    {remember, opts} = Keyword.pop(opts, :remember, false)

    case begin(conn, user, opts) do
      {:session, token, session} -> logged_in(conn, user, token, session, remember)
      {:ticket, ticket} -> owe_enrollment(conn, ticket, remember)
      :refused -> refused(conn)
    end
  end

  defp begin(_conn, %Auth.User{second_factor: :required} = user, opts) do
    case Auth.enrollment_ticket(user, opts) do
      {:ok, ticket} -> {:ticket, ticket}
      {:error, _not_owed} -> :refused
    end
  end

  defp begin(conn, user, opts) do
    case Auth.create_session(user, session_opts(conn, opts)) do
      {:ok, token, session} -> {:session, token, session}
      {:error, :invalid} -> :refused
    end
  end

  defp session_opts(conn, opts) do
    Keyword.merge(
      [
        remote_ip: client_ip(conn),
        user_agent: conn |> get_req_header("user-agent") |> List.first()
      ],
      opts
    )
  end

  defp refused(conn) do
    conn
    |> flash(:error, "You could not be signed in.")
    |> redirect(Auth.path!(:sign_in))
  end

  defp logged_in(conn, user, token, session, remember),
    do: conn |> start(user, token, session, remember) |> continue()

  # The session, started: renewed and cleared but for the return path (an
  # enrollment ticket goes with the rest), the session's id and socket id
  # stored, never its token.
  defp start(conn, user, token, session, remember) do
    return_to = get_session(conn, @return_key)

    conn
    |> configure_session(renew: true)
    |> clear_session()
    |> put_session(@session_key, session.id)
    |> put_session(:live_socket_id, Auth.live_socket_id(session.id))
    |> keep_return(return_to)
    |> remember(remember, token, session)
    |> signed_in(user, session)
  end

  defp owe_enrollment(conn, ticket, remember) do
    return_to = get_session(conn, @return_key)

    conn
    |> configure_session(renew: true)
    |> clear_session()
    |> put_session(@ticket_key, ticket)
    |> put_session(@ticket_remember_key, remember == true)
    |> keep_return(return_to)
    |> forget()
    |> signed_out()
    |> redirect(Auth.path!(:second_factor_enroll))
  end

  defp keep_return(conn, nil), do: conn
  defp keep_return(conn, return_to), do: put_session(conn, @return_key, return_to)

  @doc """
  What the enrollment page shows of the session's enrollment ticket (put
  there by `log_in/3`): `{:ok, %{secret, uri}}`, the TOTP secret and its
  `otpauth://` URI for the QR code (`Macaw.Auth.enrollment/2`), or
  `{:error, :invalid_ticket}` when the session holds none or the backend
  refuses it (expired, tampered, spent, its account disabled): the page
  then sends the browser to sign in again.
  """
  @spec enrollment(Plug.Conn.t()) ::
          {:ok, %{secret: binary(), uri: String.t()}} | {:error, atom()}
  def enrollment(conn) do
    case get_session(conn, @ticket_key) do
      ticket when is_binary(ticket) -> Auth.enrollment(ticket)
      _none -> {:error, :invalid_ticket}
    end
  end

  @doc """
  Completes the enrollment the session's ticket carries with a submitted
  code (`Macaw.Auth.enroll_second_factor/3`, the conn's address as
  `:remote_ip` for the backend's throttle), and only then starts the
  session, its second factor passed, as `log_in/3` starts one (renewed,
  the ticket gone, the remember cookie when sign-in asked for it):
  `{:ok, recovery_codes, conn}`, the conn signed in and **not**
  redirected, for the page to show the codes once; its next request goes
  on as any signed-in one (`continue/1` sends it where it was going).

  On a refusal, `{:error, reason, conn}`, unhalted for the page to render
  the reason: `:invalid_code` or `:throttled` (the ticket kept, to try
  again), `:invalid_ticket` (none in the session, or refused: it is
  deleted, and the page sends the browser to sign in), or `:invalid` (the
  user was deleted as their enrollment completed).

      def create(conn, %{"code" => code}) do
        case Macaw.Auth.Plug.enroll_second_factor(conn, code) do
          {:ok, codes, conn} -> render(conn, :recovery_codes, codes: codes)
          {:error, :invalid_ticket, conn} -> redirect(conn, to: ~p"/login")
          {:error, reason, conn} -> render(conn, :new, error: reason)
        end
      end
  """
  @spec enroll_second_factor(Plug.Conn.t(), term()) ::
          {:ok, [String.t()], Plug.Conn.t()} | {:error, atom(), Plug.Conn.t()}
  def enroll_second_factor(conn, code) do
    with ticket when is_binary(ticket) <- get_session(conn, @ticket_key),
         {:ok, user, codes} <-
           Auth.enroll_second_factor(ticket, code, remote_ip: client_ip(conn)),
         {:ok, token, session} <-
           Auth.create_session(user, session_opts(conn, second_factor_passed: true)) do
      remember = get_session(conn, @ticket_remember_key) == true
      {:ok, codes, start(conn, user, token, session, remember)}
    else
      {:error, :invalid_ticket} -> {:error, :invalid_ticket, drop_ticket(conn)}
      {:error, reason} -> {:error, reason, conn}
      _none -> {:error, :invalid_ticket, conn}
    end
  end

  defp drop_ticket(conn),
    do: conn |> delete_session(@ticket_key) |> delete_session(@ticket_remember_key)

  defp remember(conn, true, token, session), do: put_remember_cookie(conn, token, session)
  defp remember(conn, false, _token, _session), do: forget(conn)

  # Deletes the remember cookie only when the browser sent one.
  defp forget(conn) do
    conn = fetch_cookies(conn)

    if Map.has_key?(conn.req_cookies, remember_cookie()),
      do: delete_remember_cookie(conn),
      else: conn
  end

  defp put_remember_cookie(conn, token, session) do
    secure = secure?(conn)
    unless secure, do: warn_insecure()

    put_resp_cookie(conn, remember_cookie(), token,
      sign: true,
      max_age: max_age(session, DateTime.utc_now()),
      http_only: true,
      same_site: "Lax",
      secure: secure
    )
  end

  # The cookie lives as long as the session may: its idle limit, and no longer than the
  # bound on its age the backend reports (`expires_at`, #31).
  defp max_age(%{expires_at: %DateTime{} = ends}, now),
    do: min(Auth.session_idle_seconds(), max(DateTime.diff(ends, now), 0))

  defp max_age(_session, _now), do: Auth.session_idle_seconds()

  # A bearer cookie set without `secure`: a plain request with no declared
  # https public URL, which behind a TLS proxy is almost always a missing
  # `public_url`. Said once per node, never per request (#29).
  defp warn_insecure do
    unless :persistent_term.get({__MODULE__, :warned_insecure}, false) do
      :persistent_term.put({__MODULE__, :warned_insecure}, true)

      Logger.warning(
        "macaw_auth: the remember cookie is set without `secure` (a plain http request, " <>
          "no https `config :macaw_auth, public_url:`); behind a TLS proxy, declare the " <>
          "public URL so the cookie is never sent in the clear"
      )
    end
  end

  defp delete_remember_cookie(conn) do
    delete_resp_cookie(conn, remember_cookie(),
      sign: true,
      http_only: true,
      same_site: "Lax",
      secure: secure?(conn)
    )
  end

  # Secure can only be added: an https request always has it, and a
  # declared https public URL adds it to a plain one (behind a proxy).
  # A public URL that is no URL refused boot; read again here (a test may change it), it
  # adds `secure`, failing closed.
  defp secure?(conn) do
    conn.scheme == :https or
      case public_scheme() do
        {:ok, scheme} -> scheme == :https
        {:error, _fault} -> true
      end
  end

  @doc """
  The scheme of the host's public URL, `config :macaw_auth, public_url:`
  (`"https://app.example.com"`): `{:ok, :https | :http}`, `{:ok, nil}`
  when none is declared, or for anything but an http or https URL with a
  host `{:error, message}` naming the setting. The application reads it
  at start, so such a value refuses boot (#21).
  """
  @spec public_scheme() :: {:ok, :https | :http | nil} | {:error, String.t()}
  def public_scheme do
    case Application.get_env(:macaw_auth, :public_url) do
      nil -> {:ok, nil}
      url -> scheme(url)
    end
  end

  @doc "`public_scheme/0`'s scheme; raises `ArgumentError` with its message where it errs."
  @spec public_scheme!() :: :https | :http | nil
  def public_scheme! do
    case public_scheme() do
      {:ok, scheme} -> scheme
      {:error, message} -> raise ArgumentError, message
    end
  end

  defp scheme(url) when is_binary(url) do
    case URI.new(url) do
      {:ok, %URI{scheme: "https", host: host}} when host not in [nil, ""] -> {:ok, :https}
      {:ok, %URI{scheme: "http", host: host}} when host not in [nil, ""] -> {:ok, :http}
      _ -> public_url_fault(url)
    end
  end

  defp scheme(url), do: public_url_fault(url)

  defp public_url_fault(url) do
    {:error,
     "config :macaw_auth, public_url: must be an http or https URL with a host, " <>
       "got #{inspect(url)}"}
  end

  @doc """
  The remember cookie's name: `config :macaw_auth, remember_cookie:`,
  default `"_macaw_auth_remember"`.
  """
  @spec remember_cookie() :: String.t()
  def remember_cookie, do: Application.get_env(:macaw_auth, :remember_cookie, @remember_cookie)

  @doc """
  Records that the current session completed a password change and sends it
  on: to the next step, else where it was going. A session that no longer
  exists (revoked meanwhile) is logged out. Only `:password_change`: the
  second factor completes through `verify_second_factor/2`, when a code
  verifies, never here (#23).
  """
  def complete_step(conn, :password_change = step) do
    case Auth.complete_step(conn.assigns.current_session.id, step) do
      :ok -> stepped(conn)
      {:error, _} -> sign_out(conn)
    end
  end

  @doc """
  Changes the current user's password, the step they owe, keeping this
  session and ending every other of theirs (`Macaw.Auth.change_password/3`),
  and completes the session's `:password_change` step: `{:ok, conn}` sent on,
  to the next step or where it was going. **Only for a session owing the step**
  (#60): their password was typed moments ago to sign in. A session that
  doesn't owe it is refused, `{:error, :invalid_credentials, conn}`, and
  changes its password with `change_password/3`. A session owing its second
  factor is refused, `{:error, :second_factor_owed, conn}`, whatever the
  pipeline did. A refusal leaves the conn for the page to render the reason:
  `{:error, reason, conn}` (`:no_password`, `:password_nul`,
  `:password_too_long`, `:not_local`, …), and with no current session
  `{:error, :invalid, conn}`. A session revoked meanwhile is logged out.

      def update(conn, %{"password" => password}) do
        case Macaw.Auth.Plug.change_password(conn, password) do
          {:ok, conn} -> conn
          {:error, reason, conn} -> render(conn, :edit, error: reason)
        end
      end
  """
  @spec change_password(Plug.Conn.t(), term()) ::
          {:ok, Plug.Conn.t()} | {:error, atom(), Plug.Conn.t()}
  def change_password(conn, password) do
    case owed(conn) do
      :password_change -> change_owed(conn, password)
      nil -> {:error, :invalid_credentials, conn}
      refusal -> {:error, refusal, conn}
    end
  end

  @doc """
  Changes the current user's password by their own choice, proved by
  `current_password:` (#60): no session alone changes a password, since anyone
  at an unattended browser, or holding a stolen cookie, would set one the
  owner doesn't know. The backend checks it behind its throttle, given the
  client's address: `{:ok, conn}`, this session kept and every other ended, or
  `{:error, :invalid_credentials | :throttled, conn}`, changing nothing. A
  session owing `:password_change` needs no proof, as for `change_password/2`.
  Otherwise as `change_password/2`.

      def update(conn, %{"current" => current, "password" => password}) do
        case Macaw.Auth.Plug.change_password(conn, password, current_password: current) do
          {:ok, conn} -> conn
          {:error, reason, conn} -> render(conn, :edit, error: reason)
        end
      end
  """
  @spec change_password(Plug.Conn.t(), term(), keyword()) ::
          {:ok, Plug.Conn.t()} | {:error, atom(), Plug.Conn.t()}
  def change_password(conn, password, opts) do
    case owed(conn) do
      :password_change -> change_owed(conn, password)
      nil -> change_chosen(conn, password, Keyword.get(opts, :current_password))
      refusal -> {:error, refusal, conn}
    end
  end

  # What the session owes, read from it and not from what a pipeline assigned: a page
  # outside `require_authenticated/2` gets no less a refusal (#60).
  defp owed(conn) do
    case {conn.assigns[:current_user], conn.assigns[:current_session]} do
      {%Auth.User{} = user, %Auth.Session{} = session} ->
        case Auth.pending_step(user, session) do
          :second_factor -> :second_factor_owed
          step -> step
        end

      _signed_out ->
        :invalid
    end
  end

  defp change_owed(conn, password) do
    session = conn.assigns.current_session

    with :ok <-
           Auth.change_password(session.user_id, password, except: session.id, current: :owed),
         :ok <- Auth.complete_step(session.id, :password_change) do
      {:ok, stepped(conn)}
    else
      {:error, :invalid} -> {:ok, sign_out(conn)}
      {:error, reason} -> {:error, reason, conn}
    end
  end

  defp change_chosen(conn, password, current) do
    session = conn.assigns.current_session

    case Auth.change_password(session.user_id, password,
           except: session.id,
           current: current,
           remote_ip: client_ip(conn)
         ) do
      :ok -> {:ok, stepped(conn)}
      {:error, :invalid} -> {:ok, sign_out(conn)}
      {:error, reason} -> {:error, reason, conn}
    end
  end

  # The session as it stands after a step its backend recorded, sent on; one
  # that no longer exists is logged out.
  defp stepped(conn) do
    id = conn.assigns.current_session.id

    with {:ok, user, session} <- Auth.fetch_by_id(id) do
      conn
      |> assign(:current_user, user)
      |> assign(:current_session, session)
      |> assign(:pending_step, Auth.pending_step(user, session))
      |> continue()
    else
      {:error, _} -> sign_out(conn)
    end
  end

  @doc """
  Checks a second-factor code for the current session, passing the
  client's address for the backend's throttle. On success the
  `:second_factor` step is complete and the browser goes on, to the next
  step or where it was going: `{:ok, conn}` (redirected, halted). On a
  refusal the conn stays for the app's page to render the reason:
  `{:error, reason, conn}` (`:invalid_code`, `:throttled`, or the
  session's own refusal), and with no current session
  `{:error, :invalid, conn}`.

      def create(conn, %{"code" => code}) do
        case Macaw.Auth.Plug.verify_second_factor(conn, code) do
          {:ok, conn} -> conn
          {:error, reason, conn} -> render(conn, :new, error: reason)
        end
      end
  """
  @spec verify_second_factor(Plug.Conn.t(), term()) ::
          {:ok, Plug.Conn.t()} | {:error, atom(), Plug.Conn.t()}
  def verify_second_factor(conn, code) do
    case conn.assigns[:current_session] do
      nil ->
        {:error, :invalid, conn}

      session ->
        case Auth.verify_second_factor(session.id, code, remote_ip: client_ip(conn)) do
          :ok -> {:ok, stepped(conn)}
          {:error, reason} -> {:error, reason, conn}
        end
    end
  end

  @doc """
  Revokes the session (telling its open pages, and with `:endpoint`
  disconnecting its LiveView sockets), renews the session, deletes the
  remember cookie, and goes to sign in.

  **Only by a state-changing method:** a `GET` (or `HEAD`) is answered 405,
  `allow: POST, DELETE`, halted, signing nobody out, so a link or an image
  on another site can't sign a visitor out (#29). Route it as
  `delete "/logout", …` behind `protect_from_forgery`.
  """
  def log_out(%Plug.Conn{method: method} = conn) when method in ["GET", "HEAD"] do
    conn
    |> put_resp_header("allow", "POST, DELETE")
    |> send_resp(405, "")
    |> halt()
  end

  def log_out(conn), do: sign_out(conn)

  # What signing out does, whatever the request's method: a step on a session
  # revoked meanwhile signs out too.
  defp sign_out(conn) do
    if session = conn.assigns[:current_session], do: Auth.revoke(session.id)

    conn
    |> configure_session(renew: true)
    |> clear_session()
    |> forget()
    |> redirect(Auth.path!(:sign_in))
  end

  @doc "Sends the browser to the session's next step, or where it was going."
  def continue(conn) do
    case conn.assigns[:pending_step] do
      nil ->
        to = get_session(conn, @return_key) || Auth.path!(:home)
        conn |> delete_session(@return_key) |> redirect(to)

      step ->
        redirect(conn, Auth.path!(step))
    end
  end

  @doc """
  The Plug session key holding the signed-in session's id (never its token,
  #30), for hosts that need it: the hooks read it from LiveView's session.
  """
  def session_key, do: @session_key

  defp remember_return(%Plug.Conn{method: "GET"} = conn) do
    path =
      if conn.query_string == "",
        do: conn.request_path,
        else: conn.request_path <> "?" <> conn.query_string

    put_session(conn, @return_key, path)
  end

  defp remember_return(conn), do: conn

  # Only paths on this site. A remembered path came from a request, so it
  # could be "//evil.example/x" or "/\\evil.example", which browsers treat as
  # another host: anything but a plain site path goes home instead. The
  # check comes first because Phoenix raises on such a path, which would
  # fail the request rather than send it home.
  defp redirect(conn, to) do
    to = if site_path?(to), do: to, else: Auth.path!(:home)
    conn |> Phoenix.Controller.redirect(to: to) |> halt()
  end

  # What Phoenix's redirect refuses besides a leading "//": a backslash
  # (another host, to some browsers), and a tab or line break.
  @unsafe ["\\", "/%09", "/\t", "\n", "\r"]

  @doc """
  Whether `path` is a path on this site that `Phoenix.Controller.redirect/2`
  accepts: one leading slash, then none of a backslash, a tab or a line
  break.
  """
  def site_path?("/" <> rest = path),
    do: not String.starts_with?(rest, "/") and not String.contains?(path, @unsafe)

  def site_path?(_), do: false
end
