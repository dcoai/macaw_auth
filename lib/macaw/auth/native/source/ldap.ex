defmodule Macaw.Auth.Native.Source.Ldap do
  @moduledoc """
  A directory as a sign-in source, over OTP's `:eldap` (no external LDAP
  library). Ported from exio's, the copy with the security fixes, plus
  macaw's `allow_plaintext: false`. The configuration is
  `Macaw.Auth.Native.Source.Ldap.Config`'s:

      %{type: :ldap, name: "nas", host: "nas.example.test", port: 389,
        ssl: false, starttls: true, cacertfile: "/etc/ssl/nas-ca.pem",
        user_dn_template: "uid={username},cn=users,dc=example,dc=test",
        groups: %{base_dn: "cn=groups,dc=example,dc=test", member_attr: "memberUid"},
        required_group: "macaw", role_mapping: %{"macaw-admin" => "admin"},
        default_role: "viewer"}

  A directory that lets a user read only their own entry gives the group
  search a service account: `groups: %{base_dn: …, member_attr: …,
  bind_dn: "cn=svc,dc=example,dc=test", bind_password: {:env, "LDAP_PW"}}`.

  The flow, each failure its own reason (`explain/1`), for the log and
  `mix macaw_auth.ldap.check`, never for the visitor:

  1. An empty password is refused before connecting (`:empty_password`):
     LDAP treats it as an anonymous bind, which "succeeds".
  2. Connect: LDAPS, or StartTLS, verifying the certificate chain (`depth:
     3`) and the hostname, with SNI, unless `verify_peer: false`
     (`:connect_failed`, `:tls_failed`). Without either, only with
     `allow_plaintext: true` (`:plaintext_refused`).
  3. Find the user's DN: the template with the username RFC 4514-escaped
     (`Macaw.Auth.Native.Source.Ldap.Escape`), or a search whose filter is
     built with the username as data (`Macaw.Auth.Native.Source.Ldap.Filter`)
     (`:search_failed`, `:user_not_found`, `:ambiguous_user`).
  4. Bind as that DN with the password (`:invalid_credentials`).
  5. Read the attributes, then the groups, binding first as the service
     account when there is one (`:group_search_failed`).
  6. Apply `required_group` (`:not_in_group`) and derive the roles
     (`:no_role`); the directory's username must be a valid one
     (`:invalid_username`).

  Every value sent to `:eldap` (DN, password, filter value) goes as its
  UTF-8 bytes, so a non-ASCII password binds as the directory stored it.
  Passwords (the user's and the service account's) are never logged; a directory that can't be reached or
  searched is logged as a warning, naming the source.

  **Whether it knows the user** (`knows?/2`): a directory that wasn't
  reached, or found no such entry, doesn't, and the chain moves on. A
  direct-bind source can't tell a wrong password from a missing entry (both
  fail the bind), so its `:invalid_credentials` passes on too; in search
  mode the entry was found, so a failed bind is final.
  """

  @behaviour Macaw.Auth.Native.Source

  @group_limit 1000

  require Logger

  alias Macaw.Auth.Native.UserRecord
  alias Macaw.Auth.Native.Source.Ldap.{Config, Escape, Filter}

  @derive {Inspect, except: [:bind_password]}
  @enforce_keys [:name, :host]
  defstruct [
    :name,
    :host,
    :cacertfile,
    :cacerts,
    :user_dn_template,
    :search,
    :bind_password,
    :groups,
    :required_group,
    :default_role,
    port: 636,
    ssl: true,
    starttls: false,
    allow_plaintext: false,
    verify_peer: true,
    timeout_ms: 5000,
    id_attr: "entryUUID",
    username_attr: "uid",
    email_attr: "mail",
    display_name_attr: "cn",
    role_mapping: []
  ]

  @type t :: %__MODULE__{}

  @type reason ::
          :empty_password
          | :invalid_credentials
          | :plaintext_refused
          | :connect_failed
          | :tls_failed
          | :search_failed
          | :user_not_found
          | :ambiguous_user
          | :group_search_failed
          | :group_base_missing
          | :not_in_group
          | :no_role
          | :invalid_username
          | :referral
          | :no_external_id

  @impl true
  def parse(config, context), do: Config.parse(config, context)

  @impl true
  @spec authenticate(t(), String.t(), String.t(), keyword()) ::
          {:ok, Macaw.Auth.Native.Source.attrs()} | {:error, reason()}
  def authenticate(source, username, password, opts \\ [])

  def authenticate(_source, _username, password, _opts) when password in [nil, ""],
    do: {:error, :empty_password}

  def authenticate(%__MODULE__{} = source, username, password, _opts) do
    username = String.trim(username || "")

    with {:ok, conn} <- connect(source) do
      result = signed_in(conn, source, username, password)
      :eldap.close(conn)
      result
    end
  end

  defp signed_in(conn, source, username, password) do
    with {:ok, dn} <- find_dn(conn, source, username),
         :ok <- bind(conn, source, dn, password),
         {:ok, entry} <- read_entry(conn, source, dn),
         {:ok, name} <- username(source, entry, username),
         {:ok, groups} <- groups(conn, source, dn, entry, name),
         :ok <- required_group(source, groups),
         {:ok, roles} <- roles(source, groups),
         {:ok, external_id} <- external_id(source, entry, dn) do
      {:ok,
       %{
         username: name,
         display_name: first(entry, source.display_name_attr),
         roles: roles,
         external_id: external_id,
         extra: %{
           "dn" => dn,
           "email" => first(entry, source.email_attr),
           "groups" => Enum.map(groups, & &1.dn)
         }
       }}
    end
  end

  @impl true
  def knows?(_source, reason)
      when reason in [
             :empty_password,
             :user_not_found,
             :plaintext_refused,
             :connect_failed,
             :tls_failed,
             :search_failed,
             :referral
           ],
      do: false

  def knows?(%__MODULE__{user_dn_template: t}, :invalid_credentials) when is_binary(t),
    do: false

  def knows?(_source, _reason), do: true

  @impl true
  def explain(:empty_password),
    do: "an empty password was refused before connecting (LDAP treats it as an anonymous bind)"

  def explain(:invalid_credentials), do: "the directory refused the password for that DN"

  def explain(:plaintext_refused),
    do:
      "neither ssl nor starttls is set, and allow_plaintext is false: passwords are not sent unencrypted"

  def explain(:connect_failed), do: "the directory could not be reached"

  def explain(:tls_failed),
    do:
      "TLS failed: the certificate did not verify (chain, cacertfile or hostname), or the server refused TLS"

  def explain(:search_failed),
    do: "the search failed: the service bind was refused, or the directory refused the search"

  def explain(:referral),
    do:
      "the directory answered a referral to another server, which is never followed (it " <>
        "would send the credentials to a server this source doesn't name): a base_dn or DN " <>
        "in another partition, as Active Directory refers one; check the source's DNs"

  def explain(:no_external_id),
    do:
      "the entry has no single value of the id attribute (id_attr): none, as an ACL hiding " <>
        "it gives, or several; set id_attr: :dn to identify entries by their DN"

  def explain(:user_not_found), do: "no entry matched the username"
  def explain(:ambiguous_user), do: "more than one entry matched the username"

  def explain(:group_base_missing),
    do:
      "the groups' base_dn does not exist in the directory: no group can be read, so " <>
        "no role either; check groups.base_dn"

  def explain(:group_search_failed),
    do:
      "the group search failed: the service bind was refused, or the directory refused the search"

  def explain(:too_many_groups),
    do:
      "more groups than the source reads (#{@group_limit}), or the directory cut the search " <>
        "short: a role or a required group may be among those not read"

  def explain(:not_in_group), do: "the user is not in the required group"

  def explain(:no_role),
    do: "no role_mapping matched the user's groups and there is no default_role"

  def explain(:invalid_username),
    do: "the directory's username attribute is not a valid username (1–64 of a-z 0-9 . _ @ + -)"

  # ── Connecting ─────────────────────────────────────────────────────────

  @truncated_line ~c"[TRUNCATED] search reply = searchResDone ~n"

  # eldap answers a search the server cut short (`sizeLimitExceeded`) as a success with the
  # entries so far, and says so only here (#84). It calls this in its own process before it
  # replies, so the message arrives first; every other line, bind requests and their
  # passwords among them, is dropped unread. The line is OTP's, not an API: a test against
  # FakeLdap fails if it changes, and the client's own limit still holds.
  @doc false
  def truncation_reporter(owner) do
    fn
      _level, @truncated_line, _args -> send(owner, {__MODULE__, :truncated})
      _level, _format, _args -> :ok
    end
  end

  @doc false
  def connect(%__MODULE__{ssl: false, starttls: false, allow_plaintext: false}),
    do: {:error, :plaintext_refused}

  def connect(source) do
    host = String.to_charlist(source.host)
    base = [port: source.port, timeout: source.timeout_ms, log: truncation_reporter(self())]

    if source.ssl do
      case :eldap.open([host], base ++ [ssl: true, sslopts: tls_options(source)]) do
        {:ok, conn} -> {:ok, conn}
        {:error, _} -> {:error, warn(source, connect_or_tls(source))}
      end
    else
      case :eldap.open([host], base) do
        {:ok, conn} -> starttls(conn, source)
        {:error, _} -> {:error, warn(source, :connect_failed)}
      end
    end
  end

  defp starttls(conn, %{starttls: false}), do: {:ok, conn}

  defp starttls(conn, source) do
    case :eldap.start_tls(conn, tls_options(source), source.timeout_ms) do
      :ok ->
        {:ok, conn}

      {:ok, {:referral, _urls}} ->
        :eldap.close(conn)
        {:error, warn(source, :referral)}

      {:error, _} ->
        :eldap.close(conn)
        {:error, warn(source, :tls_failed)}
    end
  end

  # eldap reports every LDAPS failure as a failed connect: a plain TCP
  # connect tells a TLS failure from an unreachable server.
  defp connect_or_tls(source) do
    case reachable(source) do
      :ok -> :tls_failed
      {:error, _} -> :connect_failed
    end
  end

  defp reachable(source) do
    host = String.to_charlist(source.host)

    case :gen_tcp.connect(host, source.port, [:binary, active: false], source.timeout_ms) do
      {:ok, socket} -> :gen_tcp.close(socket)
      {:error, _} -> {:error, :connect_failed}
    end
  end

  @doc false
  def tls_options(%{verify_peer: false}), do: [verify: :verify_none]

  # The certificates are the source's, read when it was parsed (#59), never loaded here:
  # a connect makes no call that can fail for want of them. A struct made without
  # parsing holds none, and verifies against none, so its TLS fails, closed.
  def tls_options(source) do
    [
      verify: :verify_peer,
      server_name_indication: String.to_charlist(source.host),
      customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)],
      depth: 3,
      cacerts: source.cacerts || []
    ]
  end

  # ── The DN and the password ────────────────────────────────────────────

  defp find_dn(_conn, _source, ""), do: {:error, :user_not_found}

  defp find_dn(_conn, %{user_dn_template: template}, username) when is_binary(template),
    do: {:ok, String.replace(template, "{username}", Escape.dn_value(username))}

  defp find_dn(conn, %{search: search} = source, username) do
    # The template was checked when the configuration was read, and the
    # username is data in the term, so it can't make the filter malformed.
    {:ok, filter} = Filter.build(search.filter, username)

    with :ok <- service_bind(conn, search.bind_dn, source, :search_failed),
         {:ok, entries} <- user_search(conn, source, search.base_dn, filter) do
      case entries do
        [] -> {:error, :user_not_found}
        [{dn, _attrs}] -> {:ok, dn}
        [_, _ | _] -> {:error, :ambiguous_user}
      end
    end
  end

  # The source's one service account: the search's, or the groups'.
  defp service_bind(_conn, nil, _source, _reason), do: :ok

  defp service_bind(conn, bind_dn, source, reason) do
    case :eldap.simple_bind(conn, bytes(bind_dn), bytes(source.bind_password)) do
      :ok -> :ok
      {:ok, {:referral, _urls}} -> {:error, warn(source, :referral)}
      {:error, _} -> {:error, warn(source, reason)}
    end
  end

  # A referral is no verdict on the password: the directory sent the bind elsewhere.
  defp bind(conn, source, dn, password) do
    case :eldap.simple_bind(conn, bytes(dn), bytes(password)) do
      :ok -> :ok
      {:ok, {:referral, _urls}} -> {:error, warn(source, :referral)}
      {:error, _} -> {:error, :invalid_credentials}
    end
  end

  defp bytes(binary), do: :binary.bin_to_list(binary)

  # ── Attributes and groups ──────────────────────────────────────────────

  defp read_entry(conn, source, dn) do
    attrs =
      Enum.reject(
        [
          source.id_attr,
          source.username_attr,
          source.email_attr,
          source.display_name_attr,
          "memberOf"
        ],
        &(&1 == :dn)
      )

    with {:ok, entry} <- base_read(conn, source, dn, attrs), do: with_id(conn, source, dn, entry)
  end

  defp base_read(conn, source, dn, attrs) do
    present = :eldap.present(~c"objectClass")

    case search(conn, source, dn, present, attrs, :search_failed, :eldap.baseObject(), :empty, 1) do
      {:ok, [{_dn, entry}]} -> {:ok, entry}
      {:ok, _} -> {:error, :user_not_found}
      {:truncated, _entries} -> {:error, warn(source, :search_failed)}
      error -> error
    end
  end

  # The id as the search's service account reads it, when the source searches as one
  # (#66): an id attribute is often operational, and hidden from the user's own bind, and
  # what the user's rights let them read must not decide who they are. A direct bind, or
  # an anonymous search, reads it with the entry, as the user.
  defp with_id(_conn, %{id_attr: :dn}, _dn, entry), do: {:ok, entry}

  defp with_id(conn, %{search: %{bind_dn: bind_dn}} = source, dn, entry)
       when is_binary(bind_dn) do
    attr = String.downcase(source.id_attr)

    with :ok <- service_bind(conn, bind_dn, source, :search_failed),
         {:ok, attrs} <- base_read(conn, source, dn, [source.id_attr]) do
      {:ok, Map.put(entry, attr, Map.get(attrs, attr, []))}
    end
  end

  defp with_id(_conn, _source, _dn, entry), do: {:ok, entry}

  # The username the row takes: the `username_attr` value equal to the typed name (as
  # normalized) when one is, else the attribute's only value; several values none of
  # which is the typed name is ambiguous, refused (#25). So a user who adds another
  # user's name as a second value of a self-writable attribute signs in as themself,
  # and a directory searched by another attribute (`mail`) still names its users.
  defp username(source, entry, typed) do
    values = Map.get(entry, String.downcase(source.username_attr), [])

    names =
      for value <- values, {:ok, name} <- [UserRecord.normalize_username(value)], do: name

    typed = with {:ok, name} <- UserRecord.normalize_username(typed), do: name

    cond do
      typed in names -> {:ok, typed}
      length(values) == 1 and names != [] -> {:ok, hd(names)}
      true -> {:error, :invalid_username}
    end
  end

  # The entry's own `username_attr` value whose normalization is `name` (the username
  # `username/3` resolved), as the directory spells it: memberUid matches it exactly.
  defp spelled(source, entry, name) do
    entry
    |> Map.get(String.downcase(source.username_attr), [])
    |> Enum.find(fn value -> UserRecord.normalize_username(value) == {:ok, name} end)
  end

  # The groups of the user signed in as `name`, the username `username/3` resolved: a
  # posixGroup's memberUid is searched by that user's own value, never the entry's first,
  # so a second value naming another user never reads the other's groups (#57).
  defp groups(_conn, %{groups: nil}, _dn, _entry, _name), do: {:ok, []}

  defp groups(_conn, %{groups: %{from: :member_of, base_dn: base}}, _dn, entry, _name) do
    {:ok, for(dn <- Map.get(entry, "memberof", []), under?(dn, base), do: %{dn: dn, cn: cn(dn)})}
  end

  defp groups(conn, source, dn, entry, name) do
    with :ok <- group_bind(conn, source), do: search_groups(conn, source, dn, entry, name)
  end

  # Search mode re-binds as its service account to read the groups; a
  # direct bind as the groups' account when it has one, else the user's own
  # bind reads them.
  defp group_bind(conn, %{search: %{bind_dn: bind_dn}} = source),
    do: service_bind(conn, bind_dn, source, :group_search_failed)

  defp group_bind(conn, %{groups: %{from: :search, bind_dn: bind_dn}} = source),
    do: service_bind(conn, bind_dn, source, :group_search_failed)

  defp group_bind(_conn, _source), do: :ok

  # posixGroup's memberUid holds the uid as the directory spells it: the value of the
  # user's `username_attr` that `username/3` resolved, as the entry holds it;
  # groupOfNames' member holds the DN.
  defp search_groups(
         conn,
         %{groups: %{base_dn: base, member_attr: attr}} = source,
         dn,
         entry,
         name
       ) do
    value = if attr == "memberUid", do: spelled(source, entry, name), else: dn
    filter = :eldap.equalityMatch(String.to_charlist(attr), bytes(value))

    conn
    |> search(
      source,
      base,
      filter,
      ["cn"],
      :group_search_failed,
      :eldap.wholeSubtree(),
      :refuse,
      @group_limit
    )
    |> case do
      {:ok, entries} when length(entries) < @group_limit ->
        {:ok,
         for {gdn, attrs} <- entries do
           %{dn: gdn, cn: List.first(Map.get(attrs, "cn", [])) || cn(gdn)}
         end}

      {:error, _reason} = refused ->
        refused

      # Cut short by the server, or reaching what this source reads, which can't be told
      # from it: a role or a required group may be past the end, so nothing is read as all.
      _cut_short ->
        warn(source, :too_many_groups)
        {:error, :group_search_failed}
    end
  end

  # A DN under `base` (or any, without one), compared ignoring case and the spaces after
  # commas, as directories spell a DN either way.
  defp under?(_dn, nil), do: true

  defp under?(dn, base) do
    spell = &(&1 |> String.downcase() |> String.replace(~r/,\s+/, ","))
    String.ends_with?(spell.(dn), "," <> spell.(base))
  end

  defp required_group(%{required_group: nil}, _groups), do: :ok

  defp required_group(%{required_group: group}, groups),
    do: if(member?(groups, group), do: :ok, else: {:error, :not_in_group})

  # Every role every matched group maps to, else the default.
  defp roles(source, groups) do
    mapped =
      for {group, roles} <- source.role_mapping,
          member?(groups, group),
          role <- roles,
          uniq: true,
          do: role

    case {mapped, source.default_role} do
      {[], nil} -> {:error, :no_role}
      {[], default} -> {:ok, default}
      {roles, _} -> {:ok, roles}
    end
  end

  @doc "Whether `groups` include `name`, a CN or a DN, ignoring case."
  @spec member?([%{dn: String.t(), cn: String.t() | nil}], String.t()) :: boolean()
  def member?(groups, name) do
    name = String.downcase(name)

    Enum.any?(groups, fn g ->
      String.downcase(g.dn) == name or (g.cn != nil and String.downcase(g.cn) == name)
    end)
  end

  # The directory's binary as it gave it, printable or not: the column
  # spells it (Macaw.Auth.Native.ExternalId), never the source.
  # The entry's one `id_attr` value, as the directory gave it, or the DN when the source
  # says so (`id_attr: :dn`). With an attribute named, an entry with none, or several, is
  # refused (#66): a silent DN in its place left a recycled username undetected (a new
  # `jsmith` has the old one's DN), and an ACL changed later refused every row.
  defp external_id(%{id_attr: :dn}, _entry, dn), do: {:ok, dn}

  defp external_id(source, entry, _dn) do
    case Map.get(entry, String.downcase(source.id_attr), []) do
      [value] -> {:ok, value}
      _none_or_several -> {:error, warn(source, :no_external_id)}
    end
  end

  defp first(entry, attr), do: entry |> Map.get(String.downcase(attr), []) |> List.first()

  defp id_values(%{id_attr: :dn}, _entry), do: "the DN"

  defp id_values(source, entry) do
    case Map.get(entry, String.downcase(source.id_attr), []) do
      [] -> "absent"
      [id] -> Macaw.Auth.Native.ExternalId.encode(id)
      several -> "#{length(several)} values"
    end
  end

  defp cn(dn) do
    case Regex.run(~r/^cn=((?:[^,\\]|\\.)*)/i, dn) do
      [_, cn] -> cn
      nil -> nil
    end
  end

  # ── Diagnostics (mix macaw_auth.ldap.check) ────────────────────────────

  @doc """
  Runs the sign-in flow for `username` without signing in, and says how
  each step went: `[{step, :ok | :error, detail}]`, ending at the first
  failure. The steps: connect, TLS, find the user's DN (the search), bind,
  read attributes, username, the bind for the groups (a direct bind with a
  groups account only), groups, required group, roles, external id. The passwords, the
  user's and the service account's, appear nowhere in the result.
  """
  @spec diagnose(t(), String.t(), String.t() | nil) :: [{String.t(), :ok | :error, String.t()}]
  def diagnose(_source, _username, password) when password in [nil, ""],
    do: [{"password", :error, explain(:empty_password)}]

  def diagnose(%__MODULE__{} = source, username, password) do
    username = String.trim(username || "")
    where = "#{source.host}:#{source.port}"

    with {:connect, :ok} <- {:connect, reachable(source)},
         {:tls, {:ok, conn}} <- {:tls, connect(source)} do
      steps =
        [
          {"connect", :ok, "#{where} is reachable"},
          {"TLS", :ok, transport(source)} | diagnosed(conn, source, username, password)
        ]

      :eldap.close(conn)
      steps
    else
      {:connect, {:error, reason}} ->
        [{"connect", :error, "#{where}: #{explain(reason)}"}]

      {:tls, {:error, reason}} ->
        [{"connect", :ok, "#{where} is reachable"}, {"TLS", :error, explain(reason)}]
    end
  end

  defp transport(source) do
    verify =
      if source.verify_peer,
        do: "certificate and hostname verified",
        else: "certificate NOT verified (verify_peer: false)"

    cond do
      source.ssl -> "LDAPS, #{verify}#{trust(source)}"
      source.starttls -> "StartTLS, #{verify}#{trust(source)}"
      true -> "plain LDAP: passwords are sent unencrypted (allow_plaintext: true)"
    end
  end

  # What TLS verifies the directory against: the file's certificates or the system's.
  defp trust(%{verify_peer: false}), do: ""

  defp trust(%{cacertfile: nil, cacerts: certs}),
    do: ", against the system's CA certificates (#{length(certs || [])})"

  defp trust(%{cacertfile: path, cacerts: certs}),
    do: ", against #{path} (#{length(certs || [])} #{plural(length(certs || []))})"

  defp plural(1), do: "certificate"
  defp plural(_), do: "certificates"

  defp diagnosed(conn, source, username, password) do
    user_steps = [
      {"find the user's DN", :dn, fn _ -> find_dn(conn, source, username) end,
       &"#{finding(source, username)}: DN #{&1}"},
      {"bind as the user", :bound,
       fn s -> with(:ok <- bind(conn, source, s.dn, password), do: {:ok, true}) end,
       fn _ -> "the password was accepted" end},
      {"read attributes", :entry, fn s -> read_entry(conn, source, s.dn) end,
       &describe_entry(source, &1)},
      {"username", :username, fn s -> username(source, s.entry, username) end, &"#{&1}"}
    ]

    access_steps = [
      {"required group", :required,
       fn s ->
         with :ok <- required_group(source, s.groups), do: {:ok, source.required_group}
       end, &if(&1, do: "member of #{&1}", else: "none required")},
      {"roles", :roles, fn s -> roles(source, s.groups) end, &Enum.join(&1, ", ")},
      {"external id", :external_id, fn s -> external_id(source, s.entry, s.dn) end,
       &id_spelling(source, &1)}
    ]

    (user_steps ++ group_steps(conn, source) ++ access_steps)
    |> Enum.reduce_while({[], %{}}, fn {label, key, run, describe}, {acc, state} ->
      case run.(state) do
        {:ok, value} ->
          {:cont, {[{label, :ok, describe.(value)} | acc], Map.put(state, key, value)}}

        {:error, reason} ->
          {:halt, {[{label, :error, explain(reason)} | acc], state}}
      end
    end)
    |> elem(0)
    |> Enum.reverse()
  end

  # A direct bind's groups account is a step of its own, before the groups
  # are read with it.
  defp group_steps(conn, %{search: nil, groups: %{from: :search, bind_dn: bind_dn}} = source)
       when is_binary(bind_dn) do
    [
      {"bind for the groups", :group_bind,
       fn _ -> with(:ok <- group_bind(conn, source), do: {:ok, bind_dn}) end, &"bound as #{&1}"},
      {"groups", :groups, fn s -> search_groups(conn, source, s.dn, s.entry, s.username) end,
       &describe_groups/1}
    ]
  end

  defp group_steps(conn, source),
    do: [
      {"groups", :groups, fn s -> groups(conn, source, s.dn, s.entry, s.username) end,
       &describe_groups/1}
    ]

  defp describe_groups([]), do: "none"
  defp describe_groups(groups), do: Enum.map_join(groups, ", ", fn g -> g.cn || g.dn end)

  defp finding(%{user_dn_template: t}, _username) when is_binary(t), do: "direct bind"

  defp finding(%{search: search}, username) do
    filter = String.replace(search.filter, "{username}", Escape.filter_value(username))
    as = if search.bind_dn, do: "as #{search.bind_dn}", else: "anonymously"
    "searched #{search.base_dn} for #{filter} #{as}"
  end

  # The id as the column stores it, lower-case hex of its bytes, so a binary objectGUID
  # never puts raw bytes on the operator's terminal (#14).
  defp id_spelling(%{id_attr: :dn}, dn), do: "the DN, #{dn} (id_attr: :dn)"

  defp id_spelling(source, id),
    do:
      "#{Macaw.Auth.Native.ExternalId.encode(id)} (as stored: hex of its bytes), " <>
        "read #{id_reader(source)}"

  defp id_reader(%{search: %{bind_dn: bind_dn}}) when is_binary(bind_dn), do: "as #{bind_dn}"
  defp id_reader(_source), do: "as the user"

  defp describe_entry(source, entry) do
    "id (#{source.id_attr}): #{id_values(source, entry)}; " <>
      "username: #{first(entry, source.username_attr)}; email: #{first(entry, source.email_attr)}; " <>
      "display name: #{first(entry, source.display_name_attr)}"
  end

  # ── eldap ──────────────────────────────────────────────────────────────

  # The user search needs two entries at most: one, or ambiguous. Whatever was cut short may
  # have had a second, so it is ambiguous too, not the one that came back.
  defp user_search(conn, source, base, filter) do
    case search(
           conn,
           source,
           base,
           filter,
           ["dn"],
           :search_failed,
           :eldap.wholeSubtree(),
           :empty,
           2
         ) do
      {:truncated, _entries} -> {:error, :ambiguous_user}
      answer -> answer
    end
  end

  # Entries as {dn, %{lower-case attribute => [binary values]}}, or `{:truncated, entries}`
  # for what the server cut short (#84). A base that doesn't
  # exist (`noSuchObject`) finds nothing, but for the groups' base, `missing` `:refuse`:
  # there it is a misconfiguration that would silently strip every user's roles (#35).
  defp search(
         conn,
         source,
         base,
         filter,
         attrs,
         reason,
         scope,
         missing,
         limit
       ) do
    forget_truncation()

    opts = [
      base: bytes(base),
      filter: filter,
      scope: scope,
      attributes: Enum.map(attrs, &String.to_charlist/1),
      timeout: source.timeout_ms,
      size_limit: limit
    ]

    case :eldap.search(conn, opts) do
      {:ok, {:eldap_search_result, entries, _referrals, _controls}} ->
        whole_or_truncated(Enum.map(entries, &entry/1))

      {:ok, {:eldap_search_result, entries, _referrals}} ->
        whole_or_truncated(Enum.map(entries, &entry/1))

      {:ok, {:referral, _urls}} ->
        {:error, warn(source, :referral)}

      {:error, :noSuchObject} ->
        if missing == :refuse,
          do: {:error, warn(source, :group_base_missing)},
          else: {:ok, []}

      {:error, _} ->
        {:error, warn(source, reason)}
    end
  end

  defp whole_or_truncated(entries) do
    receive do
      {__MODULE__, :truncated} -> {:truncated, entries}
    after
      0 -> {:ok, entries}
    end
  end

  defp forget_truncation do
    receive do
      {__MODULE__, :truncated} -> forget_truncation()
    after
      0 -> :ok
    end
  end

  defp entry({:eldap_entry, dn, attrs}) do
    {:erlang.list_to_binary(dn),
     Map.new(attrs, fn {name, values} ->
       {name |> to_string() |> String.downcase(), Enum.map(values, &:erlang.list_to_binary/1)}
     end)}
  end

  defp warn(source, reason) do
    Logger.warning(
      "LDAP source #{source.name}: #{explain(reason)} (#{source.host}:#{source.port})"
    )

    reason
  end
end
