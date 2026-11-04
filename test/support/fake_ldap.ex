defmodule Macaw.Auth.Test.FakeLdap do
  @moduledoc """
  A directory for the LDAP source's own flow, without the fixture: a TCP
  listener on 127.0.0.1 speaking plain LDAP through `:eldap`'s own ASN.1
  codec (`ELDAPv3`), so the real `Macaw.Auth.Native.Source.Ldap` runs
  against it unchanged (`ssl: false, allow_plaintext: true`).

  The directory is a map:
  - `binds`: DN => password, the binds it accepts;
  - `entries`: DN => `%{attribute => [value]}`, read by a base-object search;
  - `groups`: `[%{dn, cn, members}]`, found by an equality match on a
    member attribute (`member`, `uniqueMember`, `memberUid`) whose value is
    in `members`; an equality match on any other attribute finds the
    `entries` holding that value, as a user search does;
  - `group_readers`: the DNs whose bind may read the groups (`:anyone`, the
    default, for any bind). Any other bind's group search finds nothing, as
    a directory restricting reads does;
  - `bases`: the DNs a subtree search may start from (`:any`, the default);
    one from any other answers `noSuchObject`, as a base that doesn't exist;
  - `server_size_limit`: the most entries a search answers before `sizeLimitExceeded`
    (0, none), as a server's configured limit does;
  - `fail`: result codes to answer instead (`%{bind: %{dn => code}, search:
    %{base => code}, start_tls: code}`): a bind of that DN, a search from that
    base, a StartTLS request. `:referral` carries a referral URL, as a directory
    that sends the request to another server does. A StartTLS request with no
    code configured is `:unavailable` (the fake speaks no TLS);
  - `readers`: attribute => the DNs whose bind may read it on an entry
    (`%{"entryUUID" => ["cn=svc,…"]}`); any other bind's read of an entry
    leaves it out, as an ACL on an operational attribute does. Unlisted
    attributes are readable by any bind.

  It tells the process that started it each bind, `{:fake_ldap, :bind, dn,
  password}`, and each group search, `{:fake_ldap, :group_search, bound_dn}`.
  """

  import ExUnit.Callbacks, only: [start_supervised!: 1]

  @doc "Starts the directory under the test's supervisor; its port."
  @spec start(map()) :: :inet.port_number()
  def start(directory) do
    owner = self()

    directory =
      Map.merge(
        %{
          binds: %{},
          entries: %{},
          groups: [],
          group_readers: :anyone,
          bases: :any,
          fail: %{},
          server_size_limit: 0,
          readers: %{}
        },
        directory
      )

    start_supervised!(
      Supervisor.child_spec(
        {Task,
         fn ->
           {:ok, listen} =
             :gen_tcp.listen(0, [:binary, packet: :asn1, active: false, ip: {127, 0, 0, 1}])

           {:ok, port} = :inet.port(listen)
           send(owner, {:fake_ldap, :port, port})
           accept(listen, directory, owner)
         end},
        id: make_ref()
      )
    )

    receive do
      {:fake_ldap, :port, port} -> port
    end
  end

  defp accept(listen, directory, owner) do
    {:ok, socket} = :gen_tcp.accept(listen)
    # Linked, so a request it can't answer fails the test.
    pid = spawn_link(fn -> serve(socket, directory, owner) end)
    :ok = :gen_tcp.controlling_process(socket, pid)
    send(pid, :go)
    accept(listen, directory, owner)
  end

  defp serve(socket, directory, owner) do
    receive do
      :go -> loop(socket, directory, owner, nil)
    end
  end

  defp loop(socket, directory, owner, bound) do
    case :gen_tcp.recv(socket, 0) do
      {:ok, data} ->
        {:ok, {:LDAPMessage, id, op, _controls}} = :ELDAPv3.decode(:LDAPMessage, data)

        case handle(op, directory, owner, bound) do
          {:reply, replies, bound} ->
            for reply <- replies do
              {:ok, bytes} =
                :ELDAPv3.encode(:LDAPMessage, {:LDAPMessage, id, reply, :asn1_NOVALUE})

              :ok = :gen_tcp.send(socket, bytes)
            end

            loop(socket, directory, owner, bound)

          :close ->
            :gen_tcp.close(socket)
        end

      {:error, :closed} ->
        :ok
    end
  end

  defp handle({:bindRequest, {:BindRequest, _version, dn, {:simple, password}}}, dir, owner, _) do
    {dn, password} = {to_string(dn), to_string(password)}
    send(owner, {:fake_ldap, :bind, dn, password})

    case {get_in(dir.fail, [:bind, dn]), Map.fetch(dir.binds, dn)} do
      {code, _} when code != nil -> {:reply, [bind_response(code)], nil}
      {nil, {:ok, ^password}} -> {:reply, [bind_response(:success)], dn}
      _ -> {:reply, [bind_response(:invalidCredentials)], nil}
    end
  end

  defp handle({:extendedReq, {:ExtendedRequest, _oid, _value}}, dir, _owner, bound) do
    code = Map.get(dir.fail, :start_tls, :unavailable)

    {:reply,
     [
       {:extendedResp,
        {:ExtendedResponse, code, "", "", referral(code), :asn1_NOVALUE, :asn1_NOVALUE}}
     ], bound}
  end

  defp handle({:searchRequest, request}, dir, owner, bound) do
    {:SearchRequest, base, scope, _deref, size, _time, _types, filter, _attrs} = request
    base = to_string(base)
    send(owner, {:fake_ldap, :size_limit, size})

    cond do
      code = get_in(dir.fail, [:search, base]) ->
        {:reply, [{:searchResDone, result(code)}], bound}

      dir.bases != :any and scope == :wholeSubtree and base not in dir.bases ->
        {:reply, [{:searchResDone, result(:noSuchObject)}], bound}

      true ->
        {:reply, found(dir, owner, bound, base, scope, filter) |> within(size, dir), bound}
    end
  end

  defp handle({:unbindRequest, _}, _dir, _owner, _bound), do: :close

  defp found(dir, owner, bound, base, scope, filter) do
    found =
      case {scope, filter} do
        {:baseObject, _} ->
          case Map.fetch(dir.entries, base) do
            {:ok, attrs} -> [{base, readable(dir, bound, attrs)}]
            :error -> []
          end

        {:wholeSubtree, {:equalityMatch, {:AttributeValueAssertion, attr, value}}} ->
          if to_string(attr) in ~w(member uniqueMember memberUid) do
            send(owner, {:fake_ldap, :group_search, bound})
            groups(dir, bound, to_string(value))
          else
            holding(dir, to_string(attr), to_string(value))
          end
      end

    entries =
      for {dn, attrs} <- found do
        {:searchResEntry,
         {:SearchResultEntry, dn,
          for({name, values} <- attrs, do: {:PartialAttribute, name, values})}}
      end

    entries ++ [{:searchResDone, result(:success)}]
  end

  # As a server does: a client's size limit, and its own (`server_size_limit`), cut the
  # answer short with `sizeLimitExceeded` and the entries so far.
  defp within(answer, size, dir) do
    {entries, done} = Enum.split(answer, -1)

    case [size, Map.get(dir, :server_size_limit, 0)]
         |> Enum.filter(&(&1 > 0))
         |> Enum.min(fn -> nil end) do
      limit when is_integer(limit) and length(entries) > limit ->
        Enum.take(entries, limit) ++ [{:searchResDone, result(:sizeLimitExceeded)}]

      _within ->
        entries ++ done
    end
  end

  defp readable(dir, bound, attrs) do
    Map.reject(attrs, fn {name, _values} ->
      case Map.fetch(dir.readers, name) do
        {:ok, readers} -> bound not in readers
        :error -> false
      end
    end)
  end

  defp holding(dir, attr, value) do
    for {dn, attrs} <- dir.entries,
        {name, values} <- attrs,
        String.downcase(name) == String.downcase(attr),
        value in values,
        do: {dn, attrs}
  end

  defp groups(dir, bound, value) do
    if dir.group_readers == :anyone or bound in dir.group_readers,
      do: for(g <- dir.groups, value in g.members, do: {g.dn, %{"cn" => [g.cn]}}),
      else: []
  end

  defp bind_response(code),
    do: {:bindResponse, {:BindResponse, code, "", "", referral(code), :asn1_NOVALUE}}

  defp result(code), do: {:LDAPResult, code, "", "", referral(code)}

  defp referral(:referral), do: [~c"ldap://other.example.test/dc=elsewhere"]
  defp referral(_code), do: :asn1_NOVALUE
end
