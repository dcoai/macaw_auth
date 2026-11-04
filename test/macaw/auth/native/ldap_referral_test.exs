defmodule Macaw.Auth.Native.Source.Ldap.ReferralTest do
  @moduledoc """
  A directory's referral, and any other result code, at each step of the LDAP
  source's sign-in (#65): StartTLS, the service bind, the user's bind, and the
  searches for the user, their entry and their groups. A referral is never followed
  (it would send the credentials to a server the source doesn't name): it is
  `:referral`, logged naming the source, and the chain goes on to the next source.
  Against `Macaw.Auth.Test.FakeLdap`'s `fail` codes.
  """

  use Macaw.Auth.DataCase, async: false
  use ExUnitProperties

  import ExUnit.CaptureLog

  alias Macaw.Auth.Native
  alias Macaw.Auth.Native.Source.Ldap
  alias Macaw.Auth.Test.FakeLdap
  alias Macaw.Auth.User

  @base "dc=example,dc=test"
  @users "cn=users,#{@base}"
  @groups "cn=groups,#{@base}"
  @svc "cn=svc,#{@base}"

  # Every LDAPResult code (RFC 4511 §4.1.9) but success.
  @codes ~w(operationsError protocolError timeLimitExceeded sizeLimitExceeded compareFalse
            compareTrue authMethodNotSupported strongAuthRequired referral adminLimitExceeded
            unavailableCriticalExtension confidentialityRequired saslBindInProgress
            noSuchAttribute undefinedAttributeType inappropriateMatching constraintViolation
            attributeOrValueExists invalidAttributeSyntax noSuchObject aliasProblem
            invalidDNSyntax aliasDereferencingProblem inappropriateAuthentication
            invalidCredentials insufficientAccessRights busy unavailable unwillingToPerform
            loopDetect namingViolation objectClassViolation notAllowedOnNonLeaf notAllowedOnRDN
            entryAlreadyExists objectClassModsProhibited affectsMultipleDSAs other)a

  defp dn(name), do: "uid=#{name},#{@users}"

  defp directory(fail) do
    %{
      binds: %{dn("lou") => "lou-pw", @svc => "svc-pw"},
      entries: %{dn("lou") => %{"uid" => ["lou"], "entryUUID" => ["l-1"]}},
      groups: [%{dn: "cn=staff,#{@groups}", cn: "staff", members: ["lou"]}],
      fail: fail
    }
  end

  # The step a code is answered at, as the source configuration that reaches it and
  # the fake's `fail` that answers it there.
  defp step(:start_tls, code),
    do: {%{ssl: false, starttls: true, allow_plaintext: false}, %{start_tls: code}}

  defp step(:service_bind, code), do: {search_mode(), %{bind: %{@svc => code}}}
  defp step(:user_bind, code), do: {%{}, %{bind: %{dn("lou") => code}}}
  defp step(:user_search, code), do: {search_mode(), %{search: %{@users => code}}}
  defp step(:read_entry, code), do: {%{}, %{search: %{dn("lou") => code}}}
  defp step(:group_search, code), do: {%{}, %{search: %{@groups => code}}}

  @steps [:start_tls, :service_bind, :user_bind, :user_search, :read_entry, :group_search]

  defp search_mode do
    %{
      user_dn_template: nil,
      search: %{
        base_dn: @users,
        filter: "(uid={username})",
        bind_dn: @svc,
        bind_password: "svc-pw"
      }
    }
  end

  defp source(port, attrs) do
    Map.merge(
      %{
        type: :ldap,
        name: "nas",
        host: "127.0.0.1",
        port: port,
        ssl: false,
        allow_plaintext: true,
        user_dn_template: "uid={username},#{@users}",
        groups: %{base_dn: @groups, member_attr: "memberUid"},
        default_role: "viewer"
      },
      attrs
    )
  end

  defp ldap(port, attrs) do
    {:ok, source} = Ldap.parse(source(port, attrs), [])
    source
  end

  defp at(step, code) do
    {attrs, fail} = step(step, code)
    port = FakeLdap.start(directory(fail))
    {port, attrs}
  end

  @tag verifies: "ldap-referral"
  test "a referral at each step is :referral, logged naming the source, and never followed" do
    for step <- @steps do
      {port, attrs} = at(step, :referral)
      src = ldap(port, attrs)

      log =
        capture_log(fn ->
          assert Ldap.authenticate(src, "lou", "lou-pw", []) == {:error, :referral}, "#{step}"
        end)

      assert log =~ "LDAP source nas: the directory answered a referral", "#{step}"
      refute log =~ "lou-pw"
      refute Ldap.knows?(src, :referral)

      # The diagnosis stops at the step that got it, saying so.
      {label, :error, words} = src |> Ldap.diagnose("lou", "lou-pw") |> List.last()
      assert words == Ldap.explain(:referral), "#{step}: #{label}"
    end

    # Without one, the same directory signs lou in: the fake answers as configured.
    {port, attrs} = at(:user_bind, nil)

    assert {:ok, %{username: "lou", roles: ["viewer"]}} =
             Ldap.authenticate(ldap(port, attrs), "lou", "lou-pw", [])
  end

  @tag verifies: "ldap-referral"
  test "a directory that refers passes the attempt on: a local user still signs in" do
    local_user!("lou", "local-pw")

    for step <- @steps do
      {port, attrs} = at(step, :referral)
      configure!(sources: [source(port, attrs), %{type: :password}])

      capture_log(fn ->
        assert {:ok, %User{username: "lou", source: "local"}} =
                 Native.authenticate(%{username: "lou", password: "local-pw"}),
               "#{step}"
      end)
    end
  end

  describe "a search the directory cut short (#84)" do
    @tag verifies: "ldap-search-truncated"
    test "the user search is ambiguous, whatever came back, and asks for two at most" do
      port =
        FakeLdap.start(
          %{
            directory(%{})
            | entries: %{
                dn("lou") => %{"uid" => ["lou"], "entryUUID" => ["l-1"]},
                dn("loo") => %{"uid" => ["lou"], "entryUUID" => ["l-2"]}
              }
          }
          |> Map.put(:server_size_limit, 1)
        )

      assert Ldap.authenticate(ldap(port, search_mode()), "lou", "lou-pw", []) ==
               {:error, :ambiguous_user}

      assert_received {:fake_ldap, :size_limit, 2}
    end

    @tag verifies: "ldap-search-truncated"
    test "the group search is refused and logged, and reads at most 1000" do
      groups = fn n ->
        for i <- 1..n, do: %{dn: "cn=g#{i},#{@groups}", cn: "g#{i}", members: ["lou"]}
      end

      # Cut short by the server's own limit.
      port =
        FakeLdap.start(%{directory(%{}) | groups: groups.(3)} |> Map.put(:server_size_limit, 2))

      log =
        capture_log(fn ->
          assert Ldap.authenticate(ldap(port, %{}), "lou", "lou-pw", []) ==
                   {:error, :group_search_failed}
        end)

      assert log =~ "more groups than the source reads"
      assert_received {:fake_ldap, :size_limit, 1000}

      # Reaching the limit can't be told from it, and 999 is within.
      port = FakeLdap.start(%{directory(%{}) | groups: groups.(1000)})

      capture_log(fn ->
        assert Ldap.authenticate(ldap(port, %{}), "lou", "lou-pw", []) ==
                 {:error, :group_search_failed}
      end)

      port = FakeLdap.start(%{directory(%{}) | groups: groups.(999)})
      assert {:ok, %{username: "lou"}} = Ldap.authenticate(ldap(port, %{}), "lou", "lou-pw", [])
    end

    @tag verifies: "ldap-search-truncated"
    test "a base read asks for one, and the report's function drops all but its line" do
      port = FakeLdap.start(directory(%{}))
      assert {:ok, _} = Ldap.authenticate(ldap(port, %{}), "lou", "lou-pw", [])
      assert_received {:fake_ldap, :size_limit, 1}

      report = Ldap.truncation_reporter(self())

      log =
        capture_log(fn ->
          assert report.(2, ~c"bind request = ~p~n", ["a-password"]) == :ok
          assert report.(2, ~c"search reply = searchResDone ~n", []) == :ok
        end)

      assert log == ""
      refute_received {Macaw.Auth.Native.Source.Ldap, :truncated}

      report.(2, ~c"[TRUNCATED] search reply = searchResDone ~n", [])
      assert_received {Macaw.Auth.Native.Source.Ldap, :truncated}
    end
  end

  @tag verifies: "ldap-result-codes"
  property "any result code at any step answers a value, never a raise" do
    check all(step <- member_of(@steps), code <- member_of(@codes), max_runs: 60) do
      {port, attrs} = at(step, code)

      # A value either way; sizeLimitExceeded at a search is a refusal, never the entries
      # so far read as all of them (#84).
      capture_log(fn ->
        case Ldap.authenticate(ldap(port, attrs), "lou", "lou-pw", []) do
          {:ok, %{username: "lou"}} ->
            refute code == :sizeLimitExceeded and
                     step in [:user_search, :read_entry, :group_search]

          {:error, reason} when is_atom(reason) ->
            assert is_binary(Ldap.explain(reason))
        end
      end)
    end
  end
end
