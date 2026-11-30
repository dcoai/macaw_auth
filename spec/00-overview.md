# 00 — Overview {#auth-overview}

## 1. What macaw_auth holds {#auth-holds}

<!-- surfex: class orientation -->

Eight projects carried their own authentication, in three lineages, about 17,600 lines of it, and the copies had drifted on security: a DN-escaping bug fixed in one lineage and live in another, four projects without login throttling, two storing session tokens in the clear, two unable to revoke an open LiveView (macaw_compose#32). `macaw_auth` implements it once, grown from the exio and macaw lineage, which carried every fix the others lacked. It holds:
- **the contract** an app uses, the same whatever backend is behind it: `Macaw.Auth` (sign-in, sessions, steps, paths, revocation that reaches open pages, the viewer, authorization), the `Macaw.Auth.Backend` behavior, the `Macaw.Auth.Authorizer` behavior the app implements, and the `Macaw.Auth.User` and `Macaw.Auth.Session` structs ([01](01-contract.md));
- **the request side:** `Macaw.Auth.Plug`, plugs for a Phoenix router ([02](02-plugs.md));
- **the LiveView side:** `Macaw.Auth.Live`, `on_mount` hooks that disconnect a page the moment its session is revoked ([03](03-live.md));
- **the conformance kit:** `Macaw.Auth.Conformance`, the tests every backend runs ([04](04-conformance.md));
- **the native backend,** `Macaw.Auth.Native`, on the host's Ecto repo: its configuration and sign-in ([05](05-native-config.md)), a chain of sources with local passwords and just-in-time provisioning ([06](06-native-sources.md)), LDAP over OTP's `:eldap` ([07](07-native-ldap.md)), bcrypt or argon2 ([08](08-native-hashers.md)), hashed sessions ([09](09-native-sessions.md)), the sign-in throttle ([10](10-native-throttle.md)), TOTP and recovery codes ([11](11-native-totp.md)), the generator of its migrations ([12](12-native-migrations.md)), and administering its users: the first admin at boot, `mix macaw_auth.user`, and the same commands as release entry points for an app's `<app>-ctl` ([13](13-native-users.md)).

## 2. A contract with backends behind it {#auth-shape}

<!-- surfex: class orientation -->

A consumer needs only a narrow contract: who the current user is, plugs and hooks that guard requests and pages, and a session's lifecycle (sign in, sign out, list, revoke one or all, with the push to open pages). Everything else (storage, LDAP binding, TOTP sealing, the throttle, the hasher) is a backend's own, so the contract never forces a backend to reimplement the native feature set (macaw_compose#32, owner amendment of 2026-10-26).

- **What is the same for every backend is `Macaw.Auth`'s:** the steps a session owes and their order, the configured paths, the revocation push, the viewer, and the plugs and hooks built on them ([01 §1](01-contract.md#auth-contract-facade)).
- **What differs is the backend's:** who someone is, and their sessions, the nine session callbacks of `Macaw.Auth.Backend`, and the tenth, `check_config!/0`, which checks the backend's configuration at boot ([01 §2](01-contract.md#auth-backend)).
- **What a user may do is the app's:** its `Macaw.Auth.Authorizer`, `config :macaw_auth, authorizer: MyApp.Authorizer`, never the backend's ([01 §9](01-contract.md#auth-authorize)).
- **The backend is the developer's build-time choice,** `config :macaw_auth, backend: Macaw.Auth.Native` ([01 §1.1](01-contract.md#auth-backend-config)).
- **Two backends exist:** `Macaw.Auth.Native`, in this library, and `Macaw.Auth.Ash`, over AshAuthentication, in its own library, [macaw_auth_ash](https://github.com/dcoai/macaw_auth_ash/blob/main/spec/00-overview.md#ash-overview), so `macaw_auth` never depends on Ash. The kit runs against both.

The test suite carries a third, `Macaw.Auth.Test.MemoryBackend` (`test/support`): the smallest correct implementation of the behavior, users and sessions in ETS, which proves the contract, the plugs and the hooks without a database.

## 3. Dependencies {#auth-dependencies}

- **Runtime, required:**
  - `phoenix` (`~> 1.7`), `phoenix_live_view` (`~> 1.0`) and `phoenix_pubsub` (`~> 2.1`). Every adopter is a Phoenix app, so the plugs redirect with `Phoenix.Controller.redirect/2` and flash with `put_flash/3`, and the hooks are always compiled. Keeping the plugs plain Plug meant re-implementing what Phoenix already does safely: the first, hand-written redirect missed the local-path check Phoenix has built in (an open redirect, fixed before merge) (macaw_compose#32, owner decision of 2026-10-27; done in #51);
  - `plug` and `telemetry`;
  - `ecto_sql`, for the native backend's store: the host gives its repo, and `mix macaw_auth.gen.migration` writes the tables into the host ([12](12-native-migrations.md));
  - `nimble_totp`, for the second factor ([11](11-native-totp.md));
  - `macaw_host` (pinned by git to its main at macaw_host#54's merge until its release): the request plugs, `Macaw.Plug.*`, which merged in from macaw_plug (dco-tek/macaw/macaw#478 decision 6b, #114): the host runs `Macaw.Plug.ClientIp` ahead of the plugs, so `conn.remote_ip` is the client's address the throttle counts ([macaw_host 10](https://github.com/dcoai/macaw_host/blob/main/spec/10-client-ip.md)). The throttle itself stays here: backoff after failures is a different policy from a request rate (macaw_compose#34). No `macaw_auth` module calls the plugs; the dependency is the pipeline's order. It is also the release side of `<app>-ctl`'s protocol, `Macaw.Host.Release` (the arguments as JSON in `<PREFIX>_CTL_ARGS`, the password in `<PREFIX>_CTL_PASSWORD`, JSON lines out, a failure one line on stderr and exit status 1), which the user commands' release entry points speak ([13 §5](13-native-users.md#auth-users-release), [macaw_host 03 §1](https://github.com/dcoai/macaw_host/blob/main/spec/03-release.md#host-release-protocol)) (macaw_compose#75);
- **Runtime, optional:** `bcrypt_elixir` (`~> 3.2`) and `argon2_elixir` (`~> 4.1`). Each hasher is compiled only when its library is present; the configured one must be, checked when the configuration is read, with a named error ([08 §1](08-native-hashers.md#auth-hasher-behavior)).
- **OTP applications:** `:logger`, `:crypto`, `:eldap`, `:ssl`, `:public_key`. No LDAP library: the directory is spoken to over OTP's `:eldap`, as every adopter did.
- **Test only:** `ecto_sqlite3` (the test repo is SQLite by default, so `mix test` needs nothing installed, migrated with the generated migrations, so what ships is what is tested), `postgrex` (with `MACAW_AUTH_TEST_DB=postgres`, against `PGHOST` and friends, **the whole suite runs on Postgres too,** from an empty database, in CI's `test:postgres` job, #89) and `stream_data`. The `:ldap` tests need macaw's OpenLDAP fixture directory (the `ci-ldap` image in CI) and run when `MACAW_AUTH_LDAP_HOST` names it; otherwise they are excluded.
- **Dev and test only:** `extla` (`~> 0.6.0`, from Hex), the model checker for the throttle's model ([10 §7](10-native-throttle.md#auth-throttle-model)), and `surfex` (`~> 0.11.0`), which keeps spec, tests and code aligned. Dev and test dependencies are not transitive, so neither reaches a host.
- **Elixir** 1.18 or newer.

**The application** (`Macaw.Auth.Application`) starts two processes: `Macaw.Auth.Registry`, a `Registry` with duplicate keys, the local revocation channel ([01 §6](01-contract.md#auth-revocation)); and `Macaw.Auth.Native.Throttle`, the throttle's sweep (its counts are rows in the native backend's repo), started whichever backend is configured ([10 §6](10-native-throttle.md#auth-throttle-table)). Before either, it reads the host's public URL, when one is declared (`config :macaw_auth, public_url:`), so one that is not an http or https URL refuses boot, named ([02 §10.3](02-plugs.md#auth-plug-secure)); then it calls the configured backend's `check_config!/0`, whichever backend `:backend` names, so a fault in that backend's configuration refuses boot, named ([01 §2.9](01-contract.md#auth-backend-check-config)); with `:backend` unset, it asks no backend and starts.

```test:application-children
the application starts Macaw.Auth.Registry and Macaw.Auth.Native.Throttle; Macaw.Auth.subscribe/1 then succeeds without a :pubsub, and Throttle.check/3 answers
```

It was released by git tag until v0.4.0, and on Hex from v0.4.1: v0.1.0; v0.1.1, which added `Macaw.Auth.announce_revoked/2` for the Ash backend (macaw_compose#53); and v0.2.0, which changed the backend contract: `session_idle_seconds/1` is a new callback, for the remember cookie (macaw_compose#77), `create_session/2` and `complete_step/3` may refuse with `{:error, :invalid}`, and the kit's fixtures delete users (`delete!/1`) (macaw_compose#74). A backend written for v0.1 must follow all three. v0.3.0 adds, without changing the backend contract: the first admin at boot, `mix macaw_auth.user` and its release entry points ([13](13-native-users.md)) (macaw_compose#79); and authorization, the app's `Macaw.Auth.Authorizer` with `Macaw.Auth.authorize/3`, the plug `authorize/2` and the hook `{:authorize, action}`, closed when no authorizer is configured ([01 §9](01-contract.md#auth-authorize)) (macaw_compose#80). v0.3.1 sends a signed-out request through the plug `require_role/2` to sign in, remembering where a `GET` was going, as `require_authenticated/2` and the plug `authorize/2` do, where it went home before, so it agrees with the hook `{:require_role, roles}`; a signed-in user without the role still goes home ([02 §4](02-plugs.md#auth-plug-require-role)) (macaw_compose#88). It also releases the native backend's `complete_step/3` honoring `:now` when it equals the session's `updated_at` ([09 §6](09-native-sessions.md#auth-sessions-steps)) (macaw_compose#65). v0.4.0 changes the backend contract: `check_config!/0` is a new, required callback, which the application calls at start for whichever backend is configured, so any backend's misconfiguration refuses boot where before only the native backend's did, and the kit checks it ([01 §2.9](01-contract.md#auth-backend-check-config)) (macaw_compose#89). A backend written for v0.3 must add it. v0.4.1 is the first release on Hex: `macaw_plug` and `macaw_host` from Hex, `~> 0.1.4` each, where they were git tags (macaw#155); nothing else changes. v0.4.2 takes `macaw_plug ~> 0.2.0`, whose new options are its security headers', which `macaw_auth` doesn't use, so a host can use both (macaw#178); nothing else changes. v0.4.3 takes `macaw_host ~> 0.2.0` the same way: its protocol helpers, all `macaw_auth` uses, are unchanged (macaw#182); nothing else changes. v0.5.0 is breaking: enrollment owed at sign-in is carried by a sealed ticket with no session, and the backend contract gains its three callbacks; the throttle persists per account in a table; a directory user's external id has one spelling in a column of its own (two generated migrations); `delete_user/2`; Secure on the remember cookie follows a declared https `public_url`; direct-bind LDAP reads groups through a service account; and it takes `macaw_host ~> 0.3.0` (macaw#93, #101, #188).

## 4. The boundary with Macaw composition {#auth-boundary}

<!-- surfex: class orientation -->

Macaw's composition libraries (`macaw_layers`, `macaw_data`, `macaw_compose`, `macaw_live`) never depend on `macaw_auth`, and an identity or access system stays a non-goal of composition: the viewer arrives from the host ([macaw_compose 00 §2](https://github.com/dcoai/macaw/blob/main/spec/00-overview.md#overview-goals), goal 3). `macaw_auth` is what a host may get the viewer from: `Macaw.Auth.viewer/1` turns the signed-in user into a Macaw page's viewer, identity and roles only, never display preferences, which are state ([01 §8](01-contract.md#auth-viewer)). It sits with `macaw_plug` and `macaw_host` among the family's host libraries ([macaw_compose 00 §4](https://github.com/dcoai/macaw/blob/main/spec/00-overview.md#overview-packaging)).

## 5. Defaults are closed {#auth-closed}

Every setting that grants trust or loosens a policy defaults to granting nothing:
- **a misconfigured backend refuses boot:** the application asks the configured backend to check its whole configuration before it starts anything, and a fault stops it, named, rather than letting it start and fail at a sign-in ([01 §2.9](01-contract.md#auth-backend-check-config));
- **an LDAP source refuses to send a password in the clear** unless `allow_plaintext: true` names the decision, at configuration and again at connect ([07 §1.1](07-native-ldap.md#auth-ldap-transport));
- **a certificate is verified,** chain and hostname, unless `verify_peer: false` ([07 §2](07-native-ldap.md#auth-ldap-connect));
- **an anonymous directory search** needs `allow_anonymous_search: true` ([07 §1.2](07-native-ldap.md#auth-ldap-finding));
- **a directory user never takes over a row another source owns** ([06 §4](06-native-sources.md#auth-provision));
- **there is no registration:** a local user is made by the host (`Macaw.Auth.Native.create_user/1`, or an administrator's `mix macaw_auth.user add`), a directory user only by signing in, and **the first admin only while no user exists** ([13 §2](13-native-users.md#auth-users-bootstrap));
- **a password is never read from the command line:** the user commands take it from an environment variable and refuse one among their arguments ([13 §3.1](13-native-users.md#auth-users-passwords));
- **the release entry points have no default prefix:** without `env_prefix` they refuse ([13 §5](13-native-users.md#auth-users-release));
- **a role check passes only on membership,** and what a role allows is the app's ([02 §4](02-plugs.md#auth-plug-require-role));
- **with no authorizer configured, nothing is authorized:** `Macaw.Auth.authorize/3` is false, and the plug and the hook refuse ([01 §9](01-contract.md#auth-authorize));
- **the remember cookie is `secure` under https,** with no setting to turn it off; a declared https public URL can only add `secure` to a plain request, never remove it; and the cookie is set only when a sign-in asks for it ([02 §10](02-plugs.md#auth-plug-remember)).

## 6. Errors are values {#auth-errors-values}

**A failure is answered as a value** (#21): every public function that can fail on its input (a request, a setting, a configuration, a directory's answer) answers `{:ok, value}`, `:ok` or `{:error, reason}`, so a caller decides what a failure means and a request never crashes because a viewer, a host or a directory sent something wrong.
- **A function raises only as the `!` twin of a value-answering one of the same name** (`Macaw.Auth.path!/1` beside `path/1`, `Macaw.Auth.Native.Config.load!/0` beside `load/0`, `Macaw.Auth.Native.Seal.key!/1` beside `key/1`, `Macaw.Auth.Plug.public_scheme!/0` beside `public_scheme/0`), so a caller who wants the raise asks for it by name. The contract's `check_config!/0` ([01 §2.9](01-contract.md#auth-backend-check-config)) is such a twin by contract.
- **Nothing raises, throws or exits on input a viewer, a host's settings or a directory controls,** an implicit raise included (`Map.fetch!/2`, `hd/1`, a failed match, a `FunctionClauseError`). A fault of the library's own configuration met on a request is loud, logged as an error, and still a value: the second factor's `:second_factor_unavailable` ([11 §4](11-native-totp.md#auth-totp-seal)).
- **What a caller's code passes** (a plug's or a hook's options, a step atom, the kit's fixtures) may be refused by a raise: that is the caller's bug, surfaced where it is written. A Mix task fails as Mix tasks do (`Mix.raise/1`, an exit status), its logic beneath answering values.
- **The guard:** `ci/raises.exs`, the Macaw family's copy (claude-tools' `macaw_ci`, vendored byte for byte), runs in CI and fails on any `raise`, `reraise`, `throw` or `exit` in `lib/` outside `ci/raises_allowlist.exs`, and on an entry that matches no raise or whose class doesn't hold. The list holds exactly the `!` twins above (`:bang`) and the Mix tasks' refusals (`:mix_task`), each with its reason; it defaults to nothing. An implicit raise can't be seen by reading the source: that is the properties' job.
- **Readers of untrusted input are proven by properties,** over generated malformed input and about 40 seeds:

```test:untrusted-sign-in
over any credentials (any term, maps of junk username and password, non-maps among them), Native.authenticate/2 and Macaw.Auth.authenticate/1 answer {:error, _}
```

```test:untrusted-session
over any term, Macaw.Auth.fetch/1 and fetch_by_id/1, the native fetches by token and by id and a revocation answer a value, and verify_second_factor with that term as the code or as the session id answers a value
```

```test:untrusted-request
over any Plug session value and any remember cookie, fetch_current_user signs the request out (current_user nil), never a raise
```

```test:untrusted-config
over keyword lists and maps of the configuration's keys with junk values, Config.parse/2 answers {:ok, _} or {:error, message}
```

```test:untrusted-ldap
over maps of an LDAP source's keys with junk values, Ldap.parse/2 answers a value; for any username, Filter.build/2 answers {:ok, filter}, and dn_value/filter_value round-trip through their unescapes
```

## 7. Known gaps {#auth-gaps}

<!-- surfex: class orientation -->

Found while writing this spec from the code (v0.1.1); each section states what the code does, and these are open for the owner's decision. The bugs and smaller faults found then were fixed in v0.2.0 (macaw_compose#74).

**Gaps against the proposal (macaw_compose#32, #51):**
- **Not implemented:** warnings at boot on `verify_peer: false` and on a no-authentication mode.
- **No `Store` behavior.** The native backend is Ecto only; the behavior stays out until uficap adopts `macaw_auth` (macaw_compose#75, [13 §6](13-native-users.md#auth-users-store)).
- **The backend has no default.** The proposal made native the default backend; `Macaw.Auth.backend/0` raises when `:backend` is unset, and the application, asking no backend to check its configuration, starts ([01 §1.1](01-contract.md#auth-backend-config), [§2.9](01-contract.md#auth-backend-check-config)). Whether there should be one is open (macaw_compose#90).
- **The kit checks less than proposed.** It checks replay and revocation, but not timing parity, escaping or the throttle, which are the native backend's own tests ([04 §2](04-conformance.md#auth-kit-checks)).
- **A completed step is the host's word.** `Macaw.Auth.complete_step/3` marks `:second_factor` passed without a code: the second factor's page must go through `Macaw.Auth.Plug.verify_second_factor/2` ([01 §4](01-contract.md#auth-steps)). Enrollment is not a step: a user owing it gets no session, and the session starts only once the backend confirms the enrollment (`Macaw.Auth.Plug.enroll_second_factor/2`, [02 §8.1](02-plugs.md#auth-plug-enroll)).
- **No viewer behavior to implement.** `macaw_compose` has no viewer behavior module yet for `Macaw.Auth.viewer/1` to implement ([01 §8](01-contract.md#auth-viewer)).
