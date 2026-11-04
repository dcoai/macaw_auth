# 04 — The conformance kit {#auth-kit}

`Macaw.Auth.Conformance` is what every `Macaw.Auth.Backend` must do, as tests a backend's author runs: an ExUnit case template.

```elixir
defmodule MyBackend.ConformanceTest do
  use Macaw.Auth.Conformance, backend: MyBackend, fixtures: MyBackend.Fixtures
end
```

`backend:` and `fixtures:` are required. The kit's tests are `async: false`. Before each, it sets `config :macaw_auth, backend:` to the backend under test and calls the fixtures' `reset!/0`; after each, it puts back the backend that was configured (or deletes the setting when none was). It runs against the native backend and the in-memory test backend in this library's CI, and against the Ash backend in macaw_auth_ash's.

**Every case binds every backend that runs the kit, the Ash backend included.** There is no second, lighter kit: macaw_auth_ash runs these same cases, and its only relief is the visible `pending:` of §3. Enrollment by ticket (tests 22–25) is in the second-factor group, so the Ash backend, which runs with `pending: [second_factor: …]`, skips those cases, as it skips the other second-factor ones, and is bound by all of them the day it drops the pending. The ticket's callbacks bind it now: a backend for v0.5.0 implements `enrollment_ticket/2`, `enrollment/2` and `enroll_second_factor/3` ([01 §2.10](01-contract.md#auth-backend-enroll)), one without a second factor as `{:error, :unsupported}`, and since it never reports `:required`, no user of it is ever sent to enroll.

## 1. The fixtures {#auth-kit-fixtures}

The fixtures module implements `Macaw.Auth.Conformance.Fixtures`, what a backend gives the kit:

| Callback | What it does |
|---|---|
| `reset!/0` | resets the backend's store before each test; `:ok` |
| `user!/1` | makes a user from `attrs` (which may set `:second_factor` to `:none`, `:enrolled` or `:required`, and `:roles`); returns `{user, credentials}` that sign it in |
| `disable!/1` | disables a user; `:ok` |
| `delete!/1` | deletes a user from the backend's store, as an administrator would, after they signed in; `:ok` (v0.2.0) |
| `idle_seconds/0` | how long a session may idle before it expires, in seconds; the kit checks the backend's own `session_idle_seconds/1` agrees (§2, test 13) |
| `stored_session_values/0` | every value the backend stores for sessions, as binaries, so the kit can prove no token is stored as it is |
| `break_config!/0` | breaks the backend's configuration so `check_config!/0` refuses it, and returns a zero-arity function that puts it back (test 29) |
| `enroll_second_factor!/1` | enrolls the user the way a user would (begin, then confirm with a valid code) and returns a zero-arity function giving a code the backend accepts at the moment it is called and has not yet accepted: a fresh device's current code |

A fixture that confirms enrollment with the current step's code has spent it: it should confirm with the previous step's, so the current one is still unspent. `stored_session_values/0` should read what the database holds (plain SQL), not what a schema chooses to load.

## 2. The checks {#auth-kit-checks}

Thirty tests, in six groups.

**`conformance: authenticate`:**
1. valid credentials sign in, as the fixture's user;
2. **a wrong password and an unknown user are the same refusal**, both exactly `{:error, :invalid_credentials}` (no enumeration);
3. a disabled user is refused, with `:disabled` or `:invalid_credentials`;
4. **malformed credentials are a refusal, never a raise:** no keys, a nil or non-string username or password, a missing key, each `{:error, _}` (#36).

**`conformance: sessions`:**

5. a session round-trips by token and by id: `fetch/2` gives its user and session, and `fetch_by_id/2` the same session;
6. **a user deleted since signing in gets no session:** after the fixtures' `delete!/1`, `Macaw.Auth.create_session/2` is `{:error, :invalid}` and `list_sessions/2` is empty ([01 §2.2](01-contract.md#auth-backend-create-session));
7. a garbage token (32 random bytes) and `nil` are `{:error, :invalid}`;
8. **no session token is stored as it is:** across three sessions, no stored value equals a token, its Base64, or its unpadded URL-safe Base64;
9. revoking a session ends it (its token is `:invalid`) and **tells a subscribed process** `{:sessions_revoked, [id]}`;
10. revoking all but one (`{:user, id}`, `except:`) keeps that one, ends the others, and tells a subscriber the two ids;
11. **a password change keeps the caller's session and ends the others** (#31): `change_password(user.id, new, except: kept.id, current: :owed)` of a user owing it is `:ok`, the kept session is valid with `must_change_password` cleared, the other is `:invalid`, a subscriber hears one id, the new password signs in and the old one doesn't, and an empty password is `{:error, :no_password}`, and **no session alone changes a password** (#60; the same check is `Macaw.Auth.Conformance.password_proof_faults/1`, so a test can show it fails a backend): of a user owing nothing, a change with no `:current`, a wrong one, or `:owed` is `{:error, _}` with the new password not signing in, and the right one is `:ok`;
12. **revoking nothing tells nobody;**
13. an idle session is valid five seconds before `idle_seconds/0` and `{:error, :expired}` five seconds after, **looked up with `touch: false`, which never extends it;**
14. **the backend reports the idle limit it expires by:** `Macaw.Auth.session_idle_seconds/1` ([01 §2.8](01-contract.md#auth-backend-idle)) equals `idle_seconds/0`, so the remember cookie lives exactly as long as an unused session ([02 §10](02-plugs.md#auth-plug-remember));
15. a disabled user's live session is refused, with `:disabled` or `:invalid`;
16. a user's sessions list newest first: two started a minute apart by `:now` ([01 §2.2](01-contract.md#auth-backend-create-session)), not by waiting on the clock, list the later first.

**`conformance: steps`:**

17. a user without a second factor owes nothing;
18. **completing a step of a revoked session** (`:password_change`) is `{:error, :invalid}`, and its token stays `:invalid` ([01 §2.6](01-contract.md#auth-backend-complete-step)).

**`conformance: second factor`:**

19. **a code for a session id no session has is `{:error, :invalid}`** (#36);
20. a user made `:enrolled` owes `:second_factor` after signing in, and completing the step clears it;
21. a user enrolled through `enroll_second_factor!/1` signs in reported `:enrolled`, and **a valid code passes the step** (`Macaw.Auth.verify_second_factor/3`);
22. a wrong code (every digit changed) is refused, and the step is still owed;
23. **a code is accepted once:** accepted on one session, the same code is refused on another of the user's, which still owes the step;
24. **a user policy requires to have one (`:required`) gets no session** (`Macaw.Auth.create_session/2` is `{:error, :enrollment_required}`, with or without `second_factor_passed: true`), but **an enrollment ticket** (`Macaw.Auth.enrollment_ticket/2`, a binary) whose `enrollment/2` gives a TOTP secret and an `otpauth://totp/` URI; a wrong code is `{:error, :invalid_code}`, and a valid one, **from the ticket alone,** gives the user `:enrolled` with their recovery codes, still with no session, and the user signs in reported `:enrolled` ([01 §2.10](01-contract.md#auth-backend-enroll));
25. **an expired or tampered ticket is refused:** shown 599 seconds after its issue and `{:error, :invalid_ticket}` at 600, by `:now`, for `enrollment/2` and `enroll_second_factor/3`; so are the ticket with its last byte flipped, 64 random bytes, `""` and `nil`; the untouched ticket then still enrolls;
26. **a ticket is spent by the enrollment it completes:** once enrolled, the same ticket is `{:error, :invalid_ticket}` for both, and no further ticket is issued for the account;
27. **a ticket of an account disabled during its lifetime is refused,** for both, and the account gets no new one.

**`conformance: configuration`:**

28. **the backend checks its configuration:** it exports `check_config!/0`, and with the configuration the kit's tests run under, it is `:ok` ([01 §2.9](01-contract.md#auth-backend-check-config)) (v0.4.0);
29. **a broken configuration is refused:** after the fixture's `break_config!/0`, `check_config!/0` raises; with the function it returned run, it is `:ok` again (#36).

**`conformance: throttle`:**

30. **repeated wrong passwords from one address hold back the right one:** six wrong passwords from `192.0.2.250` at one `:now`, then the right one is refused, `:throttled` or `:invalid_credentials` (#36). Skipped under `pending: [throttle: "why"]`.

Test 6 needs the fixtures: the contract has no way to delete a user, so `delete!/1` does it the backend's own way, as `disable!/1` disables one. A revocation racing a backend between its own read and write can't be driven portably, so the kit checks a session revoked before the step (test 18), and the native backend's own suite checks the race ([09 §6](09-native-sessions.md#auth-sessions-steps)).

```test:auth-kit-password-proof
password_proof_faults is [] for the in-memory backend, and names "a change with no proof" once that backend takes a session's word for it
```

The kit checks that a throttle exists (test 30), not its curve, and not timing parity or escaping; a backend's own suite does (the native backend's: [06 §3](06-native-sources.md#auth-source-password), [07 §5](07-native-ldap.md#auth-ldap-escape), [10](10-native-throttle.md)).

```test:kit-native
the kit run against Macaw.Auth.Native passes all thirty tests, none skipped
```

```test:kit-memory
the kit run against the in-memory test backend passes twenty-nine tests and skips the throttle's, pending
```

## 3. Pending capabilities {#auth-kit-pending}

A backend still being built may name a capability it doesn't have yet: `pending: [second_factor: "why"]`. The tests that need it are then **skipped, visibly,** tagged `skip: "pending (second factor): <why>"`, so every run's summary says so, rather than removed or passed by a fixture that pretends. The capabilities are `:second_factor`, which skips the whole `conformance: second factor` group (tests 19–27), enrollment by ticket with it, and `:throttle`, which skips the `conformance: throttle` group (test 30); the in-memory test backend runs with the throttle pending, since it has none. The native backend ran the kit with it pending until its second factor existed, and was then required to remove it (macaw_compose#51, #52); the Ash backend runs with it pending until AshAuthentication 5.0 is final.

```test:kit-pending
a backend run with pending: [second_factor: "reason"] reports the nine second-factor tests skipped, each with "pending (second factor): reason", and with the throttle pending too its test is skipped with its reason, and the other twenty run
```
