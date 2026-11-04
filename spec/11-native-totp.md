# 11 — Native: the second factor {#auth-totp}

The native backend's second factor is TOTP with recovery codes: `Macaw.Auth.Native.Totp`, on the `macaw_auth_users` row and in `macaw_auth_recovery_codes`, ported from exio's and macaw's `Accounts.Totp`, which are the same rules. apu and Snow implemented the same rules independently, a third and fourth time (macaw_compose#32). The secret is sealed at rest by `Macaw.Auth.Native.Seal` (§4), and an enrollment travels in a sealed ticket (§3.1), so nothing unconfirmed is ever stored.

**The throttle is `Macaw.Auth.Native`'s.** A host calls `Macaw.Auth.Native.verify_second_factor/3`, `enroll_second_factor/3`, `enroll_confirm/4` and `disable/3`, which put every code check behind it ([10 §4](10-native-throttle.md#auth-throttle-second-factor)); the `Macaw.Auth.Native.Totp` functions they call don't throttle. **Every function honors `:now`** (a `DateTime`).

## 1. Codes {#auth-totp-codes}

**RFC 6238 through `NimbleTOTP`:** SHA-1, six digits, 30-second steps, a 160-bit (20-byte) random secret. `Macaw.Auth.Native.Totp.code/2` (`secret`, unix seconds or a `DateTime`) gives a time's code, and `Macaw.Auth.Native.Totp.step/1` its step, `div(unix seconds, 30)`.

**The window is the current step and one either side,** so a clock a little off still works; two steps away is refused. Every candidate step's code is compared with **`Plug.Crypto.secure_compare/2`**, in constant time each.

**Input is normalized** (`Macaw.Auth.Native.Totp.normalize/1`): spaces and dashes removed, letters upper case. Anything not a binary, or longer than 64 bytes, is `""`. After normalizing, **six digits is a TOTP code, ten characters of the recovery alphabet is a recovery code** (§6), and anything else is refused like a wrong code.

```test:totp-window
for offsets -1, 0 and 1 steps from now, an enrolled user's code is accepted; for -2, 2, -3 and 3, {:error, :invalid_code}
```

```test:totp-normalize
" 123 456 " and "123-456" (a valid code split) are accepted; "", "12345", "1234567", "abcdef", nil, 123456 and 100 ones are each {:error, :invalid_code}
```

```test:totp-secure-compare
Macaw.Auth.Native.Totp imports Plug.Crypto.secure_compare/2
```

## 2. A code works once {#auth-totp-replay}

**The step a code was accepted for is stored** (`totp_last_step`), and a code is accepted **only for a later step**. Of the window's steps that match, the earliest later than the stored one is taken.

**The claim is a conditional update,** `Macaw.Auth.Native.Totp.claim_step/3` (`repo`, `user_id`, `step`): `UPDATE … SET totp_last_step = step WHERE id = user AND totp_enabled_at IS NOT NULL AND (totp_last_step IS NULL OR totp_last_step < step)`. A write that changes no row is a refusal (`:replayed`, a wrong code to the caller). So of two submissions of one code racing each other, **the database lets exactly one through.** exio's guard was the same; a read-then-write would let both through.

**The confirming code can't sign in:** enrollment records the step its confirming code was accepted for (§3).

```test:totp-replay
a code accepted at a step is refused again, and so is the previous step's code; totp_last_step is the accepted step
```

```test:totp-claim-step
claim_step at step s is :ok, then :replayed at s and at s - 1, then :ok at s + 1
```

```test:totp-concurrent
eight concurrent verifications of one code: exactly one :ok and seven {:error, :invalid_code}
```

```test:totp-confirming-code
the code that confirmed an enrollment at t0 is refused at t0
```

## 3. Enrollment {#auth-totp-enroll}

**Nothing unconfirmed is stored.** An enrollment begun is a fresh secret sealed into an **enrollment ticket** (§3.1) that the client holds; no table is written until a code confirms it, so an abandoned enrollment leaves nothing behind and a pending secret is never at rest. Until then, nothing changes at sign-in. There are two ways in, by the ticket's purpose:
- **owed at sign-in** (`:owed`): a user whom policy requires to enroll (`:required`, §7) gets **no session** at sign-in, but a ticket, and enrolls from the ticket alone (§3.2);
- **chosen** (`:chosen`): a signed-in user chooses to enroll, on a page of the host's (its account page). `Macaw.Auth.Native.enroll_begin/2` (`user`, `opts`) begins: `{:ok, %{ticket, secret, uri}}`, the ticket for the page to keep, the secret, and the `otpauth://` URI for the page's QR code, its label `<issuer>:<username>` and its `issuer` the configured `totp_issuer`; `{:error, :already_enrolled}` for an enrolled user, `:disabled` for a disabled one, `:not_found` for no such user. `Macaw.Auth.Native.enroll_confirm/4` (`user`, `ticket`, `code`, `opts`) confirms behind the throttle: `{:ok, recovery_codes}`, or `{:error, :invalid_code | :throttled | :invalid_ticket}`, the ticket refused as §3.1 refuses one, and also when it is **another account's** than `user`'s.

**What a page shows.** `Macaw.Auth.Native.enrollment/2` (`ticket`, `opts`) gives `{:ok, %{secret, uri}}` for a ticket of either purpose, so a reload shows the same secret and QR code, or `{:error, :invalid_ticket}` (§3.1), a `:chosen` ticket only given `user:`, its own account (§3.1).

**Confirming** (`Macaw.Auth.Native.Totp.enroll_confirm/3`, behind the throttle in both ways in) checks the code against the ticket's secret (the window, §1) and then, in one transaction, **writes the ticket's sealed secret to the row as it is**, with `totp_enabled_at` and the confirming code's step (so the code can't then sign in, §2), and makes ten recovery codes, shown once and never retrievable again (§6). **The write is conditional** on the account being neither enrolled nor disabled (`UPDATE … WHERE id = ? AND totp_enabled_at IS NULL AND disabled_at IS NULL`): of two confirmations of one ticket racing each other, exactly one enrolls, and the other, like a confirmation of an account disabled meanwhile, is `{:error, :invalid_ticket}`. A wrong code is `{:error, :invalid_code}`, and changes nothing.

The issuer is checked when the configuration is read ([05 §2](05-native-config.md#auth-native-config)): it prefixes the label, so a colon in it is a fault.

```test:totp-issuer-setting
Config.parse with totp_issuer "a:b" is {:error, "totp_issuer: …"}
```

```test:totp-enroll
enroll_begin gives a 20-byte secret and a ticket, which enrollment/2 shows again with the same secret and uri; the uri is "otpauth://totp/Test%20App:<user>?secret=<base32>&issuer=Test%20App"; the user is still :none; a code an hour off is :invalid_code; the right code gives ten codes and makes the user :enrolled; then begin is :already_enrolled and confirming the same ticket again :invalid_ticket
```

```test:totp-not-started
enroll_confirm with no ticket, "", junk, or another user's ticket is {:error, :invalid_ticket}, and the user stays :none
```

```test:ticket-nothing-stored
after enroll_begin and enrollment_ticket, every row of the users, sessions, recovery-codes and throttle tables is as before; totp_secret_sealed stays nil; no stored value contains either secret, its Base32, or the ticket's sealed secret
```

```test:totp-enrolled-owes
an enrolled user's new session owes :second_factor
```

### 3.1 The enrollment ticket {#auth-totp-ticket}

**Who a ticket is bound to** (#67). **A `:chosen` ticket is bound to its account:** a signed-in page holds it, so `enrollment/2` shows it only with `user:` that account (a `%User{}`, a row or an id), and `enroll_confirm/4` confirms it only for that user; without `user:`, or for another user, it is `{:error, :invalid_ticket}`, so a ticket another signed-in user gets hold of shows them nothing of the pending secret, which they would hold for good once its owner confirms. **An `:owed` ticket is bound to its bearer:** its account has no session to bind to, so holding it is the proof, and it needs no `user:`.

`Macaw.Auth.Native.Ticket` is what carries an enrollment between its pages.
- **Its internal form is a term,** `%{account_id, purpose, issued_at, secret}`: the account's id, the purpose (`:owed` or `:chosen`), the issue time in unix seconds (the `:now` option's, else the clock's), and **the pending secret, sealed as it would be at rest** (§4, bound to the account), so a confirmation writes it to the row unchanged.
- **Sealed at the edge.** The term is encoded (`:erlang.term_to_binary/1`) and sealed with `Macaw.Auth.Native.Seal` (§4) under the key derived from the configured `sealing_key`, its associated data **`"macaw_auth enrollment_ticket"`**: those sealed bytes are the ticket, and **only they ever leave the process.** The associated data sets it apart from every other sealed value, so a stored TOTP secret, or anything else sealed under the same key, never passes for a ticket.
- **Ten minutes, a constant.** `Macaw.Auth.Native.Ticket.ttl_seconds/0` is 600; no setting changes it. A ticket is refused from 600 seconds after its issue time.
- **Refused** (`{:error, :invalid_ticket}`, the one refusal, whatever was wrong): a ticket that doesn't authenticate (tampered, truncated, sealed under another key or with other associated data, not a binary); expired; **of another purpose** than the call takes (an `:owed` ticket at `enroll_confirm/4`, a `:chosen` one at `enroll_second_factor/3`); or whose account is **gone, disabled, or enrolled since** (`Macaw.Auth.Native.Totp.open_ticket/3`), and for an `:owed` ticket, one that policy **no longer requires** to enroll (a role change: signing in again gives a session).
- **A ticket is spent by the enrollment it completes:** confirming enrolls the account, and a ticket of an enrolled account is refused, so the same ticket confirms once, and the conditional write (§3) settles two confirmations racing. Nothing records a ticket's use; the account's own state does.

```test:ticket-term
enrollment_ticket's answer is a binary that unseals under the derived key with "macaw_auth enrollment_ticket" to a term of exactly account_id (the user's), purpose :owed, issued_at (now's unix seconds) and secret, which unseals with "macaw_auth totp_secret <id>" to the secret enrollment/2 shows; the ticket's bytes contain neither the secret, its Base32 nor its Base64
```

```test:ticket-ttl
ttl_seconds() is 600; a ticket issued at t0 shows its secret at t0 + 599 s and is {:error, :invalid_ticket} at t0 + 600 s, for enrollment/2 and enroll_second_factor/3 alike, by the :now option; at t0 + 599 s it enrolls
```

```test:ticket-tampered
a ticket with its last byte flipped, its term sealed with the totp_secret associated data, its term sealed under another key, its first 20 bytes, "", nil and 42 are each {:error, :invalid_ticket} for enrollment/2 and enroll_second_factor/3, and the account stays unenrolled
```

```test:ticket-chosen-bound
a :chosen ticket of user A shows its secret given user A, and is {:error, :invalid_ticket} given user B, given no user, and given junk; an :owed ticket shows without a user, and with any
```

```test:ticket-purpose
an :owed ticket at enroll_confirm/4 and a :chosen one at enroll_second_factor/3, each with a valid code, are {:error, :invalid_ticket} and enroll nothing; enrollment/2 shows either, the :chosen one given its user
```

```test:ticket-spent
after an owed ticket enrolls its account, the same ticket is {:error, :invalid_ticket} for enrollment/2 and for enroll_second_factor/3 with the next step's code, and enrollment_ticket for the account is {:error, :invalid}
```

```test:ticket-account
a ticket whose account was disabled, deleted, or moved to a role policy doesn't require, during its lifetime, is {:error, :invalid_ticket}; enrollment_ticket of a disabled user, of a user owing nothing, and of an unknown id is {:error, :invalid}
```

### 3.2 Enrollment owed at sign-in {#auth-totp-owed}

**An account that must enroll a second factor gets no session when its password is accepted** (apu §4.8.4 #totp-enrol, dco-tek/macaw/macaw#101). It gets a ticket that can do nothing but enroll it, and only a confirmed second factor lets a session start, so a password alone never holds a session. The backend callbacks ([01 §2.10](01-contract.md#auth-backend-enroll)):
- `Macaw.Auth.Native.enrollment_ticket/2` (`user`, `opts`): `{:ok, ticket}`, purpose `:owed`, for an enabled account that policy requires to enroll and that hasn't; `{:error, :invalid}` for any other (gone, disabled, enrolled, not required). `Macaw.Auth.Plug.log_in/3` asks for it in place of a session ([02 §7](02-plugs.md#auth-plug-log-in));
- `Macaw.Auth.Native.enrollment/2`, as above, for the page's QR code;
- `Macaw.Auth.Native.enroll_second_factor/3` (`ticket`, `code`, `opts`): completes the enrollment **from the ticket alone**, behind the throttle on the account's second-factor key and the client's address ([10 §4](10-native-throttle.md#auth-throttle-second-factor)), counted only once the ticket is accepted (a refused ticket is no code check): `{:ok, user, recovery_codes}`, the user now `:enrolled`, or `{:error, :invalid_code | :throttled | :invalid_ticket}`. It starts no session: the caller does, its second factor passed (`Macaw.Auth.Plug.enroll_second_factor/2`, [02 §8.1](02-plugs.md#auth-plug-enroll)). Options: `:remote_ip`, `:now`.

```test:ticket-from-alone
a user owing enrollment gets {:error, :enrollment_required} from create_session; from its ticket and a valid code, enroll_second_factor gives the user :enrolled and ten codes, and no session row exists before or after; the confirming code then fails a session's second factor
```

```test:ticket-throttle
a refused ticket counts nothing; five wrong codes on an owed ticket count 5 on {:second_factor, id} and on the address; the right code is then {:error, :throttled}, and a second later enrolls and clears the account's key
```

## 4. Sealing the secret {#auth-totp-seal}

`Macaw.Auth.Native.Seal` seals what must not be read back from the table, the TOTP secret, and what leaves the process to come back, the enrollment ticket (§3.1, under its own associated data), with **AES-256-GCM** (OTP's `:crypto`):
- **the key** is the configured `sealing_key` ([05 §2](05-native-config.md#auth-native-config)): a binary of at least 32 bytes, or `{module, function, args}` returning one, **called at each use** (so a host can keep it in its data directory, or derive it from its `secret_key_base`, without this library depending on how; no dependency on macaw_host). `Macaw.Auth.Native.Seal.min_bytes/0` is 32;
- **a list rotates it** (#62): `sealing_key` may be a non-empty list of keys, each of those forms, **the current one first.** A seal uses the first, and everything sealed reads under any listed key. A fault in any listed key is a key fault, below;
- **derived, not used as is:** `Macaw.Auth.Native.Seal.key!/1` gives the AES key as **HMAC-SHA256 of a fixed label (`"macaw_auth sealing v1"`) under the configured key,** so a host may pass a longer secret it also uses elsewhere and the two uses never share a key;
- **bound to its row:** the associated data is `"macaw_auth totp_secret "` followed by **the user's id,** so a sealed secret copied onto another user's row does not unseal there;
- **the format:** `<<2, key id::4 bytes, iv::12 bytes, tag::16 bytes, ciphertext>>`, the first byte a version so a later scheme can be told apart, and **a fresh random IV for every seal** (`Macaw.Auth.Native.Seal.seal/3`). **The key id** (`Macaw.Auth.Native.Seal.key_id/1`) is the first 4 bytes of HMAC-SHA256 of `"macaw_auth key id"` under the derived key, and unsealing tries the key it names. **Format 1,** `<<1, iv, tag, ciphertext>>`, is what an earlier release wrote: it has no id, so each listed key is tried, and it is never written;
- `Macaw.Auth.Native.Seal.unseal/3`, under a key or a list of keys, gives `{:ok, plaintext}`, or `{:error, :wrong_key}` for anything that fails to authenticate: a different key, a tampered value, another row's value, garbage.

**A key fault is loud, and a value, never a wrong code** (#21). It is **logged as an error,** `"macaw_auth: the second factor is unavailable: "` and the fault, naming the fault and **never the key**, and answered **`{:error, :second_factor_unavailable}`** by `enroll_begin/3`, `open_ticket/3`, `enrollment/2`, `enroll_confirm/3` and `verify/3`, and through them by the backend's second-factor calls ([01 §2.7](01-contract.md#auth-backend-verify), [§2.10](01-contract.md#auth-backend-enroll)), never as `:invalid_code` or `:invalid_ticket` and never a raise on a request. `Macaw.Auth.Native.Seal.key/1` answers the key as a value; `Seal.key!/1`, its twin, raises `Macaw.Auth.Native.SealingKeyError` with the same words for a host that asks for the raise. The faults:
- **a missing key** at first use, with the second factor optional (a policy that requires it refuses a missing key at boot, [05 §2](05-native-config.md#auth-native-config)): `"… sealing_key is not set; …"`;
- **a function's result** that isn't a binary of 32 bytes: `"… sealing_key <Module>.<function>/<arity> did not return a binary of at least 32 bytes"` (its arguments are never shown: they may hold a secret);
- **a function that isn't defined** (its module not loaded, or no function of that name and arity): `"… sealing_key <Module>.<function>/<arity> is not defined"`, checked before it is called (#64), since calling it would raise a report printing the call and its arguments. A function that is defined and raises is the host's code failing, and raises: the host passes the function a name to look up, never the secret itself;
- **a short literal key** would be raised too, but the configuration already refuses it ([05 §2](05-native-config.md#auth-native-config));
- **a stored secret that doesn't unseal** with the configured key: `"a stored TOTP secret does not unseal with the configured sealing_key: the key has changed since it was sealed and isn't listed, or the row was altered"`. An operator's fault, not a wrong code: logged as an error, so it is seen, rather than every enrolled user being silently told their code was wrong.

```test:seal-key-undefined
Seal.key of an undefined module's function, of an undefined function, and of a defined function at the wrong arity is {:error, "sealing_key <Module>.<function>/1 is not defined"}; reading the configuration (load) answers the same, prefixed, as a value, never a raise; neither holds the argument
```

The secret leaves `Macaw.Auth.Native.Totp` only from `enroll_begin/3` and `enrollment/2`, for the enrollment page; between the pages it travels only sealed, inside the ticket (§3.1).

```test:seal-never-stored
property: for up to five users, after beginning enrollment the stored column is nil, and after confirming it contains neither the secret nor its Base32 or Base64, and no column of their row contains the secret or its Base32
```

**Re-sealed at verification** (#62): a TOTP code that verifies a secret not under the current key (an older listed key's, or format 1) moves it to the current key, **by an update conditional on the sealed value it read**, so a row reset or re-enrolled meanwhile is left as it now is, and the verification stands either way. Only a TOTP code does this: a recovery code never reads the secret. Tickets aren't re-sealed: they live ten minutes and open under any listed key.

**What is under which key:** `Macaw.Auth.Native.second_factor_keys/0` (`Macaw.Auth.Native.Totp.key_report/0`) answers `{:ok, %{keys: [%{key_id, current, secrets, recovery_codes}], not_listed: %{secrets, recovery_codes}, plain: %{recovery_codes}}}`, `keys` one per listed key, the current first, `key_id` in hex, which shows nothing of the key; `not_listed` what no listed key reads; `plain` the codes of scheme 1, under no key (§6). `{:error, :second_factor_unavailable}` on a key fault. `mix macaw_auth.user second-factor-keys` prints it ([13 §3](13-native-users.md#auth-users-commands)). It reads every enrolled row, so it is an operator's command, not a page's.

```test:seal-reseal
a secret under key A verified under [B, A] is afterwards under B, and verifies under [B]; a wrong code moves nothing; a format-1 value moves too; a secret already under the current key is not rewritten; a row changed between the read and the write keeps what it was changed to, and the code still verifies
```

```test:seal-key-report
with users under A, B and neither, and recovery codes under A, B and scheme 1, second_factor_keys under [B, A] counts each by key with B current, and the rest under not_listed and plain; second-factor-keys prints the same; a key fault is {:error, :second_factor_unavailable}; no answer holds a key or a secret
```

```test:seal-key-list
a TOTP secret sealed under key A verifies under [B, A]; under [B] it is {:error, :second_factor_unavailable}, logged, never a raise; a format-1 value sealed under A verifies under [B, A]; a new enrollment under [B, A] is sealed with B's key id; a ticket issued under A opens under [B, A] and not under [B]; a list with a bad key is a key fault
```

```test:seal-key-list-any
property: a value sealed under any of a list of keys unseals under the list to the same value, and under the list without that key is {:error, :wrong_key}
```

```test:seal-fresh-iv
sealing "secret" twice under one key gives two different values, each unsealing to "secret"
```

```test:seal-wrong-key
a value sealed for "user a" doesn't unseal under another key, nor for "user b", and "garbage" doesn't either, each {:error, :wrong_key}; after the configured key changes, verifying an enrolled user's code is {:error, :second_factor_unavailable}, logged "does not unseal with the configured sealing_key"
```

```test:seal-row-bound
alice's sealed secret copied onto enrolled bob's row makes bob's code {:error, :second_factor_unavailable}
```

```test:seal-short-key-config
Config.parse with sealing_key "too short a key" is {:error, "sealing_key: must be at least 32 bytes"} and with 42 "sealing_key: must be a binary…"; a parsed configuration's inspection shows neither the key nor "sealing_key"
```

```test:seal-key-missing
with no sealing_key, enroll_begin is {:error, :second_factor_unavailable}, logged "sealing_key is not set"; with an MFA returning a short key, logged "sealing_key Macaw.Auth.Native.TotpTest.key/1 did not return"; with an MFA returning 44 bytes, enrollment begins; Seal.key!(nil) raises SealingKeyError
```

```test:second-factor-unavailable
an enrolled user's session, after the sealing key changes, verifies a right code as {:error, :second_factor_unavailable}; with no key, enrollment of any ticket and enroll_begin are too
```

### 4.1 Rotating the key {#auth-totp-rotate}

A key rotates with no user locked out. The procedure, with no restart beyond those it names:
1. **List the new key first:** `sealing_key: [new, old]`, and restart. Everything new is sealed and hashed under `new`; everything old still reads.
2. **Let the secrets move:** each enrolled user's next TOTP code re-seals theirs. `second-factor-keys` shows how many remain under `old`.
3. **Replace the recovery codes under `old`:** a code can't be re-hashed, since nothing holds it. A user with `recovery_codes` under `old` regenerates (`regenerate_recovery_codes/2`). Removing the key voids any left: the user still signs in by TOTP, but those codes no longer work.
4. **Deal with who doesn't come back:** a user who doesn't sign in stays under `old`. Wait, or `reset-second-factor` them, and they enroll again.
5. **Remove `old`** once the report shows nothing under it, and restart. A row still under it answers `:second_factor_unavailable`, logged, and never a wrong code.

**A leaked key** is the case that doesn't wait: if the table may have been read with it, every secret under it must be treated as read, and re-sealing a leaked secret under a new key still leaves it leaked. List the new key, `reset-second-factor` every user under the old one, and remove it. Letting secrets move at their own pace is for routine rotation.

```test:seal-rotate
the procedure end to end: enrolled under A; [B, A]; a verification moves the secret; regenerated codes are under B; the report shows nothing under A; [B]: the user signs in with a code and with a recovery code
```

## 5. Verifying a code {#auth-totp-verify}

`Macaw.Auth.Native.verify_second_factor/3` (`session_id`, `code`, `opts`) is the backend callback ([01 §2.7](01-contract.md#auth-backend-verify)): it resolves the session by id **without touching it** (a refusal is the session's own: `:invalid`, `:expired`, `:disabled`), checks the code for its user behind the throttle ([10 §4](10-native-throttle.md#auth-throttle-second-factor)), and on success completes the session's `:second_factor` step. `:ok`, or `{:error, :invalid_code | :throttled}`.

`Macaw.Auth.Native.Totp.verify/3` checks a TOTP code (§1, §2) or an unspent recovery code (§6) of an **enrolled** user. `:ok` spends it: the step, or the recovery code, never works again. Otherwise **`{:error, :invalid_code}`, the same whatever was wrong:** not enrolled, a wrong code, a replayed one, junk.

```test:totp-recovery-on-session
a recovery code passes an enrolled user's session's second factor through verify_second_factor/3, and the session then owes nothing
```

## 6. Recovery codes {#auth-totp-recovery}

- **Ten codes,** each **ten characters of an alphabet without look-alikes** (`23456789ABCDEFGHJKLMNPQRSTUVWXYZ`: no 0, O, 1 or I), 32 symbols so a random byte's low five bits pick one without bias (50 bits a code). They are shown in two groups of five, `ABCDE-FGHJK`, and accepted in any case and spacing (§1).
- **Stored only as a hash keyed under the sealing key** (#61): HMAC-SHA256 of the normalized code under a key derived from `sealing_key` as the sealing key is (§4), under its own label, `"macaw_auth recovery_code"` (`Macaw.Auth.Native.Seal.recovery_key/1`, `recovery_hash/2`), one row each in `macaw_auth_recovery_codes` (`Macaw.Auth.Native.RecoveryCodeRecord`), `(user_id, code_hash)` unique. **Keyed, because a code is only 50 bits:** a user has ten and any one wins, so a plain hash in a copied table is an offline search of about 2^46 hashes, and a thief holding a password then passes the second factor, the attack it exists for. Without the key, a copy offers nothing to search. **The codes are bound to the key:** under another one, none verifies, each refused `:invalid_code`. **A list reads them all** (§4): a new code is hashed under the current key, its row's `key_id` saying which key, and a code hashed under any listed key verifies.
- **Rows made before this** hold a plain SHA-256, and no migration can rehash them, having no code to hash, and replacing them at a sign-in would void what users wrote down. **A row's `scheme` says which it holds,** 1 (SHA-256, every row there at the migration, [12 §2](12-native-migrations.md#auth-migrations-files)) or 2 (the keyed hash, every new code); **a scheme-1 row is accepted until it is spent.** Users should regenerate their codes, which retires scheme 1: a copy of the table made while they stand can still be searched.
- **A code is spent by deleting its row, conditionally** (one `DELETE … WHERE user_id = ? AND …`, matching the code's hash under the row's own scheme): it either happens or doesn't, so two submissions of one code can't both find it. A table rather than a list in a column, which would need a read, a change and a compare-and-set write of the whole list.
- `Macaw.Auth.Native.recovery_codes_left/1` (`Macaw.Auth.Native.Totp.recovery_codes_left/1`) counts the unspent ones (0 for an id that isn't a UUID).
- `Macaw.Auth.Native.regenerate_recovery_codes/2` (`Macaw.Auth.Native.Totp.regenerate_recovery_codes/2`) replaces an enrolled user's codes, in one transaction: `{:ok, codes}` (shown once; the old ones no longer work), or `{:error, :not_enrolled}`, or `{:error, :second_factor_unavailable}` on a key fault (§4).

```test:recovery-codes
enrollment gives ten distinct codes matching [2-9A-HJ-NP-Z]{5}-[2-9A-HJ-NP-Z]{5}, ten left; no stored value contains a code with or without its dash; the stored hashes are the HMAC-SHA256 of the codes without dashes under recovery_key, each scheme 2, and none is a code's SHA-256
```

```test:recovery-bound-to-key
after the sealing key changes, an enrolled user's recovery code is {:error, :invalid_code}, not a raise, and stays unspent; under the first key again it verifies; with no key it is {:error, :second_factor_unavailable}, logged, and regenerate_recovery_codes the same
```

```test:recovery-key-list
a recovery code made under key A verifies under [B, A] and is spent; under [B] it is {:error, :invalid_code}; codes regenerated under [B, A] are hashed under B, each row's key_id B's
```

```test:recovery-scheme-1
a row of scheme 1 holding a code's SHA-256 verifies once and is then spent, and a scheme-2 row holding a SHA-256, or a scheme-1 row holding the keyed hash, doesn't verify; regenerating leaves only scheme 2
```

```test:recovery-once
a recovery code is accepted once (nine left), then refused; another, lower-cased with its dash a space, is accepted (eight left)
```

```test:recovery-regenerate
regenerating gives ten new codes, ten left; every old one is refused and a new one accepted; a user not enrolled gets {:error, :not_enrolled}
```

## 7. Policy {#auth-totp-policy}

`totp_required` ([05 §2](05-native-config.md#auth-native-config)) decides `Macaw.Auth.Native.Totp.status/2`, a user's `second_factor` in the contract ([01 §7.1](01-contract.md#auth-user)):
- **`:enrolled`** once an enrollment is confirmed (`totp_enabled_at` set);
- else **`:required`** when policy requires one (`Macaw.Auth.Native.Totp.required?/2`): `true` requires it of everyone, a list of roles of a user with any of them;
- else **`:none`**.

A `:required` user owes enrollment at sign-in, and **gets no session until they enroll** (§3.2; `Macaw.Auth.create_session/2` refuses them, [01 §5](01-contract.md#auth-create-session)): an enrollment ticket instead. Once the ticket's enrollment is confirmed they are `:enrolled`, and the session that then starts has its second factor passed and owes nothing more for it.

The setting is checked when the configuration is read ([05 §2](05-native-config.md#auth-native-config)): `false`, `true`, or a non-empty list of role names; anything else is a fault naming `totp_required`.

```test:totp-policy-setting
Config.parse with totp_required [] or "yes" is {:error, "totp_required: …"}
```

```test:totp-policy-roles
with totp_required ["admin"]: an admin not enrolled is :required, gets {:error, :enrollment_required} from create_session and no session, and a ticket; a viewer is :none, owes nothing, and gets no ticket; after enrolling from the ticket, the admin is :enrolled and a session with its second factor passed owes nothing
```

```test:totp-policy-everyone
with totp_required true, a new user is :required
```

## 8. Turning it off {#auth-totp-disable}

- **The user** turns it off with `Macaw.Auth.Native.disable/3`, which puts `Macaw.Auth.Native.Totp.disable/3` behind the throttle, proving it with a current code or a recovery code (which is spent): `:ok`, the sealed secret, enabled time, last step and recovery codes all deleted, in one transaction. **Refused with `{:error, :required}` while policy requires one** (an administrator's reset then); `{:error, :invalid_code}` for a wrong code or a user not enrolled.
- **An administrator** clears it with `Macaw.Auth.Native.admin_reset/2` (`Macaw.Auth.Native.Totp.admin_reset/2`; a lost device), **and revokes every session of theirs** with reason `:second_factor_reset` (`Macaw.Auth.Native.Sessions.revoke_all/3`, [09 §5](09-native-sessions.md#auth-sessions-revoke)), so their open pages disconnect: they sign in again, and enroll again if policy requires. `:ok`, also for an id that isn't a UUID (nothing happens). With option `announce: false` the sessions are revoked without the push, for a process that is not the app's node; `mix macaw_auth.user reset-second-factor` and its release entry point run it so ([13 §1](13-native-users.md#auth-users-api)).

```test:totp-disable
"abcdef" doesn't disable; a current code does: the user is :none, the sealed secret nil, no recovery codes left; an admin under totp_required ["admin"] gets {:error, :required}
```

```test:totp-admin-reset
admin_reset of an enrolled user with a session: :ok, the token no longer resolves, a subscriber hears {:sessions_revoked, [_]}, the user is :none with no recovery codes
```

## 9. Telemetry {#auth-totp-telemetry}

`[:macaw_auth, :native, :second_factor]`, measurements `%{count: 1}`, metadata exactly `%{event, user_id}`, the event one of `:enrollment_started`, `:enrolled`, `:verified`, `:recovery_code_used`, `:refused`, `:disabled`, `:reset`, `:recovery_codes_regenerated`. **Never a secret or a code.**

```test:totp-telemetry
an enrollment then a verification emit :enrollment_started, :enrolled and then an event whose metadata keys are exactly [:event, :user_id]
```
