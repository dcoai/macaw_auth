# 08 — Native: hashers {#auth-hasher}

How `Macaw.Auth.Native` hashes passwords: a behavior with two implementations, bcrypt (six of the adopters) and argon2 (exio and macaw). The proposal had to pick one or make it pluggable with a migration path; it is pluggable, and a host moves between them without a flag day (macaw_compose#32).

## 1. The behavior {#auth-hasher-behavior}

`Macaw.Auth.Native.Hasher` is what a hasher implements:
- `hash(password)`: a new hash, with the parameters configured now;
- `verify(password, hash)`: whether they match, in constant time;
- `no_user_verify()`: spends a verification's time and returns false, so refusing an unknown user takes as long as refusing a wrong password;
- `needs_rehash?(hash)`: whether one of this algorithm's hashes was made with other parameters than now;
- `owns?(hash)`: whether a hash is this algorithm's, by its prefix;
- `max_bytes()`: the most bytes of a password the algorithm reads (72 for bcrypt), or `:infinity` (argon2).

**What a password may hold** (`Macaw.Auth.Native.Hasher.password_fault/2`, #26): `:ok`, or **`{:error, :password_nul}`** for a NUL byte, under every hasher (bcrypt stops reading at one, so `"abc\0zzz"` would verify as `"abc"`), or **`{:error, :password_too_long}`** past the hasher's `max_bytes/0`, counted in bytes (bcrypt ignores what follows its 72nd, so two passwords sharing those would be one). `create_user/1` and `set_password/3` refuse either as a value ([13 §1](13-native-users.md#auth-users)), so a password is never silently shortened. `Macaw.Auth.Native.Hasher.words/2` words them: `"must not contain a NUL byte"`, `"must be at most 72 bytes (Macaw.Auth.Native.Hasher.Bcrypt reads no more)"`.

```test:hasher-password-fault
"abc\0zzz" is :password_nul under both hashers; 72 bytes is :ok; 75 bytes, or 25 three-byte characters, is :password_too_long under bcrypt and :ok under argon2; bcrypt itself would verify both
```

**Each library is an optional dependency, and each implementation is compiled only when its library is,** so a host carries only the NIF it chose.

`Macaw.Auth.Native.Hasher.check/1` is how the configuration checks its `hasher` ([05 §2](05-native-config.md#auth-native-config)), so a missing library is refused when the configuration is read (at boot), never at the first sign-in:
- **`:ok`** for a loaded module that exports **every callback of the behavior** (`hash/1`, `verify/2`, `no_user_verify/0`, `needs_rehash?/1`, `owns?/1`, `max_bytes/0`), so a module that only hashes is refused at boot, not at the first sign-in that needs the rest;
- **`Bcrypt` or `Argon2` without its library:** `"hasher: Macaw.Auth.Native.Hasher.Bcrypt needs its library; add {:bcrypt_elixir, \"~> 3.2\"} to the host's deps"` (argon2: `{:argon2_elixir, "~> 4.1"}`);
- **any other module,** one missing a callback included: `"hasher: <module> is not a Macaw.Auth.Native.Hasher"`; **a non-module:** `"hasher: must be a module, got <value>"`.

```test:hasher-check
check(Bcrypt) is :ok; check(String) is {:error, "hasher: String is not a Macaw.Auth.Native.Hasher"}; check("bcrypt") is {:error, "hasher: must be a module" <> _}
```

```test:hasher-check-whole-behavior
a module defining only hash/1 is {:error, "hasher: <module> is not a Macaw.Auth.Native.Hasher"}; the test suite's counting hasher, implementing every callback, is :ok
```

```test:hasher-check-each-callback
the behavior has six callbacks, and a module defining every one of them but one is refused, for each of the six
```

## 2. The two algorithms {#auth-hasher-algorithms}

- **`Macaw.Auth.Native.Hasher.Bcrypt`** (`bcrypt_elixir`): it owns hashes beginning `$2a$`, `$2b$` or `$2y$`. **A `$2y$` hash** (PHP's, the same algorithm as `$2b$`, which bcrypt_elixir doesn't read) **is verified as `$2b$`** and needs a rehash, so its row is rewritten as `$2b$` at the user's first sign-in (#26). Its cost is bcrypt_elixir's own setting, `config :bcrypt_elixir, log_rounds:` (default 12); a hash at another cost (the two digits after the second `$`), or one it can't read, needs a rehash.
- **`Macaw.Auth.Native.Hasher.Argon2`** (`argon2_elixir`): it owns hashes beginning `$argon2`. Its parameters are argon2_elixir's own settings (`argon2_type` default 2, argon2id; `m_cost` 16, so `m=65536`; `t_cost` 3; `parallelism` 4); a hash whose type or `m=…,t=…,p=…` differ, or one it can't read, needs a rehash.

**A stored hash an algorithm claims but can't read is false, never a raise** (#58): `Macaw.Auth.Native.Hasher.Argon2` reads a hash only of argon2's PHC shape, `$argon2(d|i|id)$[v=N$]m=M,t=T,p=P$salt$digest`, the salt (at least 8 bytes) and digest (at least 4) unpadded base64 and the costs within what a hash could be made with (`m` 8 to 4194304 KiB, `t` 1 to 1000, `p` 1 to 255), because argon2_elixir raises on one it can't decode, and a cost past those would have a check allocate without limit. Anything else is false, and `Macaw.Auth.Native.Hasher.verify/3` spends the configured hasher's work, as for a hash no algorithm owns (§3), so a row truncated by a column or imported in another encoding refuses its user rather than failing every attempt. bcrypt_elixir already answers false for a bcrypt hash it can't read.

```test:hasher-unreadable
ten argon2 hashes argon2_elixir raised on (bad base64, padded or short, parameters out of order, an unknown type, an extra field, an empty salt, m past the bound) are not well formed, false under either configured hasher and one configured verification's work; malformed bcrypt hashes are false; a real hash, and one without a version, are well formed
```

```test:untrusted-stored-hash
property: any bytes stored as a local user's hash, bare, after an argon2 or bcrypt prefix, or a real argon2 hash changed or cut short, refuse the sign-in as :invalid_credentials and never raise
```

```test:hasher-bcrypt-2y
a $2y$ hash of "from php" verifies "from php" and not "from php!", by Bcrypt and by Hasher.verify/3, and needs a rehash
```

```test:hasher-bcrypt-2y-sign-in
a row holding a $2y$ hash refuses a wrong password, signs in with the right one, and is then $2b$, still signing in
```

```test:hasher-own
for each algorithm: a hash of "secret" is owned, verifies "secret", not "other", needs no rehash, and no_user_verify/0 is false; neither owns the other's hash
```

```test:hasher-params
a bcrypt hash made at log_rounds 4 needs a rehash at 5; an argon2 hash made at t_cost 1 needs a rehash at t_cost 2
```

## 3. Rehashing at sign-in {#auth-hasher-rehash}

`Macaw.Auth.Native.Hasher.verify/3` (`configured`, `password`, `hash`) **verifies with whichever available algorithm made the hash:** the configured one first, then any other whose library is loaded. A hash no available algorithm owns, or none at all, spends the configured hasher's no-user time and is false. **A false verification against a hash that needs a rehash** (another algorithm's, or the configured one's at other parameters) **spends the configured no-user time too,** so a refusal is never cheaper than an unknown name's ([06 §3](06-native-sources.md#auth-source-password), #28).

`Macaw.Auth.Native.Hasher.needs_rehash?/2` (`configured`, `hash`) is true when **the configured algorithm doesn't own the hash, or does and its parameters changed.**

**A stored hash is replaced at a successful sign-in** when it needs a rehash ([06 §3](06-native-sources.md#auth-source-password)), with the configured hasher. So:
- **a raised cost** reaches each user at their next sign-in;
- **moving from bcrypt to argon2 needs no flag day:** a bcrypt hash still verifies with bcrypt (while `bcrypt_elixir` is still loaded) and is rehashed with argon2 at that user's next sign-in.

A wrong password changes nothing.

```test:hasher-cross
with Argon2 configured: a bcrypt hash of "secret" verifies "secret" and not "wrong", and needs a rehash; with Bcrypt configured it doesn't; "not a hash" and nil verify false
```

```test:hasher-rehash-cost
a user hashed at cost 4 signs in after log_rounds becomes 5: the stored hash is now "$2b$05$…" and verifies the password; a wrong password at cost 5 leaves the old hash
```

```test:hasher-rehash-algorithm
a bcrypt user signs in with Argon2 configured: their stored hash becomes argon2, and the next sign-in leaves it unchanged
```
