# 06 — Native: sources and the chain {#auth-sources}

Where `Macaw.Auth.Native` checks a password: `Macaw.Auth.Native.Source`, a behavior, and the chain that tries the configured sources in order (ported from exio's `sign_in/3`). Two sources ship, `Macaw.Auth.Native.Source.Password` (§3) and `Macaw.Auth.Native.Source.Ldap` ([07](07-native-ldap.md)). A source is a struct, made from its configuration and dispatched on its module, so adding one is a module, not a case in the chain.

## 1. The source behavior {#auth-source-behavior}

A source implements:
- **`parse(config, context)`:** its struct from its configuration (a map with atom or string keys), `{:ok, source}`, or `{:error, "sources[<name>].<key>: …"}` naming what is wrong. `context` carries `:repo`, `:hasher` and `:env` (the environment for `{:env, VAR}` secrets);
- **`authenticate(source, username, password, opts)`:** `{:ok, attrs}` for a user it accepted, or `{:error, reason}`. `attrs` is either **`%{record: row}`**, for a source that keeps the user's row (`Password`), or **what it knows about the user**, `%{username, display_name, roles, extra}` and, from a directory, `external_id` (the binary it identifies the entry by, §6), from which the chain provisions the row (§4);
- **`knows?(source, reason)`:** whether a refusal with `reason` means the source knows the user, and so decides (§2);
- **`explain(reason)`:** a sentence explaining a reason, for logs and diagnostics.

### 1.1 Source settings {#auth-source-settings}

Every source's settings are checked the same way:
- **a name** is 1–32 of `a-z 0-9 _ -`, starting with a letter or digit; a password source defaults to `"local"`, an LDAP source must have one (`"sources: a source of type ldap needs a name"`). **Names are unique** across the chain (`"sources[local].name: is used by two sources"`): a name is the `source` of the rows it provisions;
- **an unknown key is a fault,** `"sources[nas].hostname: is not a known setting"`; a string key that isn't known stays a string, so it is named too, never made an atom;
- **a fault names the source and the key** (`sources[nas].port: must be in 1..65535`), and **no message ever holds a secret;**
- **a secret** (an LDAP `search.bind_password` or `groups.bind_password`, [07 §1.4](07-native-ldap.md#auth-ldap-groups-config)) is a literal non-empty string, `{:env, "VAR"}` or `{:file, path}` (trailing newlines trimmed, and **empty judged after the trim**, so a file of only a newline is `"<path> is empty"`, #35), **resolved when the configuration is read,** so a reference that can't be read refuses the configuration rather than a sign-in: `"the environment variable LDAP_PW is not set"`, `"<path> is empty"`, `"cannot read <path>: <reason>"`.

```test:settings-secret-empty-file
a {:file, path} secret of "\n", of "\n\n" or of "" is {:error, "<path> is empty"}; "s3cret\n" is {:ok, "s3cret"}
```

```test:source-settings
a password source with hasher: :x is "sources[local].hasher: is not a known setting"; an LDAP source named "Bad Name" is "sources[\"Bad Name\"].name: must be …"; {:env, "LDAP_PW"} resolves from the :env option, and unset is "sources[nas].search.bind_password: the environment variable LDAP_PW is not set"
```

## 2. The chain {#auth-chain}

`Macaw.Auth.Native.Source.run/5` (`sources`, `repo`, `username`, `password`, `opts`) tries the sources in their configured order, and **the first that knows the user decides:**
- **an acceptance signs the user in:** a source's own row as it is, or a row the chain provisions (§4). `{:ok, record, source}`;
- **a refusal by a source that knows the user is final:** a wrong password there never falls through to the next source, or one account's password could be guessed against another's. `{:error, reason, source}`;
- **a refusal by a source that doesn't know the user passes the attempt on:** no such user, a directory it couldn't reach, a direct-bind directory that can't tell a wrong password from a missing entry ([07 §6](07-native-ldap.md#auth-ldap-knows));
- **when no source knows the user,** the result is the last source's refusal (`{:error, :invalid_credentials, nil}` with no sources);
- **a provisioning refusal is final** (`{:error, reason, source}`).

**Every refusal pays at least the configured hasher's work** (#28). A Password source spends it whatever it decides (§3). A refusal **another source decided** (a directory's, final) spends none there, while a name that directory doesn't know goes on to a Password source and pays one, so timing would tell the directory's names from the rest: `Macaw.Auth.Native.authenticate/2` spends the configured hasher's `no_user_verify/0` for every refusal a source other than a Password source decided, as the throttled refusal does ([05 §1.2](05-native-config.md#auth-native-throttled)). A Password source earlier in the chain spent its own for every name alike, so the count is the same for all.

```test:refusal-work-chain
with [search-mode directory, local] and a counting hasher: erin's wrong directory password (final) does [no_user_verify], as an unknown name does; with [local, directory], erin and an unknown name do the same work
```

```test:chain-order
two directories that both have "ann": her first directory's password signs her in from it and only it is asked; her second directory's password is refused, still asking only the first; "ben", known only to the second, signs in from the second after both are asked
```

```test:chain-no-fallthrough
with [local, directory], a local user's directory password is refused without the directory being asked
```

```test:chain-unreachable
with [unreachable directory, local], a local user signs in, and a wrong password is :invalid_credentials
```

```test:chain-none-knows
with [local, directory] and a username neither has, the directory is asked too, and the refusal is :invalid_credentials
```

## 3. Local passwords {#auth-source-password}

`Macaw.Auth.Native.Source.Password`: users with a `macaw_auth_users` row that has a password hash. `%{type: :password}` (named `"local"`) or `%{type: :password, name: "staff"}`; its only keys are `type` and `name`.

- **It knows a user whose row has a password hash.** A directory user's row (no hash) is not its to judge, and the attempt passes on (`:no_user`).
- **The username is normalized** (§5) before it is looked up, so `"  BOB "` is `bob`.
- **An unknown user and a wrong password take the same time:** an unknown user (or an invalid username, or a row without a hash) spends the hasher's `no_user_verify/0`, so the response time can't tell which usernames exist. A missing password is checked as `""`.
- **A legacy row refused costs the configured work too** (#28): a wrong password against a hash another algorithm made, or the configured one at other parameters (a row needing a rehash, [08 §3](08-native-hashers.md#auth-hasher-rehash)), spends the configured hasher's `no_user_verify/0` beside its own check. Such a refusal takes **longer than an unknown name's, never shorter**, until the row is rehashed at that user's next sign-in; the residual tells that a legacy row exists, never that a name is unknown.

```test:refusal-work-legacy
with a counting hasher: an unknown name does [no_user_verify]; a row at the configured cost [verify]; an argon2 row [no_user_verify] beside argon2's own check; a bcrypt row at cost 5 [verify, no_user_verify]; the argon2 row's right password signs in with no extra work
```
- **The password is checked before the account's state,** so `:disabled` is only ever said to someone who knows the password.
- **A hash made with other parameters, or by the other algorithm, is replaced** at a successful sign-in ([08 §3](08-native-hashers.md#auth-hasher-rehash)).

Its reasons: `:no_user` (doesn't know the user), `:invalid_credentials`, `:disabled`.

```test:password-timing-work
with a counting hasher: an unknown user and an invalid username each spend no_user_verify; a wrong password spends verify and not no_user_verify
```

```test:password-timing-measured
with a counting hasher, by the work each refusal does, never by timing it: a wrong password does exactly [verify], and an unknown user, an invalid username and a row without a hash each exactly [no_user_verify], nothing more; the stored hash is at the configured cost, the one no_user_verify hashes at, so each is one bcrypt operation at the same cost
```

```test:password-trim-case
a user made as "Alice" is stored as "alice" and signs in as "alice"; a user "bob" signs in with the username "  BOB "
```

```test:password-directory-row
a row with source "nas" and no hash refuses "" and "anything" with :invalid_credentials through the chain
```

## 4. Provisioning directory users {#auth-provision}

`Macaw.Auth.Native.Provision` is where the chain makes them: `Macaw.Auth.Native.Provision.directory_user/3` (`repo`, the source's name, its `attrs`) gives the row for a user a directory accepted (ported from exio's `External.resolve/2`):
- **first sign-in:** a new row with the directory's normalized username, `source` the directory's name, **no password**, and its display name, roles, external id (§6) and `extra`;
- **every later sign-in: the directory's word replaces** the row's roles, display name and external id, and its `extra` is merged over the row's. The directory is the authority on who is in which group, so a user removed from an admin group loses the role at their next sign-in, not whenever someone remembers to edit the row;
- **an attribute the directory doesn't return keeps the stored value** (#14): a display name, or an `extra` key, the entry lacks on this read is left as the row holds it, and one it returns replaces it, so a partial or access-limited read never erases data. Roles are the directory's word whatever it returns: they decide access.

```test:provision-absent-attributes
ann signs in with mail and cn, then with neither: her row keeps her email and display name; then with new ones: both replaced
```
- **a row whose external id the directory no longer gives** (the row holds one, and the entry's differs) **is refused,** `{:error, :identity_changed}`, the row left as it is, with telemetry `[:macaw_auth, :native, :identity_changed]` (`%{user_id, source}`): a recycled username (`jsmith` left, a new `jsmith` was made) never inherits the old person's row, its grants and its second factor (#25). An administrator decides: delete the row, or clear its `external_id` to accept the new entry. **Changing a source's `id_attr` changes every user's id:** clear that source's `external_id`s with the change, or each directory user is refused at their next sign-in;
- **a row with that username that another source owns** (a local user, or another directory's) **is never taken over:** `{:error, :username_taken}`. A directory that happens to have an `owner` entry doesn't become the local `owner`;
- **a disabled row stays refused,** `{:error, :disabled}`, whatever the directory says, and is left as it is;
- **a directory username that isn't a valid one** is `{:error, :invalid_username}`, and no row is made;
- **two first sign-ins at once:** the second insert fails on the unique username; it re-reads, once, and uses the row the other made. **Any other failure, of an insert or of a later sign-in's update, is the entry's** (a value the users table can't hold, a host source's role the rule of §5 refuses): `{:error, :invalid_entry}`, the sign-in refused, the row left as it was, and logged naming the directory and the fields, never their values (#21, #68).

```test:provision-first
a directory user's first sign-in makes a row with source "nas", no hash, the directory's display name and roles, and extra %{"groups" => ["staff"]}; the next sign-in finds the same row (one row in all)
```

```test:provision-refresh
roles edited locally to ["superuser"] are back to the directory's ["viewer", "admin"] at the next sign-in; removed from "admins" in the directory, the user signs in with ["viewer"] and the row says so
```

```test:provision-no-takeover
a directory entry "owner" never signs in as the local "owner", whichever order the sources are in, and the local row keeps source "local"; a user provisioned by directory "a" is refused by directory "b"
```

```test:provision-no-takeover-ldap
on the fixture directory, through the chain: its "owner" entry's password never signs in as the local "owner", with [local, directory] or [directory, local]; the local owner signs in from "local", and there is one row
```

```test:provision-disabled
a disabled directory user is refused :disabled and their row's roles stay as they were
```

```test:provision-invalid-username
a directory username "Bad User" is refused :invalid_credentials and no row is made
```

## 5. The users row {#auth-user-record}

`Macaw.Auth.Native.UserRecord` is a row of `macaw_auth_users` ([12](12-native-migrations.md)):
- **`username` is stored normalized** and unique. `Macaw.Auth.Native.UserRecord.normalize_username/1` trims and lower-cases **ASCII only** (`String.downcase(name, :ascii)`: a Unicode fold admits U+212A KELVIN SIGN as `k`, so a distinct directory name would become `kate`, #34), then requires **1–64 characters of `a-z 0-9 . _ @ + -`, starting with a letter or digit:** `{:ok, name}` or `{:error, :invalid_username}`. Nothing else is rewritten, so two distinct inputs never become one user, and `Alice` and `alice ` are one user on every database without a case-insensitive collation;
- `hashed_password` is nil for a directory user; `source` names the owning source (`"local"` by default); `roles` a list of roles by the rule below (`[]`); `disabled_at` set means refused; `must_change_password` (false); `external_id` a directory user's id (§6), nil for a local user; `extra` (`%{}`) holds what a source knows beyond these (an LDAP DN, email) and the host's own fields;
- `totp_secret_sealed`, `totp_enabled_at` and `totp_last_step` are the second factor's ([11](11-native-totp.md)): only `Macaw.Auth.Native.Totp` writes them, each by a conditional update, and `changeset/2` never casts them;
- **`hashed_password` is never cast either** (#31): a password changes only through the backend (`create_user/1`, `set_password/3`, `change_password/3`, which put it as a change), so a host can't write a hash past the revocations a change must make;
- `hashed_password` and `totp_secret_sealed` are redacted from inspection;
- `Macaw.Auth.Native.UserRecord.changeset/2` casts the rest but `external_id`, which only `Macaw.Auth.Native.Provision` writes, requires `username`, `source` and `roles`, normalizes the username (an invalid one is the error `"must be 1–64 of a-z 0-9 . _ @ + -"`) and checks it unique;
- **the rule for a role, stated here once** (#68): `Macaw.Auth.Native.UserRecord.valid_role?/1`, a string, non-empty, of **at most 64 bytes,** with **no leading or trailing whitespace and no control characters** (and valid text). Roles decide authorization, and `"admin "` is a role no policy names, a quiet way for a policy not to apply. **Every writer of roles uses it:** the changeset (`"must be non-empty strings of at most 64 bytes, with no surrounding whitespace or control characters"` on `:roles`, also for a `nil`, never an adapter's raise), `set_roles/2` (`:invalid_roles`, [13 §1](13-native-users.md#auth-users-api)), provisioning (`:invalid_entry`, §4), and at parse a source's `role_mapping` and `default_role` ([07](07-native-ldap.md)) and `totp_required`'s list ([05 §2](05-native-config.md#auth-native-config)). Fixed limits, not settings;
- **a display name** is **at most 255 bytes, with no control characters** (and valid text): the changeset's error on `:display_name` otherwise (`"must be at most 255 bytes, with no control characters"`). **A directory's value is display only, so it never refuses a sign-in:** `UserRecord.fit_display_name/1` drops its control characters and cuts it to 255 bytes on a character boundary, and what holds no text is as a directory that didn't return it (§4). No fault shows the value.

- **`extra` holds what JSON and `jsonb` can:** text with no NUL (and valid), numbers, booleans, lists and maps, or the changeset's error on `:extra` (`"must hold only text with no NUL, numbers, booleans, lists and maps"`, never the value), so a directory's value that isn't text is `:invalid_entry` (§4), not a raise (#92).

```test:extra-storable
property: any extra through create_user answers {:ok, record} or {:error, changeset} with the error on :extra, never a raise; a directory entry whose dn is not text, or holds a NUL, is {:error, :invalid_entry}, at a first sign-in and a later one, logged naming the field and not the value, the row left as it was
```

```test:role-rule
[""], ["admin "], [" admin"], ["a\nb"], nil, a role of 65 bytes, and bytes that aren't text are each an error on :roles from create_user and :invalid_roles from set_roles where it can say so, and refused in role_mapping, default_role and totp_required; ["admin"], a 64-byte role and [] are accepted by both; the message holds no value
```

```test:role-display-any-value
property: any value of roles and of display_name through create_user answers {:ok, record} or {:error, changeset} with the error on that field, never a raise
```

```test:display-name-rule
a display name of 256 bytes or holding a control character is an error on :display_name, one of 255 bytes is stored
```

```test:display-name-directory
a directory display name of 300 bytes is stored cut to at most 255 on a character boundary, at first sign-in and at a later one; control characters are dropped; bytes that aren't text keep the row's name; each signs in
```

```test:username-normalize-ascii
KATE is kate; the Kelvin sign before "ate", a dotted capital I, a long s, a combining accent and a full-width k are each :invalid_username
```

```test:username-normalize-bijection
over printable, ASCII and look-alike strings, an accepted name is exactly its input trimmed and ASCII-lower-cased, of the ASCII alphabet alone
```

```test:username-normalize
normalize_username(" Alice ") is {:ok, "alice"}; "not a name!", "", a 65-character name, "-x" and nil are {:error, :invalid_username}
```

## 6. The external id {#auth-external-id}

**Of any length** (#93): its hex is twice the directory's bytes, so the column is `text` where a database enforces a width ([12 §2](12-native-migrations.md#auth-migrations-files)), and a DN as the id fits.

```test:external-id-long
a directory user whose id is over 2000 bytes signs in, and is the same row at the next sign-in; on Postgres the column is text
```

A directory identifies an entry by an id of its own (an LDAP source's `id_attr`, [07 §3](07-native-ldap.md#auth-ldap-flow)): **the id is the binary the directory gave,** whatever its bytes. An `entryUUID` is text, an `objectGUID` sixteen bytes that mostly don't print. The source hands it over as it is (`attrs.external_id`), and the row holds it as `external_id`; a local user has none (nil). An LDAP source never gives a DN in its place unless its `id_attr` is `:dn` ([07 §3](07-native-ldap.md#auth-ldap-flow), #66).

**The column holds one spelling of it for every value: lower-case hex of its bytes** (`Macaw.Auth.Native.ExternalId`, an Ecto type, `:string` in the database). Encoding at this edge, never in the source, is what keeps it one id:
- **no value has two spellings,** and **no two values share one:** hex is a bijection on byte strings. (Earlier releases kept the value itself when it printed and hex otherwise, so the text `"00ff"` and the bytes `<<0, 255>>` were both spelled `00ff`, and one id's spelling turned on a test of its bytes);
- **read back, it is the directory's binary,** exactly (`Macaw.Auth.Native.ExternalId.decode/1`);
- it is text every database stores, compares and indexes alike, with **no case or padding variants** (upper-case hex or Base64 would have them), so a query by it (`get_by(UserRecord, external_id: binary)`, the type spelling the binary) matches on every database;
- **a column value that isn't lower-case hex fails the load** (`ArgumentError`): a row written by anything else is a bug surfaced, not a value guessed at.

```test:external-id-spelling
through the chain from the fake directory: an entryUUID, a 16-byte objectGUID and the printable "00ff" are stored as lower-case hex of their bytes ("30306666" for "00ff"), each read back as the directory gave it, and found by get_by external_id; without the attribute the source hands over the DN; a later sign-in whose id differs from the row's is refused, the row untouched, with identity_changed telemetry, and once an administrator clears the row's id the next sign-in writes the new one; a local user's column is nil
```

```test:external-id-load
load of "ABCD", "abc", "zz" or a UUID is :error, "" is {:ok, ""}; cast of an atom and dump of an integer are :error; a row whose column says "NOT HEX" raises ArgumentError when read
```

```test:external-id-one-spelling
property, 50 runs over pairs of binaries: the spelling is lower-case hex, the dump, decode and load give back the binary, and two distinct binaries never share a spelling; "00ff", <<0, 255>>, "abcd", <<0xAB, 0xCD>>, "", " ", "é" and <<233>> have eight spellings
```
