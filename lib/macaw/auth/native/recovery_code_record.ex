defmodule Macaw.Auth.Native.RecoveryCodeRecord do
  @moduledoc """
  A row of `macaw_auth_recovery_codes`: one unspent recovery code of a
  user's second factor (`Macaw.Auth.Native.Totp`).

  - `code_hash` is, by the row's `scheme`, the normalized code's HMAC-SHA256
    under a key derived from the sealing key (`2`, every new code,
    `Macaw.Auth.Native.Seal.recovery_hash/2`), or its plain SHA-256 (`1`, a
    row made before #61, good until it is spent). The code itself is shown
    to the user once and never written. A code is 50 bits, so a plain hash
    falls to an offline search of a copied table; a keyed one, without the
    key, offers nothing to search. `key_id` says which key a scheme 2 row is
    under (`Macaw.Auth.Native.Seal.key_id/1`), since a hash can't.
  - A code is spent by deleting its row, conditionally (`DELETE … WHERE
    user_id = ? AND ...`, its hash under its scheme), so two submissions of
    one code can't both find it; `(user_id, code_hash)` is unique.
  - Deleting a user deletes their codes.

  A table rather than a column of the users row: spending one code is
  then a single-row delete that either happens or doesn't, where a list in
  a column would need a read, a change and a compare-and-set write of the
  whole list.
  """

  use Ecto.Schema

  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id
  @timestamps_opts [type: :utc_datetime_usec, updated_at: false]

  schema "macaw_auth_recovery_codes" do
    belongs_to(:user, Macaw.Auth.Native.UserRecord)
    field(:code_hash, :binary, redact: true)
    field(:scheme, :integer, default: 2)
    field(:key_id, :binary)

    timestamps()
  end

  @type t :: %__MODULE__{}
end
