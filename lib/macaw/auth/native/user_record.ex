defmodule Macaw.Auth.Native.UserRecord do
  @moduledoc """
  A row of `macaw_auth_users`, the native backend's users, in the host's
  repo (`mix macaw_auth.gen.migration` writes the table's migration).

  - `username` is stored normalized (`normalize_username/1`: trimmed,
    lower case), with a unique index, so `Alice` and `alice ` are one
    user on every database without a case-insensitive collation.
  - `hashed_password` is nil for a directory user: the directory checks
    their password, and the `Password` source does not know them.
  - `source` names where the identity came from: `"local"` (the
    `Password` source) or an LDAP source's name, which owns the row and
    re-derives its roles at each sign-in.
  - `roles` is `{:array, :string}`: a native array on Postgres, and on
    SQLite a JSON text column, which ecto_sqlite3 encodes and decodes for
    an array field itself. One migration serves both; no query needs to
    look inside the list.
  - `disabled_at` set means refused, whatever the password.
  - `external_id` is a directory user's id, the binary the directory
    gave, stored in one spelling (`Macaw.Auth.Native.ExternalId`, added
    by its own migration); nil for a local user. Only
    `Macaw.Auth.Native.Provision` writes it: `changeset/2` never casts it.
  - `extra` holds what a source knows beyond these (an LDAP DN, email)
    and the host's own fields.

  - `totp_secret_sealed`, `totp_enabled_at`, `totp_last_step`: the second
    factor (`Macaw.Auth.Native.Totp`), added by their own migration. The
    secret is sealed (`Macaw.Auth.Native.Seal`), never stored as it is;
    an enrollment is pending while `totp_enabled_at` is nil; the last
    accepted step is what makes a code single-use. None of them is cast
    by `changeset/2`: only `Totp` writes them, each by a conditional
    update.
  """

  use Ecto.Schema

  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: true}
  @timestamps_opts [type: :utc_datetime_usec]

  schema "macaw_auth_users" do
    field(:username, :string)
    field(:display_name, :string)
    field(:hashed_password, :string, redact: true)
    field(:source, :string, default: "local")
    field(:roles, {:array, :string}, default: [])
    field(:disabled_at, :utc_datetime_usec)
    field(:must_change_password, :boolean, default: false)
    field(:extra, :map, default: %{})
    field(:external_id, Macaw.Auth.Native.ExternalId)
    field(:totp_secret_sealed, :binary, redact: true)
    field(:totp_enabled_at, :utc_datetime_usec)
    field(:totp_last_step, :integer)

    timestamps()
  end

  @type t :: %__MODULE__{}

  @username ~r/\A[a-z0-9][a-z0-9._@+-]{0,63}\z/
  @role_bytes 64
  @display_name_bytes 255
  @control ~r/[[:cntrl:]]/u

  @role_words "must be non-empty strings of at most #{@role_bytes} bytes, " <>
                "with no surrounding whitespace or control characters"
  @display_name_words "must be at most #{@display_name_bytes} bytes, with no control characters"

  @doc """
  The one rule for a role, used by every writer of roles (#68): a string,
  non-empty, of at most 64 bytes, with no leading or trailing whitespace
  and no control characters. A role differing from a real one only by
  whitespace is a role no policy names, a quiet way for a policy not to
  apply.
  """
  @spec valid_role?(term()) :: boolean()
  def valid_role?(role) when is_binary(role) do
    role != "" and byte_size(role) <= @role_bytes and printable?(role) and
      String.trim(role) == role
  end

  def valid_role?(_other), do: false

  @doc "Whether `roles` is a list of which each is a `valid_role?/1`."
  @spec valid_roles?(term()) :: boolean()
  def valid_roles?(roles) when is_list(roles),
    do: not List.improper?(roles) and Enum.all?(roles, &valid_role?/1)

  def valid_roles?(_other), do: false

  @doc """
  A directory's display name made fit for the row: display only, so it is
  never a reason to refuse a sign-in. Control characters are dropped, and a
  value past 255 bytes is cut on a character boundary. What holds no text
  (nil, bytes that aren't text, nothing left) is nil, as a directory that
  didn't return it.
  """
  @spec fit_display_name(term()) :: String.t() | nil
  def fit_display_name(value) when is_binary(value) do
    case clean_text(value) do
      nil -> nil
      text -> cut(text, @display_name_bytes)
    end
  end

  def fit_display_name(_other), do: nil

  @doc """
  Text from a client or a directory made fit for a text column, shown and never decided on:
  control characters dropped (Postgres refuses a NUL). Bytes that aren't text, or nothing
  left, are `nil`, so no such value raises at the database.
  """
  @spec clean_text(binary()) :: String.t() | nil
  def clean_text(value) when is_binary(value) do
    if String.valid?(value) do
      case Regex.replace(@control, value, "") do
        "" -> nil
        text -> text
      end
    end
  end

  # The longest prefix of whole characters within `room` bytes.
  defp cut(text, room) when byte_size(text) <= room, do: text
  defp cut(text, room), do: cut(text, room, [])

  defp cut(text, room, kept) do
    case String.next_grapheme(text) do
      {grapheme, rest} when byte_size(grapheme) <= room ->
        cut(rest, room - byte_size(grapheme), [grapheme | kept])

      _end_or_too_long ->
        kept |> Enum.reverse() |> IO.iodata_to_binary()
    end
  end

  defp printable?(text), do: String.valid?(text) and not Regex.match?(@control, text)

  @doc """
  A username trimmed and lower-cased: `{:ok, name}`, or
  `{:error, :invalid_username}` unless it is 1–64 characters of
  `[a-z0-9._@+-]`, starting with a letter or digit. Nothing else is
  rewritten, so two distinct inputs never become one user.
  """
  @spec normalize_username(term()) :: {:ok, String.t()} | {:error, :invalid_username}
  def normalize_username(input) when is_binary(input) do
    # ASCII folding only: Unicode folding admits U+212A KELVIN SIGN as "k", so a
    # distinct name would become an existing user (#34).
    name = input |> String.trim() |> String.downcase(:ascii)
    if name =~ @username, do: {:ok, name}, else: {:error, :invalid_username}
  end

  def normalize_username(_), do: {:error, :invalid_username}

  @doc """
  A changeset for a new or changed user; the username is normalized. The
  password hash is never cast (#31): a password changes only through the
  backend (`create_user/1`, `set_password/3`, `change_password/3`), which
  revokes the sessions a change must end. Roles and the display name are
  held to their rules, the fault an error on the field, never an adapter's
  raise, and never showing the value (#68).
  """
  @spec changeset(t(), map()) :: Ecto.Changeset.t()
  def changeset(record, attrs) do
    record
    |> cast(attrs, [
      :username,
      :display_name,
      :source,
      :disabled_at,
      :must_change_password,
      :extra
    ])
    # By default a cast drops empty strings from a list, so [""] would read as no role at all.
    |> cast(castable_roles(attrs), [:roles], empty_values: [])
    |> validate_required([:username, :source, :roles])
    |> validate_change(:roles, &roles_fault/2)
    |> validate_change(:display_name, &display_name_fault/2)
    |> validate_change(:extra, &extra_fault/2)
    |> normalize()
    |> unique_constraint(:username)
  end

  # What JSON and Postgres's jsonb can hold (#92): otherwise the write raises from the
  # adapter or the encoder, on invalid text on either database and on a NUL on Postgres.
  defp extra_fault(:extra, extra) do
    if storable?(extra),
      do: [],
      else: [extra: "must hold only text with no NUL, numbers, booleans, lists and maps"]
  end

  defp storable?(value) when is_binary(value),
    do: String.valid?(value) and not String.contains?(value, <<0>>)

  defp storable?(value) when is_number(value) or is_atom(value), do: true

  defp storable?(value) when is_list(value),
    do: not List.improper?(value) and Enum.all?(value, &storable?/1)

  # A struct is the host's own, and its encoder's to answer for.
  defp storable?(%_{}), do: true

  defp storable?(value) when is_map(value),
    do: Enum.all?(value, fn {key, item} -> storable?(key) and storable?(item) end)

  defp storable?(_other), do: false

  # An improper list raises inside `cast/4`; as a value that isn't a list it is its error.
  defp castable_roles(%{roles: [_ | _] = roles} = attrs),
    do: if(List.improper?(roles), do: %{attrs | roles: :not_a_list}, else: attrs)

  defp castable_roles(%{"roles" => [_ | _] = roles} = attrs),
    do: if(List.improper?(roles), do: %{attrs | "roles" => :not_a_list}, else: attrs)

  defp castable_roles(attrs), do: attrs

  defp roles_fault(:roles, roles),
    do: if(valid_roles?(roles), do: [], else: [roles: @role_words])

  defp display_name_fault(:display_name, name) do
    if byte_size(name) <= @display_name_bytes and printable?(name),
      do: [],
      else: [display_name: @display_name_words]
  end

  defp normalize(changeset) do
    case get_change(changeset, :username) do
      nil ->
        changeset

      name ->
        case normalize_username(name) do
          {:ok, name} -> put_change(changeset, :username, name)
          {:error, _} -> add_error(changeset, :username, "must be 1–64 of a-z 0-9 . _ @ + -")
        end
    end
  end
end
