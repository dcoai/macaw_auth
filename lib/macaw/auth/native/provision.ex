defmodule Macaw.Auth.Native.Provision do
  @moduledoc """
  Just-in-time provisioning of directory users (ported from exio's
  `External.resolve/2`): a directory user signing in for the first time
  gets a `macaw_auth_users` row, with `source` the directory's name and no
  password, and at every later sign-in the directory's word replaces the
  row's roles, display name and external id (the binary the directory
  identifies the entry by, `Macaw.Auth.Native.ExternalId` spelling it in
  the column). The directory is the authority on who is
  in which group, so a user removed from an admin group loses the role at
  their next sign-in, not whenever someone remembers to edit the row.

  Two refusals keep identities apart:

  - a row with the username that another source owns (a local user, or
    another directory's) is never taken over (`:username_taken`): a
    directory that happens to have an `owner` entry doesn't become the
    local `owner`;
  - a disabled row stays refused (`:disabled`), whatever the directory
    says, and is left as it is;
  - **a row whose external id the directory no longer gives** (the row's
    is set, and the entry's differs) is refused (`:identity_changed`) and
    left as it is, with telemetry `[:macaw_auth, :native,
    :identity_changed]`: a recycled username (`jsmith` left, a new
    `jsmith` was made) never inherits the old person's row, grants and
    second factor (#25). An administrator decides: delete the row, or
    clear its `external_id` to accept the new entry.
  """

  alias Macaw.Auth.Native.UserRecord

  require Logger

  @doc """
  The row for a directory user the source `name` accepted, made or
  refreshed: `{:ok, record}` or `{:error, :username_taken | :disabled |
  :invalid_username | :identity_changed}`.
  """
  @spec directory_user(module(), String.t(), map()) ::
          {:ok, UserRecord.t()}
          | {:error,
             :username_taken | :disabled | :invalid_username | :identity_changed | :invalid_entry}
  def directory_user(repo, name, attrs), do: directory_user(repo, name, attrs, true)

  defp directory_user(repo, name, attrs, retry) do
    with {:ok, username} <- UserRecord.normalize_username(attrs.username) do
      case repo.get_by(UserRecord, username: username) do
        nil ->
          insert(repo, name, %{attrs | username: username}, retry)

        %UserRecord{source: ^name, disabled_at: nil} = record ->
          if changed_identity?(record, attrs),
            do: identity_changed(record, name),
            else: refresh(repo, record, attrs)

        %UserRecord{source: ^name} ->
          {:error, :disabled}

        %UserRecord{} ->
          {:error, :username_taken}
      end
    end
  end

  defp insert(repo, name, attrs, retry) do
    %UserRecord{}
    |> UserRecord.changeset(%{
      username: attrs.username,
      display_name: UserRecord.fit_display_name(attrs[:display_name]),
      source: name,
      roles: attrs.roles,
      extra: Map.get(attrs, :extra, %{})
    })
    |> Ecto.Changeset.put_change(:external_id, attrs[:external_id])
    |> repo.insert()
    |> case do
      {:ok, record} ->
        {:ok, record}

      # Two first sign-ins at once: the other made the row, so use it. Any other
      # refusal is the entry's (a value the table can't hold): refused, named by its
      # fields in the log, never their values (#21).
      {:error, changeset} ->
        cond do
          not taken?(changeset) ->
            invalid_entry(name, changeset)

          retry ->
            directory_user(repo, name, attrs, false)

          true ->
            {:error, :username_taken}
        end
    end
  end

  defp invalid_entry(source, changeset) do
    fields =
      changeset.errors |> Keyword.keys() |> Enum.uniq() |> Enum.map_join(", ", &to_string/1)

    Logger.warning(
      "macaw_auth: the directory #{source} gave an entry the users table can't hold " <>
        "(#{fields}); the sign-in is refused"
    )

    {:error, :invalid_entry}
  end

  defp taken?(%Ecto.Changeset{errors: errors}) do
    case errors[:username] do
      {_message, opts} -> opts[:constraint] == :unique
      nil -> false
    end
  end

  # The directory names this username a different entry than the one the row was made
  # for: both ids known, and unequal.
  defp changed_identity?(%UserRecord{external_id: held}, attrs) do
    given = attrs[:external_id]
    held != nil and given != nil and held != given
  end

  defp identity_changed(record, source) do
    :telemetry.execute([:macaw_auth, :native, :identity_changed], %{count: 1}, %{
      user_id: record.id,
      source: source
    })

    {:error, :identity_changed}
  end

  # An attribute the directory didn't return (nil) keeps the stored value: only present
  # attributes replace, so a partial or access-limited read never erases data (#14). Roles
  # are the directory's word whatever it says, as they decide access; a role the rule
  # refuses (from a host's own source: a configured mapping was judged at parse) is
  # refused as the first sign-in's is, the row left as it was (#68).
  defp refresh(repo, record, attrs) do
    given = for {k, v} <- Map.get(attrs, :extra, %{}), v != nil, into: %{}, do: {k, v}

    record
    |> UserRecord.changeset(%{
      display_name: UserRecord.fit_display_name(attrs[:display_name]) || record.display_name,
      roles: attrs.roles,
      extra: Map.merge(record.extra || %{}, given)
    })
    |> Ecto.Changeset.put_change(:external_id, attrs[:external_id])
    |> repo.update()
    |> case do
      {:ok, record} -> {:ok, record}
      {:error, changeset} -> invalid_entry(record.source, changeset)
    end
  end
end
