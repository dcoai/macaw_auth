defmodule Macaw.Auth.Test.Database do
  @moduledoc """
  Which database this run's suite is on, SQLite unless `MACAW_AUTH_TEST_DB` says
  `postgres` (#89), and what a test needs said differently on each: a query's
  placeholders, an id as a parameter, a table's description, a row made by an earlier
  release. A name that is neither is refused, so a misspelling can't fall back to SQLite
  and report a Postgres run that never happened.
  """

  def name do
    case System.get_env("MACAW_AUTH_TEST_DB", "sqlite") do
      "sqlite" ->
        :sqlite

      "postgres" ->
        :postgres

      other ->
        raise ArgumentError, "MACAW_AUTH_TEST_DB is sqlite or postgres, got #{inspect(other)}"
    end
  end

  def adapter do
    case name() do
      :sqlite -> Ecto.Adapters.SQLite3
      :postgres -> Ecto.Adapters.Postgres
    end
  end

  def postgres?, do: name() == :postgres

  @doc "`?` placeholders, as this database writes them."
  def sql(statement) do
    if postgres?() do
      statement
      |> String.split("?")
      |> Enum.with_index()
      |> Enum.map_join(fn
        {part, 0} -> part
        {part, n} -> "$#{n}" <> part
      end)
    else
      statement
    end
  end

  @doc "A UUID as a raw query's parameter."
  def id(uuid), do: if(postgres?(), do: Ecto.UUID.dump!(uuid), else: uuid)

  @doc "The options for a host's database of its own, `name`, empty, with a file under `dir` on SQLite."
  def own_database(name, dir) do
    if postgres?() do
      options =
        :macaw_auth
        |> Application.fetch_env!(Macaw.Auth.Test.Repo)
        |> Keyword.take([:hostname, :port, :username, :password])
        |> Keyword.merge(database: "macaw_auth_host_#{name}", pool_size: 2)

      _ = Ecto.Adapters.Postgres.storage_down(options)
      :ok = Ecto.Adapters.Postgres.storage_up(options)
      options
    else
      [database: Path.join(dir, "#{name}.db"), pool_size: 1]
    end
  end

  @doc "Drops a database `own_database/2` made; a file goes with its directory."
  def drop_own_database(options) do
    if postgres?(), do: Ecto.Adapters.Postgres.storage_down(options)
    :ok
  end

  @doc "A row of `macaw_auth_users` as an earlier release left it, by plain SQL."
  def insert_old_user!(repo, id, username, source, extra) do
    at = ~N[2026-10-28 00:00:00.000000]

    if postgres?() do
      repo.query!(
        "INSERT INTO macaw_auth_users (id, username, source, roles, must_change_password, " <>
          "extra, inserted_at, updated_at) VALUES ($1, $2, $3, '{}', false, $4, $5, $6)",
        [Ecto.UUID.dump!(id), username, source, extra, at, at]
      )
    else
      repo.query!(
        "INSERT INTO macaw_auth_users (id, username, source, roles, must_change_password, " <>
          "extra, inserted_at, updated_at) VALUES (?, ?, ?, '[]', 0, ?, ?, ?)",
        [id, username, source, JSON.encode!(extra), sqlite_time(at), sqlite_time(at)]
      )
    end
  end

  @doc "A recovery-code row as an earlier release left it, by plain SQL: no scheme, no key id."
  def insert_old_recovery_code!(repo, user_id, code_hash) do
    at = ~N[2026-10-28 00:00:00.000000]

    if postgres?() do
      repo.query!(
        "INSERT INTO macaw_auth_recovery_codes (id, user_id, code_hash, inserted_at) " <>
          "VALUES ($1, $2, $3, $4)",
        [Ecto.UUID.bingenerate(), Ecto.UUID.dump!(user_id), code_hash, at]
      )
    else
      repo.query!(
        "INSERT INTO macaw_auth_recovery_codes (id, user_id, code_hash, inserted_at) " <>
          "VALUES (?, ?, ?, ?)",
        [Ecto.UUID.generate(), user_id, code_hash, sqlite_time(at)]
      )
    end
  end

  defp sqlite_time(at), do: NaiveDateTime.to_iso8601(at) <> "Z"

  @doc "A JSON column's value as a term: text on SQLite, decoded already on Postgres."
  def json(value) when is_binary(value), do: JSON.decode!(value)
  def json(value), do: value

  @doc "An array column's value as a list: JSON text on SQLite, an array on Postgres."
  def array(value) when is_binary(value), do: JSON.decode!(value)
  def array(value) when is_list(value), do: value

  @doc "A table's column names, sorted."
  def columns(repo, table) do
    statement =
      if postgres?(),
        do: "SELECT column_name FROM information_schema.columns WHERE table_name = '#{table}'",
        else: "SELECT name FROM pragma_table_info('#{table}')"

    repo.query!(statement).rows |> List.flatten() |> Enum.sort()
  end

  @doc "`{not_null?, default}` of a column, the default as text without a type cast."
  def column(repo, table, name) do
    if postgres?() do
      [[nullable, default]] =
        repo.query!(
          "SELECT is_nullable, column_default FROM information_schema.columns " <>
            "WHERE table_name = $1 AND column_name = $2",
          [table, name]
        ).rows

      {nullable == "NO", default && default |> String.split("::") |> hd() |> String.trim("'")}
    else
      [[not_null, default]] =
        repo.query!(
          "SELECT \"notnull\", dflt_value FROM pragma_table_info('#{table}') WHERE name = ?",
          [name]
        ).rows

      {not_null == 1, default}
    end
  end

  @doc "The indexes on `table` whose name holds `part`, each `unique?`."
  def indexes(repo, table, part) do
    statement =
      if postgres?(),
        do:
          "SELECT indexdef LIKE 'CREATE UNIQUE%' FROM pg_indexes WHERE tablename = '#{table}' " <>
            "AND indexname LIKE '%#{part}%'",
        else: "SELECT \"unique\" FROM pragma_index_list('#{table}') WHERE name LIKE '%#{part}%'"

    repo.query!(statement).rows |> List.flatten() |> Enum.map(&(&1 in [1, true]))
  end

  @doc "The foreign keys of `table`, each `[referenced table, on delete]`."
  def foreign_keys(repo, table) do
    if postgres?() do
      repo.query!(
        "SELECT target.table_name, refs.delete_rule " <>
          "FROM information_schema.referential_constraints refs " <>
          "JOIN information_schema.table_constraints source " <>
          "ON source.constraint_name = refs.constraint_name " <>
          "JOIN information_schema.table_constraints target " <>
          "ON target.constraint_name = refs.unique_constraint_name " <>
          "WHERE source.table_name = $1",
        [table]
      ).rows
    else
      repo.query!("SELECT \"table\", on_delete FROM pragma_foreign_key_list('#{table}')").rows
    end
  end
end
