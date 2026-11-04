import Config

# The library's own test setup only; a host configures its own. The test
# repo is a SQLite file under tmp/ (ignored), migrated by test_helper with
# the migration `mix macaw_auth.gen.migration` writes.
if config_env() == :test do
  # SQLite by default, so `mix test` needs nothing installed; MACAW_AUTH_TEST_DB=postgres
  # runs the suite on Postgres (#89), the job `test:postgres`, against PGHOST and friends.
  if System.get_env("MACAW_AUTH_TEST_DB") == "postgres" do
    config :macaw_auth, Macaw.Auth.Test.Repo,
      hostname: System.get_env("PGHOST", "localhost"),
      port: String.to_integer(System.get_env("PGPORT", "5432")),
      username: System.get_env("PGUSER", "postgres"),
      password: System.get_env("PGPASSWORD", "postgres"),
      database: "macaw_auth_test",
      pool: Ecto.Adapters.SQL.Sandbox,
      pool_size: 20
  else
    config :macaw_auth, Macaw.Auth.Test.Repo,
      database: Path.expand("../tmp/test/macaw_auth_test.db", __DIR__),
      pool: Ecto.Adapters.SQL.Sandbox,
      pool_size: 1
  end

  config :macaw_auth, ecto_repos: [Macaw.Auth.Test.Repo]
  config :macaw_auth, Macaw.Auth.Native, repo: Macaw.Auth.Test.Repo

  # Elixir's own JSON, for the array and map columns on SQLite.
  config :ecto_sqlite3, json_library: JSON
  config :postgrex, json_library: JSON

  # Cheap hashes: the tests count work, not seconds (the timing test sets
  # its own cost).
  config :bcrypt_elixir, log_rounds: 4
  config :argon2_elixir, t_cost: 1, m_cost: 8, parallelism: 1

  config :logger, level: :warning
end
