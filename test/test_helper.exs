# The test repo: a fresh SQLite file, migrated with the migration
# `mix macaw_auth.gen.migration` writes, so the shipped migration is the
# tested one.
alias Macaw.Auth.Test.Repo

tmp = Path.expand("../tmp/test", __DIR__)
File.rm_rf!(tmp)
File.mkdir_p!(tmp)

migrations = Path.join(tmp, "migrations")

# On Postgres, an empty database each run, so the migrations below run from nothing (#89).
if Macaw.Auth.Test.Database.name() == :postgres do
  config = Repo.config()
  _ = Ecto.Adapters.Postgres.storage_down(config)
  :ok = Ecto.Adapters.Postgres.storage_up(config)
end

Mix.shell(Mix.Shell.Quiet)

Mix.Tasks.MacawAuth.Gen.Migration.run([
  "--repo",
  inspect(Repo),
  "--migrations-path",
  migrations
])

Mix.shell(Mix.Shell.IO)

# Migrated over a plain pool, then restarted sandboxed: the sandbox has one
# connection (SQLite allows one writer), which the migrator would contend for.
# SQLite allows one writer; Postgres needs a second connection for the migration lock.
pool_size = if Macaw.Auth.Test.Database.name() == :postgres, do: 2, else: 1
{:ok, migrating} = Repo.start_link(pool: DBConnection.ConnectionPool, pool_size: pool_size)
Ecto.Migrator.run(Repo, migrations, :up, all: true, log: false)
:ok = Supervisor.stop(migrating)
{:ok, _} = Repo.start_link()
Ecto.Adapters.SQL.Sandbox.mode(Repo, :manual)

Macaw.Auth.Test.MemoryBackend.start()

# The :ldap tests need the OpenLDAP fixture directory (macaw's
# ci/tools/ldap image); they run when MACAW_AUTH_LDAP_HOST names it.
exclude = if System.get_env("MACAW_AUTH_LDAP_HOST"), do: [], else: [:ldap]

ExUnit.start(exclude: exclude, formatters: [ExUnit.CLIFormatter, Surfex.ExUnitFormatter])
