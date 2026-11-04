defmodule Macaw.Auth.DatabaseTest do
  @moduledoc """
  What proves a run is on the database it says: the connected server's own word, so the
  `test:postgres` job can't fall back to SQLite and still pass (#89).
  """

  use Macaw.Auth.DataCase, async: false

  alias Macaw.Auth.Test.Database

  test "the run is on the database it was asked for, by the server's own word" do
    case System.get_env("MACAW_AUTH_TEST_DB", "sqlite") do
      "postgres" ->
        assert Repo.__adapter__() == Ecto.Adapters.Postgres
        assert %{rows: [[version]]} = Repo.query!("SELECT version()")
        assert version =~ "PostgreSQL"

      "sqlite" ->
        assert Repo.__adapter__() == Ecto.Adapters.SQLite3
        assert %{rows: [[version]]} = Repo.query!("SELECT sqlite_version()")
        assert is_binary(version)
    end
  end

  test "a name that is neither is refused, not read as the default" do
    previous = System.get_env("MACAW_AUTH_TEST_DB")

    on_exit(fn ->
      if previous,
        do: System.put_env("MACAW_AUTH_TEST_DB", previous),
        else: System.delete_env("MACAW_AUTH_TEST_DB")
    end)

    System.put_env("MACAW_AUTH_TEST_DB", "postgress")
    assert_raise ArgumentError, ~r/sqlite or postgres/, fn -> Database.name() end
  end
end
