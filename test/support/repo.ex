defmodule Macaw.Auth.Test.Repo do
  @moduledoc "The test suite's host repo, standing in for a host's: SQLite, or Postgres (#89)."
  @database Macaw.Auth.Test.Database.name()
  use Ecto.Repo,
    otp_app: :macaw_auth,
    adapter: Macaw.Auth.Test.Database.adapter()

  # The adapter is chosen at compile time, so changing the variable recompiles this.
  def __mix_recompile__?, do: Macaw.Auth.Test.Database.name() != @database
end
