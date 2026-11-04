defmodule Macaw.Auth.Test.MigrationRepo do
  @moduledoc """
  A second host repo, for a test that migrates a database of its own step
  by step (a host on an earlier release): started with a database of its own
  (`database:`), never sandboxed, on the suite's own kind of database.
  """
  @database Macaw.Auth.Test.Database.name()
  use Ecto.Repo,
    otp_app: :macaw_auth,
    adapter: Macaw.Auth.Test.Database.adapter()

  def __mix_recompile__?, do: Macaw.Auth.Test.Database.name() != @database
end
