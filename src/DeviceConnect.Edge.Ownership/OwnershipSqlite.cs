using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Ownership;

internal static class OwnershipSqlite
{
    static OwnershipSqlite() => SQLitePCL.Batteries_V2.Init();

    internal static SqliteConnection Open(string connectionString)
    {
        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            using var settings = connection.CreateCommand();
            settings.CommandText = "PRAGMA journal_mode=WAL";
            if (settings.ExecuteScalar() is not string mode || !mode.Equals("wal", StringComparison.OrdinalIgnoreCase))
                throw new OwnershipRefusedException("OWNERSHIP_WAL_UNAVAILABLE");

            settings.CommandText = "PRAGMA synchronous=FULL";
            settings.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }
}
