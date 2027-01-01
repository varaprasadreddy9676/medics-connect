using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Ownership;

internal static class OwnershipSqlite
{
    static OwnershipSqlite() => SQLitePCL.Batteries_V2.Init();

    internal static SqliteConnection OpenReadOnly(string connectionString)
    {
        var descriptor = new SqliteConnectionStringBuilder(connectionString) { Mode = SqliteOpenMode.ReadOnly };
        var connection = new SqliteConnection(descriptor.ToString());
        try
        {
            connection.Open();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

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
