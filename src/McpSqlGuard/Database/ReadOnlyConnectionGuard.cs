using System.Data.Common;
using Microsoft.Data.Sqlite;

namespace McpSqlGuard.Database;

public sealed record ConnectionValidationResult(bool IsValid, string? Reason = null);

public static class ReadOnlyConnectionGuard
{
    public static string EnforceReadOnlyConnectionString(DatabaseProvider provider, string connectionString)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);

        return provider switch
        {
            DatabaseProvider.Sqlite => EnforceSqliteReadOnly(connectionString),
            DatabaseProvider.SqlServer => EnforceSqlServerReadOnly(connectionString),
            DatabaseProvider.PostgreSql => EnforcePostgreSqlReadOnly(connectionString),
            _ => throw new ArgumentOutOfRangeException(nameof(provider), provider, "Unsupported database provider.")
        };
    }

    public static ConnectionValidationResult ValidateReadOnlyConnectionString(
        DatabaseProvider provider,
        string connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return new ConnectionValidationResult(false, "Connection string must not be empty.");
        }

        try
        {
            return provider switch
            {
                DatabaseProvider.Sqlite => ValidateSqlite(connectionString),
                DatabaseProvider.SqlServer => ValidateSqlServer(connectionString),
                DatabaseProvider.PostgreSql => ValidatePostgreSql(connectionString),
                _ => new ConnectionValidationResult(false, $"Unsupported provider '{provider}'.")
            };
        }
        catch (ArgumentException ex)
        {
            return new ConnectionValidationResult(false, $"Invalid connection string: {ex.Message}");
        }
    }

    private static string EnforceSqliteReadOnly(string connectionString)
    {
        var builder = new SqliteConnectionStringBuilder(connectionString)
        {
            Mode = SqliteOpenMode.ReadOnly
        };
        return builder.ToString();
    }

    private static string EnforceSqlServerReadOnly(string connectionString)
    {
        var builder = new DbConnectionStringBuilder
        {
            ConnectionString = connectionString
        };

        RemoveKeysIgnoreCase(builder, "ApplicationIntent", "Application Intent");
        builder["ApplicationIntent"] = "ReadOnly";
        return builder.ConnectionString;
    }

    private static string EnforcePostgreSqlReadOnly(string connectionString)
    {
        var builder = new DbConnectionStringBuilder
        {
            ConnectionString = connectionString
        };

        RemoveKeysIgnoreCase(builder, "Default Transaction Read Only", "DefaultTransactionReadOnly");
        builder["Default Transaction Read Only"] = "true";
        return builder.ConnectionString;
    }

    private static ConnectionValidationResult ValidateSqlite(string connectionString)
    {
        var builder = new SqliteConnectionStringBuilder(connectionString);
        if (builder.Mode != SqliteOpenMode.ReadOnly)
        {
            return new ConnectionValidationResult(
                false,
                $"SQLite connection must specify Mode=ReadOnly (found Mode={builder.Mode}).");
        }
        return new ConnectionValidationResult(true);
    }

    private static ConnectionValidationResult ValidateSqlServer(string connectionString)
    {
        var builder = new DbConnectionStringBuilder
        {
            ConnectionString = connectionString
        };

        string? intent = FindValueIgnoreCase(builder, "ApplicationIntent", "Application Intent");
        if (!string.Equals(intent, "ReadOnly", StringComparison.OrdinalIgnoreCase))
        {
            return new ConnectionValidationResult(
                false,
                "SQL Server connection must specify ApplicationIntent=ReadOnly.");
        }
        return new ConnectionValidationResult(true);
    }

    private static ConnectionValidationResult ValidatePostgreSql(string connectionString)
    {
        var builder = new DbConnectionStringBuilder
        {
            ConnectionString = connectionString
        };

        string? readOnly = FindValueIgnoreCase(builder, "Default Transaction Read Only", "DefaultTransactionReadOnly");
        if (!string.Equals(readOnly, "true", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(readOnly, "1", StringComparison.OrdinalIgnoreCase))
        {
            return new ConnectionValidationResult(
                false,
                "PostgreSQL connection must specify Default Transaction Read Only=true.");
        }
        return new ConnectionValidationResult(true);
    }

    private static void RemoveKeysIgnoreCase(DbConnectionStringBuilder builder, params string[] keysToRemove)
    {
        var existingKeys = builder.Keys.Cast<string>().ToList();
        foreach (string existing in existingKeys)
        {
            if (keysToRemove.Any(k => string.Equals(existing, k, StringComparison.OrdinalIgnoreCase)))
            {
                builder.Remove(existing);
            }
        }
    }

    private static string? FindValueIgnoreCase(DbConnectionStringBuilder builder, params string[] candidateKeys)
    {
        foreach (string existing in builder.Keys.Cast<string>())
        {
            if (candidateKeys.Any(k => string.Equals(existing, k, StringComparison.OrdinalIgnoreCase)))
            {
                return builder[existing]?.ToString()?.Trim();
            }
        }
        return null;
    }
}
