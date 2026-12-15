using Microsoft.Data.Sqlite;

namespace McpSqlGuard.Database;

public sealed class SqliteDatabaseAdapter : IDatabaseAdapter
{
    public const int DefaultMaxRowsValue = 200;
    public const int DefaultTimeoutSecondsValue = 15;

    private readonly string _connectionString;

    public SqliteDatabaseAdapter(
        string connectionString,
        int maxRows = DefaultMaxRowsValue,
        int timeoutSeconds = DefaultTimeoutSecondsValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        if (maxRows <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxRows), "MaxRows must be greater than zero.");
        }
        if (timeoutSeconds <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(timeoutSeconds), "TimeoutSeconds must be greater than zero.");
        }

        _connectionString = ReadOnlyConnectionGuard.EnforceReadOnlyConnectionString(
            DatabaseProvider.Sqlite,
            connectionString);
        MaxRows = maxRows;
        DefaultTimeoutSeconds = timeoutSeconds;
    }

    public DatabaseProvider Provider => DatabaseProvider.Sqlite;

    public int MaxRows { get; }

    public int DefaultTimeoutSeconds { get; }

    public string ConnectionString => _connectionString;

    public async Task<IReadOnlyList<TableInfo>> ListTablesAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenReadOnlyConnectionAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandTimeout = DefaultTimeoutSeconds;
        command.CommandText = """
            SELECT name, type
            FROM sqlite_master
            WHERE type IN ('table', 'view')
              AND name NOT LIKE 'sqlite_%'
            ORDER BY type, name;
            """;

        var tables = new List<TableInfo>();
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            tables.Add(new TableInfo(
                Schema: "main",
                Name: reader.GetString(0),
                Type: reader.GetString(1)));
        }

        return tables;
    }

    public async Task<IReadOnlyList<ColumnInfo>> DescribeTableAsync(
        string tableName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(tableName))
        {
            throw new ArgumentException("Table name must not be empty.", nameof(tableName));
        }

        await using SqliteConnection connection = await OpenReadOnlyConnectionAsync(cancellationToken);

        // Verify the table exists via a parameterized query before inspecting metadata.
        string? canonicalName;
        await using (SqliteCommand lookupCmd = connection.CreateCommand())
        {
            lookupCmd.CommandTimeout = DefaultTimeoutSeconds;
            lookupCmd.CommandText = """
                SELECT name
                FROM sqlite_master
                WHERE type IN ('table', 'view')
                  AND name NOT LIKE 'sqlite_%'
                  AND name = @tableName
                LIMIT 1;
                """;
            lookupCmd.Parameters.AddWithValue("@tableName", tableName.Trim());
            object? result = await lookupCmd.ExecuteScalarAsync(cancellationToken);
            canonicalName = result as string;
        }

        if (string.IsNullOrEmpty(canonicalName))
        {
            throw new KeyNotFoundException($"Table or view '{tableName}' was not found.");
        }

        string quotedIdentifier = $"\"{canonicalName.Replace("\"", "\"\"")}\"";

        await using SqliteCommand pragmaCmd = connection.CreateCommand();
        pragmaCmd.CommandTimeout = DefaultTimeoutSeconds;
        pragmaCmd.CommandText = $"PRAGMA table_info({quotedIdentifier});";

        var columns = new List<ColumnInfo>();
        await using SqliteDataReader reader = await pragmaCmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            string colName = reader.GetString(1);
            string dataType = reader.IsDBNull(2) ? string.Empty : reader.GetString(2);
            bool notNull = !reader.IsDBNull(3) && reader.GetInt64(3) != 0;
            string? defaultValue = reader.IsDBNull(4) ? null : reader.GetValue(4)?.ToString();
            bool isPrimaryKey = !reader.IsDBNull(5) && reader.GetInt64(5) > 0;

            columns.Add(new ColumnInfo(
                Name: colName,
                DataType: string.IsNullOrWhiteSpace(dataType) ? "ANY" : dataType,
                IsNullable: !notNull,
                DefaultValue: defaultValue,
                IsPrimaryKey: isPrimaryKey));
        }

        return columns;
    }

    public async Task<QueryExecutionResult> ExplainQueryAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);

        string trimmed = sql.TrimStart();
        string explainSql = trimmed.StartsWith("EXPLAIN", StringComparison.OrdinalIgnoreCase)
            ? sql
            : $"EXPLAIN QUERY PLAN {sql}";

        return await ExecuteInternalAsync(explainSql, MaxRows, DefaultTimeoutSeconds, cancellationToken);
    }

    public Task<QueryExecutionResult> ExecuteReadOnlyQueryAsync(
        string sql,
        int? maxRows = null,
        int? timeoutSeconds = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);

        int effectiveMaxRows = maxRows is > 0
            ? Math.Min(maxRows.Value, MaxRows)
            : MaxRows;

        int effectiveTimeout = timeoutSeconds is > 0
            ? Math.Min(timeoutSeconds.Value, DefaultTimeoutSeconds)
            : DefaultTimeoutSeconds;

        return ExecuteInternalAsync(sql, effectiveMaxRows, effectiveTimeout, cancellationToken);
    }

    private async Task<QueryExecutionResult> ExecuteInternalAsync(
        string sql,
        int maxRows,
        int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        CancellationToken ct = timeoutCts.Token;

        await using SqliteConnection connection = await OpenReadOnlyConnectionAsync(ct);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandTimeout = timeoutSeconds;
        command.CommandText = sql;

        await using SqliteDataReader reader = await command.ExecuteReaderAsync(ct);

        int fieldCount = reader.FieldCount;
        var columns = new List<string>(fieldCount);
        var uniqueColumnKeys = new List<string>(fieldCount);
        var seenCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < fieldCount; i++)
        {
            string rawName = reader.GetName(i);
            columns.Add(rawName);

            if (seenCounts.TryGetValue(rawName, out int count))
            {
                count++;
                seenCounts[rawName] = count;
                uniqueColumnKeys.Add($"{rawName}_{count}");
            }
            else
            {
                seenCounts[rawName] = 1;
                uniqueColumnKeys.Add(rawName);
            }
        }

        var rows = new List<Dictionary<string, object?>>();
        bool truncated = false;

        while (await reader.ReadAsync(ct))
        {
            if (rows.Count >= maxRows)
            {
                truncated = true;
                break;
            }

            var row = new Dictionary<string, object?>(fieldCount, StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < fieldCount; i++)
            {
                object? value = reader.IsDBNull(i) ? null : NormalizeValue(reader.GetValue(i));
                row[uniqueColumnKeys[i]] = value;
            }
            rows.Add(row);
        }

        return new QueryExecutionResult(
            Columns: uniqueColumnKeys,
            Rows: rows,
            RowCount: rows.Count,
            Truncated: truncated);
    }

    private async Task<SqliteConnection> OpenReadOnlyConnectionAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(_connectionString);
        try
        {
            await connection.OpenAsync(cancellationToken);
            await using SqliteCommand pragma = connection.CreateCommand();
            pragma.CommandText = "PRAGMA query_only = ON;";
            await pragma.ExecuteNonQueryAsync(cancellationToken);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private static object? NormalizeValue(object value) =>
        value switch
        {
            DBNull => null,
            byte[] bytes => Convert.ToBase64String(bytes),
            _ => value
        };
}
