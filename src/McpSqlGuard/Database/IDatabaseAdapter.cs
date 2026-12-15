namespace McpSqlGuard.Database;

public interface IDatabaseAdapter
{
    DatabaseProvider Provider { get; }

    int MaxRows { get; }

    int DefaultTimeoutSeconds { get; }

    Task<IReadOnlyList<TableInfo>> ListTablesAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ColumnInfo>> DescribeTableAsync(string tableName, CancellationToken cancellationToken = default);

    Task<QueryExecutionResult> ExplainQueryAsync(string sql, CancellationToken cancellationToken = default);

    Task<QueryExecutionResult> ExecuteReadOnlyQueryAsync(
        string sql,
        int? maxRows = null,
        int? timeoutSeconds = null,
        CancellationToken cancellationToken = default);
}
