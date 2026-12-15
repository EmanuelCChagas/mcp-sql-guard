namespace McpSqlGuard.Database;

public enum DatabaseProvider
{
    Sqlite,
    PostgreSql,
    SqlServer
}

public sealed record TableInfo(
    string Schema,
    string Name,
    string Type);

public sealed record ColumnInfo(
    string Name,
    string DataType,
    bool IsNullable,
    string? DefaultValue,
    bool IsPrimaryKey);

public sealed record QueryExecutionResult(
    IReadOnlyList<string> Columns,
    IReadOnlyList<Dictionary<string, object?>> Rows,
    int RowCount,
    bool Truncated);
