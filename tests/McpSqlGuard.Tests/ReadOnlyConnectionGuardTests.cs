using McpSqlGuard.Database;
using Xunit;

namespace McpSqlGuard.Tests;

public sealed class ReadOnlyConnectionGuardTests
{
    [Fact]
    public void EnforceReadOnlyConnectionString_OverridesSqliteReadWriteMode()
    {
        string enforced = ReadOnlyConnectionGuard.EnforceReadOnlyConnectionString(
            DatabaseProvider.Sqlite,
            "Data Source=billing.db;Mode=ReadWriteCreate");

        Assert.Contains("Mode=ReadOnly", enforced, StringComparison.OrdinalIgnoreCase);
        Assert.True(ReadOnlyConnectionGuard.ValidateReadOnlyConnectionString(DatabaseProvider.Sqlite, enforced).IsValid);
    }

    [Fact]
    public void EnforceReadOnlyConnectionString_EnforcesSqlServerApplicationIntent()
    {
        string enforced = ReadOnlyConnectionGuard.EnforceReadOnlyConnectionString(
            DatabaseProvider.SqlServer,
            "Server=db.internal;Database=billing;ApplicationIntent=ReadWrite;Trusted_Connection=True");

        Assert.Contains("ApplicationIntent=ReadOnly", enforced, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ReadWrite", enforced, StringComparison.OrdinalIgnoreCase);
        Assert.True(ReadOnlyConnectionGuard.ValidateReadOnlyConnectionString(DatabaseProvider.SqlServer, enforced).IsValid);
    }

    [Fact]
    public void EnforceReadOnlyConnectionString_EnforcesPostgreSqlReadOnlyTransaction()
    {
        string enforced = ReadOnlyConnectionGuard.EnforceReadOnlyConnectionString(
            DatabaseProvider.PostgreSql,
            "Host=pg.internal;Database=billing;Username=reader;Default Transaction Read Only=false");

        Assert.Contains("Default Transaction Read Only=true", enforced, StringComparison.OrdinalIgnoreCase);
        Assert.True(ReadOnlyConnectionGuard.ValidateReadOnlyConnectionString(DatabaseProvider.PostgreSql, enforced).IsValid);
    }

    [Theory]
    [InlineData(DatabaseProvider.Sqlite, "Data Source=billing.db")]
    [InlineData(DatabaseProvider.SqlServer, "Server=localhost;Database=billing")]
    [InlineData(DatabaseProvider.SqlServer, "Server=localhost;Database=billing;ApplicationIntent=ReadWrite")]
    [InlineData(DatabaseProvider.PostgreSql, "Host=localhost;Database=billing")]
    [InlineData(DatabaseProvider.PostgreSql, "Host=localhost;Database=billing;Default Transaction Read Only=false")]
    public void ValidateReadOnlyConnectionString_RejectsMissingOrWritableFlags(
        DatabaseProvider provider,
        string connectionString)
    {
        ConnectionValidationResult result = ReadOnlyConnectionGuard.ValidateReadOnlyConnectionString(provider, connectionString);

        Assert.False(result.IsValid);
        Assert.NotNull(result.Reason);
    }
}
