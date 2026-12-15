using System.Text.Json;
using McpSqlGuard.Audit;
using Xunit;

namespace McpSqlGuard.Tests;

public sealed class QueryAuditLoggerTests
{
    [Fact]
    public void Log_WritesStructuredJsonlWithSha256AndNeverRawSql()
    {
        using var writer = new StringWriter();
        using var logger = new QueryAuditLogger(writer, leaveOpen: true);

        const string sql = "SELECT id, company_name FROM customers WHERE status = 'active'";
        string expectedHash = QueryAuditLogger.ComputeSha256(sql);

        logger.Log(
            tool: "execute_readonly_query",
            sql: sql,
            durationMs: 4.5678,
            rowCount: 3,
            status: "allowed",
            reason: "ok");

        string output = writer.ToString().Trim();
        Assert.DoesNotContain("customers", output);
        Assert.DoesNotContain("SELECT", output);

        using JsonDocument doc = JsonDocument.Parse(output);
        JsonElement root = doc.RootElement;

        Assert.Equal("execute_readonly_query", root.GetProperty("tool").GetString());
        Assert.Equal(expectedHash, root.GetProperty("query_sha256").GetString());
        Assert.Equal(64, expectedHash.Length);
        Assert.Equal(4.568, root.GetProperty("duration_ms").GetDouble());
        Assert.Equal(3, root.GetProperty("row_count").GetInt32());
        Assert.Equal("allowed", root.GetProperty("status").GetString());
        Assert.Equal("ok", root.GetProperty("reason").GetString());
        Assert.True(DateTimeOffset.TryParse(root.GetProperty("timestamp_utc").GetString(), out DateTimeOffset ts));
        Assert.Equal(TimeSpan.Zero, ts.Offset);
    }

    [Fact]
    public void CreateFileLogger_AppendsJsonlEntriesToDisk()
    {
        string tempLog = Path.Combine(Path.GetTempPath(), $"mcp-sql-guard-audit-{Guid.NewGuid():N}.jsonl");
        try
        {
            using (QueryAuditLogger logger = QueryAuditLogger.CreateFileLogger(tempLog))
            {
                logger.Log("execute_readonly_query", "DROP TABLE customers", 0.12, 0, "blocked", "Forbidden SQL keyword 'DROP'");
            }

            string[] lines = File.ReadAllLines(tempLog);
            Assert.Single(lines);

            using JsonDocument doc = JsonDocument.Parse(lines[0]);
            Assert.Equal("blocked", doc.RootElement.GetProperty("status").GetString());
            Assert.Equal(QueryAuditLogger.ComputeSha256("DROP TABLE customers"), doc.RootElement.GetProperty("query_sha256").GetString());
        }
        finally
        {
            if (File.Exists(tempLog))
            {
                File.Delete(tempLog);
            }
        }
    }
}
