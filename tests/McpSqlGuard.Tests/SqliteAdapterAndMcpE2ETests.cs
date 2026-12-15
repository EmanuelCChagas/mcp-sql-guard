using System.Text.Json;
using McpSqlGuard.Audit;
using McpSqlGuard.Database;
using McpSqlGuard.Protocol;
using McpSqlGuard.Security;
using Microsoft.Data.Sqlite;
using Xunit;

namespace McpSqlGuard.Tests;

public sealed class SqliteAdapterAndMcpE2ETests
{
    [Fact]
    public async Task SqliteDatabaseAdapter_EnforcesReadOnlyAndRowCapTruncation()
    {
        await using DemoDatabase demo = await DemoDatabase.CreateSeededAsync();

        var adapter = new SqliteDatabaseAdapter(demo.ConnectionString, maxRows: 2, timeoutSeconds: 10);

        // 1. Verify row cap truncation on 4-row customers table
        QueryExecutionResult capped = await adapter.ExecuteReadOnlyQueryAsync(
            "SELECT id, company_name FROM customers ORDER BY id");

        Assert.Equal(2, capped.RowCount);
        Assert.True(capped.Truncated);
        Assert.Equal(1L, capped.Rows[0]["id"]);
        Assert.Equal(2L, capped.Rows[1]["id"]);

        // 2. Verify caller cannot raise limit above server MaxRows
        QueryExecutionResult requestedHigher = await adapter.ExecuteReadOnlyQueryAsync(
            "SELECT id FROM customers ORDER BY id",
            maxRows: 500);

        Assert.Equal(2, requestedHigher.RowCount);
        Assert.True(requestedHigher.Truncated);

        // 3. Verify SQLite itself rejects writes on the enforced connection string
        await using var rawConn = new SqliteConnection(adapter.ConnectionString);
        await rawConn.OpenAsync();
        await using SqliteCommand writeCmd = rawConn.CreateCommand();
        writeCmd.CommandText = "DELETE FROM customers";

        SqliteException ex = await Assert.ThrowsAsync<SqliteException>(() => writeCmd.ExecuteNonQueryAsync());
        Assert.Contains("readonly", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task McpServer_FullJsonRpcLifecycle_AgainstSeededSqliteDatabase()
    {
        await using DemoDatabase demo = await DemoDatabase.CreateSeededAsync();
        var adapter = new SqliteDatabaseAdapter(demo.ConnectionString, maxRows: 50, timeoutSeconds: 10);
        using var auditWriter = new StringWriter();
        using var auditLogger = new QueryAuditLogger(auditWriter, leaveOpen: true);

        var server = new McpServer(
            database: adapter,
            validator: new SqlReadOnlyValidator(),
            redactor: new PiiRedactor(),
            auditLogger: auditLogger);

        // 1. initialize
        string? initRaw = await server.ProcessMessageAsync("""
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}
            """);
        Assert.NotNull(initRaw);
        using (JsonDocument initDoc = JsonDocument.Parse(initRaw))
        {
            JsonElement res = initDoc.RootElement.GetProperty("result");
            Assert.Equal("2024-11-05", res.GetProperty("protocolVersion").GetString());
            Assert.Equal("mcp-sql-guard", res.GetProperty("serverInfo").GetProperty("name").GetString());
        }

        // 2. notifications/initialized (must return null)
        string? notifRaw = await server.ProcessMessageAsync("""
            {"jsonrpc":"2.0","method":"notifications/initialized"}
            """);
        Assert.Null(notifRaw);

        // 3. ping
        string? pingRaw = await server.ProcessMessageAsync("""
            {"jsonrpc":"2.0","id":2,"method":"ping"}
            """);
        Assert.NotNull(pingRaw);
        using (JsonDocument pingDoc = JsonDocument.Parse(pingRaw))
        {
            Assert.True(pingDoc.RootElement.TryGetProperty("result", out _));
        }

        // 4. tools/list
        string? listToolsRaw = await server.ProcessMessageAsync("""
            {"jsonrpc":"2.0","id":3,"method":"tools/list"}
            """);
        Assert.NotNull(listToolsRaw);
        using (JsonDocument toolsDoc = JsonDocument.Parse(listToolsRaw))
        {
            string[] toolNames = toolsDoc.RootElement
                .GetProperty("result")
                .GetProperty("tools")
                .EnumerateArray()
                .Select(t => t.GetProperty("name").GetString()!)
                .ToArray();

            Assert.Equal(["list_tables", "describe_table", "explain_query", "execute_readonly_query"], toolNames);
        }

        // 5. tools/call -> list_tables
        string? tablesRaw = await server.ProcessMessageAsync("""
            {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_tables","arguments":{}}}
            """);
        Assert.NotNull(tablesRaw);
        using (JsonDocument tablesDoc = JsonDocument.Parse(tablesRaw))
        {
            JsonElement result = tablesDoc.RootElement.GetProperty("result");
            Assert.False(result.GetProperty("isError").GetBoolean());
            string payloadText = result.GetProperty("content")[0].GetProperty("text").GetString()!;
            Assert.Contains("customers", payloadText);
            Assert.Contains("invoices", payloadText);
            Assert.Contains("active_customer_mrr", payloadText);
        }

        // 6. tools/call -> describe_table
        string? describeRaw = await server.ProcessMessageAsync("""
            {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"describe_table","arguments":{"table_name":"customers"}}}
            """);
        Assert.NotNull(describeRaw);
        using (JsonDocument descDoc = JsonDocument.Parse(describeRaw))
        {
            JsonElement result = descDoc.RootElement.GetProperty("result");
            Assert.False(result.GetProperty("isError").GetBoolean());
            string payloadText = result.GetProperty("content")[0].GetProperty("text").GetString()!;
            Assert.Contains("company_name", payloadText);
            Assert.Contains("tax_id", payloadText);
        }

        // 7. tools/call -> explain_query
        string? explainRaw = await server.ProcessMessageAsync("""
            {"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"explain_query","arguments":{"sql":"SELECT id, company_name FROM customers WHERE status = 'active'"}}}
            """);
        Assert.NotNull(explainRaw);
        using (JsonDocument explainDoc = JsonDocument.Parse(explainRaw))
        {
            Assert.False(explainDoc.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
        }

        // 8. tools/call -> execute_readonly_query (with PII redaction)
        const string selectSql = "SELECT c.id, c.company_name, c.email, c.phone, c.tax_id, i.notes FROM customers c JOIN invoices i ON i.customer_id = c.id ORDER BY c.id";
        string? queryRaw = await server.ProcessMessageAsync(JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 7,
            method = "tools/call",
            @params = new
            {
                name = "execute_readonly_query",
                arguments = new { sql = selectSql }
            }
        }));
        Assert.NotNull(queryRaw);
        using (JsonDocument queryDoc = JsonDocument.Parse(queryRaw))
        {
            JsonElement result = queryDoc.RootElement.GetProperty("result");
            Assert.False(result.GetProperty("isError").GetBoolean());

            string payloadText = result.GetProperty("content")[0].GetProperty("text").GetString()!;
            using JsonDocument payload = JsonDocument.Parse(payloadText);

            Assert.Equal(4, payload.RootElement.GetProperty("rowCount").GetInt32());
            JsonElement firstRow = payload.RootElement.GetProperty("rows")[0];
            Assert.Equal("a***@acmecloud.example", firstRow.GetProperty("email").GetString());
            Assert.Equal("[REDACTED]", firstRow.GetProperty("phone").GetString());
            Assert.Equal("[REDACTED]", firstRow.GetProperty("tax_id").GetString());

            // Row 2 has embedded Bearer token in notes
            string secondNotes = payload.RootElement.GetProperty("rows")[1].GetProperty("notes").GetString()!;
            Assert.DoesNotContain("tok_live_abc123xyz", secondNotes);
            Assert.Contains("[REDACTED]", secondNotes);
        }

        // 9. tools/call -> blocked writable CTE
        const string blockedSql = "WITH d AS (DELETE FROM customers RETURNING *) SELECT * FROM d";
        string? blockedRaw = await server.ProcessMessageAsync(JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 8,
            method = "tools/call",
            @params = new
            {
                name = "execute_readonly_query",
                arguments = new { sql = blockedSql }
            }
        }));
        Assert.NotNull(blockedRaw);
        using (JsonDocument blockedDoc = JsonDocument.Parse(blockedRaw))
        {
            JsonElement result = blockedDoc.RootElement.GetProperty("result");
            Assert.True(result.GetProperty("isError").GetBoolean());
            Assert.Contains("Blocked by SQL read-only guard", result.GetProperty("content")[0].GetProperty("text").GetString());
        }

        // 10. Verify audit log contains SHA-256 hashes for allowed and blocked queries
        string[] auditLines = auditWriter.ToString()
            .Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal(5, auditLines.Length);
        string expectedSelectHash = QueryAuditLogger.ComputeSha256(selectSql);
        string expectedBlockedHash = QueryAuditLogger.ComputeSha256(blockedSql);

        Assert.Contains(auditLines, l => l.Contains(expectedSelectHash) && l.Contains("\"status\":\"allowed\""));
        Assert.Contains(auditLines, l => l.Contains(expectedBlockedHash) && l.Contains("\"status\":\"blocked\""));
    }

    [Fact]
    public async Task McpServer_RunAsync_StreamsStdioLoopAndHandlesProtocolErrors()
    {
        await using DemoDatabase demo = await DemoDatabase.CreateSeededAsync();
        var adapter = new SqliteDatabaseAdapter(demo.ConnectionString);
        using var auditWriter = new StringWriter();
        using var auditLogger = new QueryAuditLogger(auditWriter, leaveOpen: true);

        var server = new McpServer(adapter, new SqlReadOnlyValidator(), new PiiRedactor(), auditLogger);

        string inputLines = string.Join('\n',
        [
            "{not valid json",
            """{"jsonrpc":"2.0","id":"req-1","method":"unknown/method"}""",
            """{"jsonrpc":"2.0","id":"req-2","method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}""",
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            """{"jsonrpc":"2.0","id":"req-3","method":"ping"}"""
        ]) + "\n";

        using var input = new StringReader(inputLines);
        using var output = new StringWriter();

        await server.RunAsync(input, output);

        string[] responses = output.ToString()
            .Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);

        // 4 responses (notification emits nothing)
        Assert.Equal(4, responses.Length);

        using JsonDocument d0 = JsonDocument.Parse(responses[0]);
        Assert.Equal(JsonRpcErrorCodes.ParseError, d0.RootElement.GetProperty("error").GetProperty("code").GetInt32());

        using JsonDocument d1 = JsonDocument.Parse(responses[1]);
        Assert.Equal("req-1", d1.RootElement.GetProperty("id").GetString());
        Assert.Equal(JsonRpcErrorCodes.MethodNotFound, d1.RootElement.GetProperty("error").GetProperty("code").GetInt32());

        using JsonDocument d2 = JsonDocument.Parse(responses[2]);
        Assert.Equal("req-2", d2.RootElement.GetProperty("id").GetString());
        Assert.Equal(JsonRpcErrorCodes.InvalidParams, d2.RootElement.GetProperty("error").GetProperty("code").GetInt32());

        using JsonDocument d3 = JsonDocument.Parse(responses[3]);
        Assert.Equal("req-3", d3.RootElement.GetProperty("id").GetString());
        Assert.True(d3.RootElement.TryGetProperty("result", out _));
    }
}
