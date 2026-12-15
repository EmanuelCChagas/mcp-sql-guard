using System.Diagnostics;
using System.Text.Json;
using McpSqlGuard.Audit;
using McpSqlGuard.Database;
using McpSqlGuard.Security;

namespace McpSqlGuard.Protocol;

public sealed record McpServerOptions(
    string ServerName = "mcp-sql-guard",
    string ServerVersion = "1.0.0",
    string ProtocolVersion = "2024-11-05");

public sealed class McpServer
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = false
    };

    private static readonly JsonSerializerOptions PrettyOutputOptions = new()
    {
        WriteIndented = true
    };

    private readonly IDatabaseAdapter _database;
    private readonly SqlReadOnlyValidator _validator;
    private readonly PiiRedactor _redactor;
    private readonly QueryAuditLogger _auditLogger;
    private readonly McpServerOptions _options;
    private readonly IReadOnlyList<McpToolDefinition> _tools;

    public McpServer(
        IDatabaseAdapter database,
        SqlReadOnlyValidator validator,
        PiiRedactor redactor,
        QueryAuditLogger auditLogger,
        McpServerOptions? options = null)
    {
        _database = database ?? throw new ArgumentNullException(nameof(database));
        _validator = validator ?? throw new ArgumentNullException(nameof(validator));
        _redactor = redactor ?? throw new ArgumentNullException(nameof(redactor));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _options = options ?? new McpServerOptions();
        _tools = BuildToolDefinitions();
    }

    public async Task RunAsync(TextReader input, TextWriter output, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        while (!cancellationToken.IsCancellationRequested)
        {
            string? line = await input.ReadLineAsync(cancellationToken);
            if (line is null)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            string? responseJson = await ProcessMessageAsync(line, cancellationToken);
            if (responseJson is not null)
            {
                await output.WriteLineAsync(responseJson.AsMemory(), cancellationToken);
                await output.FlushAsync(cancellationToken);
            }
        }
    }

    public async Task<string?> ProcessMessageAsync(string rawJson, CancellationToken cancellationToken = default)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(rawJson);
        }
        catch (JsonException ex)
        {
            return Serialize(JsonRpcResponse.Failure(
                id: null,
                JsonRpcErrorCodes.ParseError,
                $"Invalid JSON payload: {ex.Message}"));
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Serialize(JsonRpcResponse.Failure(
                    id: null,
                    JsonRpcErrorCodes.InvalidRequest,
                    "JSON-RPC request must be a JSON object."));
            }

            bool hasId = root.TryGetProperty("id", out JsonElement idElement);
            JsonElement? requestId = hasId ? idElement.Clone() : null;

            if (!root.TryGetProperty("jsonrpc", out JsonElement jsonRpcElement) ||
                jsonRpcElement.ValueKind != JsonValueKind.String ||
                !string.Equals(jsonRpcElement.GetString(), "2.0", StringComparison.Ordinal))
            {
                return Serialize(JsonRpcResponse.Failure(
                    requestId,
                    JsonRpcErrorCodes.InvalidRequest,
                    "Missing or invalid 'jsonrpc' version; expected '2.0'."));
            }

            if (!root.TryGetProperty("method", out JsonElement methodElement) ||
                methodElement.ValueKind != JsonValueKind.String)
            {
                return Serialize(JsonRpcResponse.Failure(
                    requestId,
                    JsonRpcErrorCodes.InvalidRequest,
                    "Missing or invalid 'method' field."));
            }

            string? method = methodElement.GetString();
            if (string.IsNullOrWhiteSpace(method))
            {
                return Serialize(JsonRpcResponse.Failure(
                    requestId,
                    JsonRpcErrorCodes.InvalidRequest,
                    "Method name must not be empty."));
            }

            JsonElement? paramsElement = root.TryGetProperty("params", out JsonElement p)
                ? p.Clone()
                : null;

            // Notifications (requests without an 'id') must not receive a response.
            bool isNotification = !hasId || idElement.ValueKind == JsonValueKind.Null;

            if (method == "notifications/initialized" || method.StartsWith("notifications/", StringComparison.Ordinal))
            {
                return isNotification ? null : Serialize(JsonRpcResponse.Success(requestId, new { }));
            }

            JsonRpcResponse response = await DispatchMethodAsync(requestId, method, paramsElement, cancellationToken);
            return isNotification ? null : Serialize(response);
        }
    }

    private async Task<JsonRpcResponse> DispatchMethodAsync(
        JsonElement? id,
        string method,
        JsonElement? parameters,
        CancellationToken cancellationToken)
    {
        try
        {
            return method switch
            {
                "initialize" => HandleInitialize(id),
                "ping" => JsonRpcResponse.Success(id, new { }),
                "tools/list" => JsonRpcResponse.Success(id, new McpToolsListResult(_tools)),
                "tools/call" => await HandleToolsCallAsync(id, parameters, cancellationToken),
                _ => JsonRpcResponse.Failure(id, JsonRpcErrorCodes.MethodNotFound, $"Method '{method}' not found.")
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return JsonRpcResponse.Failure(id, JsonRpcErrorCodes.InternalError, $"Internal server error: {ex.Message}");
        }
    }

    private JsonRpcResponse HandleInitialize(JsonElement? id)
    {
        var result = new McpInitializeResult(
            ProtocolVersion: _options.ProtocolVersion,
            Capabilities: new McpServerCapabilities(new McpToolsCapability(ListChanged: false)),
            ServerInfo: new McpServerInfo(_options.ServerName, _options.ServerVersion),
            Instructions: "Read-only SQL MCP gateway. Only SELECT, WITH ... SELECT, EXPLAIN, and VALUES queries are allowed. Sensitive PII fields are automatically redacted.");

        return JsonRpcResponse.Success(id, result);
    }

    private async Task<JsonRpcResponse> HandleToolsCallAsync(
        JsonElement? id,
        JsonElement? parameters,
        CancellationToken cancellationToken)
    {
        if (parameters is null || parameters.Value.ValueKind != JsonValueKind.Object)
        {
            return JsonRpcResponse.Failure(id, JsonRpcErrorCodes.InvalidParams, "Missing 'params' object for tools/call.");
        }

        if (!parameters.Value.TryGetProperty("name", out JsonElement nameElement) ||
            nameElement.ValueKind != JsonValueKind.String)
        {
            return JsonRpcResponse.Failure(id, JsonRpcErrorCodes.InvalidParams, "Missing required string parameter 'name'.");
        }

        string toolName = nameElement.GetString() ?? string.Empty;
        JsonElement args = parameters.Value.TryGetProperty("arguments", out JsonElement argsElement) &&
                            argsElement.ValueKind == JsonValueKind.Object
            ? argsElement
            : EmptyObjectElement();

        McpToolCallResult? toolResult = toolName switch
        {
            "list_tables" => await ExecuteListTablesAsync(cancellationToken),
            "describe_table" => await ExecuteDescribeTableAsync(args, cancellationToken),
            "explain_query" => await ExecuteExplainQueryAsync(args, cancellationToken),
            "execute_readonly_query" => await ExecuteReadOnlyQueryToolAsync(args, cancellationToken),
            _ => null
        };

        if (toolResult is null)
        {
            return JsonRpcResponse.Failure(id, JsonRpcErrorCodes.InvalidParams, $"Unknown tool '{toolName}'.");
        }

        return JsonRpcResponse.Success(id, toolResult);
    }

    private async Task<McpToolCallResult> ExecuteListTablesAsync(CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            IReadOnlyList<TableInfo> tables = await _database.ListTablesAsync(cancellationToken);
            sw.Stop();

            _auditLogger.Log(
                tool: "list_tables",
                sql: null,
                durationMs: sw.Elapsed.TotalMilliseconds,
                rowCount: tables.Count,
                status: "allowed",
                reason: "ok");

            string json = JsonSerializer.Serialize(new
            {
                provider = _database.Provider.ToString(),
                count = tables.Count,
                tables
            }, PrettyOutputOptions);

            return TextResult(json);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            _auditLogger.Log("list_tables", null, sw.Elapsed.TotalMilliseconds, 0, "error", ex.Message);
            return ErrorResult($"Failed to list tables: {ex.Message}");
        }
    }

    private async Task<McpToolCallResult> ExecuteDescribeTableAsync(
        JsonElement args,
        CancellationToken cancellationToken)
    {
        if (!TryGetStringArg(args, "table_name", out string? tableName) || string.IsNullOrWhiteSpace(tableName))
        {
            _auditLogger.Log("describe_table", null, 0, 0, "blocked", "Missing required argument 'table_name'.");
            return ErrorResult("Missing required argument 'table_name'.");
        }

        var sw = Stopwatch.StartNew();
        try
        {
            IReadOnlyList<ColumnInfo> columns = await _database.DescribeTableAsync(tableName, cancellationToken);
            sw.Stop();

            _auditLogger.Log(
                tool: "describe_table",
                sql: tableName,
                durationMs: sw.Elapsed.TotalMilliseconds,
                rowCount: columns.Count,
                status: "allowed",
                reason: "ok");

            string json = JsonSerializer.Serialize(new
            {
                table = tableName,
                columnCount = columns.Count,
                columns
            }, PrettyOutputOptions);

            return TextResult(json);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            _auditLogger.Log("describe_table", tableName, sw.Elapsed.TotalMilliseconds, 0, "error", ex.Message);
            return ErrorResult($"Failed to describe table '{tableName}': {ex.Message}");
        }
    }

    private async Task<McpToolCallResult> ExecuteExplainQueryAsync(
        JsonElement args,
        CancellationToken cancellationToken)
    {
        if (!TryGetStringArg(args, "sql", out string? sql) || string.IsNullOrWhiteSpace(sql))
        {
            _auditLogger.Log("explain_query", sql, 0, 0, "blocked", "Missing required argument 'sql'.");
            return ErrorResult("Missing required argument 'sql'.");
        }

        var sw = Stopwatch.StartNew();
        SqlValidationResult validation = _validator.Validate(sql);
        if (!validation.IsAllowed)
        {
            sw.Stop();
            _auditLogger.Log(
                tool: "explain_query",
                sql: sql,
                durationMs: sw.Elapsed.TotalMilliseconds,
                rowCount: 0,
                status: "blocked",
                reason: validation.Reason);

            return ErrorResult($"Blocked by SQL read-only guard: {validation.Reason}");
        }

        try
        {
            QueryExecutionResult result = await _database.ExplainQueryAsync(sql, cancellationToken);
            sw.Stop();

            _auditLogger.Log(
                tool: "explain_query",
                sql: sql,
                durationMs: sw.Elapsed.TotalMilliseconds,
                rowCount: result.RowCount,
                status: "allowed",
                reason: "ok");

            string json = JsonSerializer.Serialize(new
            {
                columns = result.Columns,
                rows = result.Rows,
                rowCount = result.RowCount
            }, PrettyOutputOptions);

            return TextResult(json);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            _auditLogger.Log("explain_query", sql, sw.Elapsed.TotalMilliseconds, 0, "error", ex.Message);
            return ErrorResult($"Failed to explain query: {ex.Message}");
        }
    }

    private async Task<McpToolCallResult> ExecuteReadOnlyQueryToolAsync(
        JsonElement args,
        CancellationToken cancellationToken)
    {
        if (!TryGetStringArg(args, "sql", out string? sql) || string.IsNullOrWhiteSpace(sql))
        {
            _auditLogger.Log("execute_readonly_query", sql, 0, 0, "blocked", "Missing required argument 'sql'.");
            return ErrorResult("Missing required argument 'sql'.");
        }

        int? requestedMaxRows = TryGetIntArg(args, "max_rows");

        var sw = Stopwatch.StartNew();
        SqlValidationResult validation = _validator.Validate(sql);
        if (!validation.IsAllowed)
        {
            sw.Stop();
            _auditLogger.Log(
                tool: "execute_readonly_query",
                sql: sql,
                durationMs: sw.Elapsed.TotalMilliseconds,
                rowCount: 0,
                status: "blocked",
                reason: validation.Reason);

            return ErrorResult($"Blocked by SQL read-only guard: {validation.Reason}");
        }

        try
        {
            QueryExecutionResult result = await _database.ExecuteReadOnlyQueryAsync(
                sql,
                maxRows: requestedMaxRows,
                cancellationToken: cancellationToken);

            RedactionResult redacted = _redactor.RedactRows(result.Columns, result.Rows);
            sw.Stop();

            _auditLogger.Log(
                tool: "execute_readonly_query",
                sql: sql,
                durationMs: sw.Elapsed.TotalMilliseconds,
                rowCount: result.RowCount,
                status: "allowed",
                reason: result.Truncated ? "ok_truncated" : "ok");

            string json = JsonSerializer.Serialize(new
            {
                statementType = validation.StatementType,
                columns = result.Columns,
                rows = redacted.Rows,
                rowCount = result.RowCount,
                truncated = result.Truncated,
                maxRowsLimit = _database.MaxRows,
                redactedColumns = redacted.RedactedColumns,
                redactedFieldCount = redacted.RedactedFieldCount
            }, PrettyOutputOptions);

            return TextResult(json);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            _auditLogger.Log("execute_readonly_query", sql, sw.Elapsed.TotalMilliseconds, 0, "error", ex.Message);
            return ErrorResult($"Query execution failed: {ex.Message}");
        }
    }

    private static McpToolCallResult TextResult(string text) =>
        new([new McpContentItem("text", text)], IsError: false);

    private static McpToolCallResult ErrorResult(string message) =>
        new([new McpContentItem("text", message)], IsError: true);

    private static bool TryGetStringArg(JsonElement args, string key, out string? value)
    {
        if (args.TryGetProperty(key, out JsonElement prop) && prop.ValueKind == JsonValueKind.String)
        {
            value = prop.GetString();
            return true;
        }
        value = null;
        return false;
    }

    private static int? TryGetIntArg(JsonElement args, string key)
    {
        if (args.TryGetProperty(key, out JsonElement prop) &&
            prop.ValueKind == JsonValueKind.Number &&
            prop.TryGetInt32(out int val))
        {
            return val;
        }
        return null;
    }

    private static JsonElement EmptyObjectElement()
    {
        using JsonDocument doc = JsonDocument.Parse("{}");
        return doc.RootElement.Clone();
    }

    private static string Serialize(JsonRpcResponse response) =>
        JsonSerializer.Serialize(response, SerializerOptions);

    private static IReadOnlyList<McpToolDefinition> BuildToolDefinitions() =>
    [
        new McpToolDefinition(
            Name: "list_tables",
            Description: "Lists all user tables and views available in the configured read-only database.",
            InputSchema: ParseSchema("""
            {
              "type": "object",
              "properties": {},
              "additionalProperties": false
            }
            """)),
        new McpToolDefinition(
            Name: "describe_table",
            Description: "Returns column names, data types, nullability, defaults, and primary key metadata for a given table or view.",
            InputSchema: ParseSchema("""
            {
              "type": "object",
              "properties": {
                "table_name": {
                  "type": "string",
                  "description": "Exact name of the table or view to inspect."
                }
              },
              "required": ["table_name"],
              "additionalProperties": false
            }
            """)),
        new McpToolDefinition(
            Name: "explain_query",
            Description: "Validates a read-only SQL query and returns its execution plan without modifying data.",
            InputSchema: ParseSchema("""
            {
              "type": "object",
              "properties": {
                "sql": {
                  "type": "string",
                  "description": "Read-only SQL query (SELECT, WITH ... SELECT, or VALUES) to explain."
                }
              },
              "required": ["sql"],
              "additionalProperties": false
            }
            """)),
        new McpToolDefinition(
            Name: "execute_readonly_query",
            Description: "Executes a validated read-only SQL query (SELECT, WITH ... SELECT, EXPLAIN, VALUES) with row limits, timeouts, PII redaction, and SHA-256 audit logging.",
            InputSchema: ParseSchema("""
            {
              "type": "object",
              "properties": {
                "sql": {
                  "type": "string",
                  "description": "Read-only SQL statement to execute."
                },
                "max_rows": {
                  "type": "integer",
                  "minimum": 1,
                  "description": "Optional per-query row limit (capped by server MaxRows)."
                }
              },
              "required": ["sql"],
              "additionalProperties": false
            }
            """))
    ];

    private static JsonElement ParseSchema(string json)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }
}
