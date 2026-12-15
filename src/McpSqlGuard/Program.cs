using System.Text;
using McpSqlGuard.Audit;
using McpSqlGuard.Database;
using McpSqlGuard.Protocol;
using McpSqlGuard.Security;

namespace McpSqlGuard;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        Console.InputEncoding = Encoding.UTF8;
        Console.OutputEncoding = Encoding.UTF8;

        CliOptions? options;
        try
        {
            options = ParseArgs(args);
        }
        catch (ArgumentException ex)
        {
            await Console.Error.WriteLineAsync($"Error: {ex.Message}");
            PrintUsage(Console.Error);
            return 1;
        }

        if (options.ShowHelp)
        {
            PrintUsage(Console.Out);
            return 0;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        DemoDatabase? demoDb = null;
        try
        {
            string connectionString;
            if (options.Demo)
            {
                demoDb = await DemoDatabase.CreateSeededAsync(cts.Token);
                connectionString = demoDb.ConnectionString;
                await Console.Error.WriteLineAsync($"[mcp-sql-guard] Seeded read-only demo SQLite database at {demoDb.FilePath}");
            }
            else if (!string.IsNullOrWhiteSpace(options.ConnectionString))
            {
                connectionString = NormalizeSqliteConnectionString(options.ConnectionString);
            }
            else
            {
                await Console.Error.WriteLineAsync("Error: Provide --demo or --connection <connection-string> (or set MCP_SQL_GUARD_CONNECTION).");
                PrintUsage(Console.Error);
                return 1;
            }

            var adapter = new SqliteDatabaseAdapter(
                connectionString,
                maxRows: options.MaxRows,
                timeoutSeconds: options.TimeoutSeconds);

            using QueryAuditLogger auditLogger = string.IsNullOrWhiteSpace(options.AuditLogPath)
                ? new QueryAuditLogger(Console.Error, leaveOpen: true)
                : QueryAuditLogger.CreateFileLogger(options.AuditLogPath);

            var server = new McpServer(
                database: adapter,
                validator: new SqlReadOnlyValidator(),
                redactor: new PiiRedactor(),
                auditLogger: auditLogger);

            await Console.Error.WriteLineAsync($"[mcp-sql-guard] Listening on stdio (MaxRows={adapter.MaxRows}, Timeout={adapter.DefaultTimeoutSeconds}s)");
            await server.RunAsync(Console.In, Console.Out, cts.Token);
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        finally
        {
            if (demoDb is not null)
            {
                await demoDb.DisposeAsync();
            }
        }
    }

    private static string NormalizeSqliteConnectionString(string raw)
    {
        if (raw.Contains('=', StringComparison.Ordinal))
        {
            return raw;
        }
        return $"Data Source={raw};Mode=ReadOnly";
    }

    private static CliOptions ParseArgs(string[] args)
    {
        bool demo = false;
        bool showHelp = false;
        string? connection = Environment.GetEnvironmentVariable("MCP_SQL_GUARD_CONNECTION");
        string? auditLog = Environment.GetEnvironmentVariable("MCP_SQL_GUARD_AUDIT_LOG");
        int maxRows = SqliteDatabaseAdapter.DefaultMaxRowsValue;
        int timeout = SqliteDatabaseAdapter.DefaultTimeoutSecondsValue;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    showHelp = true;
                    break;
                case "--demo":
                    demo = true;
                    break;
                case "-c":
                case "--connection":
                    connection = RequireNextArg(args, ref i, arg);
                    break;
                case "--max-rows":
                    string rawMax = RequireNextArg(args, ref i, arg);
                    if (!int.TryParse(rawMax, out maxRows) || maxRows <= 0)
                    {
                        throw new ArgumentException($"Invalid --max-rows value '{rawMax}'. Expected positive integer.");
                    }
                    break;
                case "--timeout":
                    string rawTimeout = RequireNextArg(args, ref i, arg);
                    if (!int.TryParse(rawTimeout, out timeout) || timeout <= 0)
                    {
                        throw new ArgumentException($"Invalid --timeout value '{rawTimeout}'. Expected positive integer.");
                    }
                    break;
                case "--audit-log":
                    auditLog = RequireNextArg(args, ref i, arg);
                    break;
                default:
                    throw new ArgumentException($"Unknown argument '{arg}'.");
            }
        }

        return new CliOptions(demo, showHelp, connection, auditLog, maxRows, timeout);
    }

    private static string RequireNextArg(string[] args, ref int index, string flag)
    {
        if (index + 1 >= args.Length)
        {
            throw new ArgumentException($"Flag '{flag}' requires a value.");
        }
        index++;
        return args[index];
    }

    private static void PrintUsage(TextWriter writer)
    {
        writer.WriteLine("""
            mcp-sql-guard — Security-hardened read-only MCP SQL server over stdio (JSON-RPC 2.0)

            Usage:
              McpSqlGuard --demo [--max-rows N] [--timeout SEC] [--audit-log PATH]
              McpSqlGuard --connection <connStrOrPath> [--max-rows N] [--timeout SEC] [--audit-log PATH]

            Options:
              --demo                 Seed a temporary read-only SQLite SaaS billing database for immediate testing.
              -c, --connection       SQLite file path or connection string (or env MCP_SQL_GUARD_CONNECTION).
              --max-rows <N>         Maximum rows returned per query (default: 200).
              --timeout <SEC>        Query execution timeout in seconds (default: 15).
              --audit-log <PATH>     Write JSONL query audit entries to PATH (default: stderr).
              -h, --help             Show this help text.
            """);
    }

    private sealed record CliOptions(
        bool Demo,
        bool ShowHelp,
        string? ConnectionString,
        string? AuditLogPath,
        int MaxRows,
        int TimeoutSeconds);
}
