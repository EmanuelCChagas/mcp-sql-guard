using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace McpSqlGuard.Audit;

public sealed record QueryAuditEntry(
    [property: JsonPropertyName("timestamp_utc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("tool")] string Tool,
    [property: JsonPropertyName("query_sha256")] string QuerySha256,
    [property: JsonPropertyName("duration_ms")] double DurationMs,
    [property: JsonPropertyName("row_count")] int RowCount,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("reason")] string? Reason);

public sealed class QueryAuditLogger : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    private readonly TextWriter _writer;
    private readonly bool _ownsWriter;
    private readonly object _syncLock = new();
    private bool _disposed;

    public QueryAuditLogger(TextWriter writer, bool leaveOpen = true)
    {
        _writer = writer ?? throw new ArgumentNullException(nameof(writer));
        _ownsWriter = !leaveOpen;
    }

    public static QueryAuditLogger CreateFileLogger(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        string? directory = Path.GetDirectoryName(Path.GetFullPath(filePath));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var stream = new FileStream(filePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
        {
            AutoFlush = true
        };
        return new QueryAuditLogger(writer, leaveOpen: false);
    }

    public static string ComputeSha256(string? sql)
    {
        if (string.IsNullOrEmpty(sql))
        {
            return string.Empty;
        }

        byte[] bytes = Encoding.UTF8.GetBytes(sql);
        byte[] hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public void Log(
        string tool,
        string? sql,
        double durationMs,
        int rowCount,
        string status,
        string? reason = null)
    {
        var entry = new QueryAuditEntry(
            TimestampUtc: DateTimeOffset.UtcNow,
            Tool: tool,
            QuerySha256: ComputeSha256(sql),
            DurationMs: Math.Round(durationMs, 3),
            RowCount: rowCount,
            Status: status,
            Reason: reason);

        WriteEntry(entry);
    }

    public void WriteEntry(QueryAuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        string jsonLine = JsonSerializer.Serialize(entry, JsonOptions);

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _writer.WriteLine(jsonLine);
            _writer.Flush();
        }
    }

    public void Dispose()
    {
        lock (_syncLock)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            if (_ownsWriter)
            {
                _writer.Dispose();
            }
        }
    }
}
