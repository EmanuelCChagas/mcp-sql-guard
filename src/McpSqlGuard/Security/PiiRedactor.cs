using System.Text.RegularExpressions;

namespace McpSqlGuard.Security;

public sealed record RedactionResult(
    IReadOnlyList<Dictionary<string, object?>> Rows,
    IReadOnlyList<string> RedactedColumns,
    int RedactedFieldCount);

public sealed partial class PiiRedactor
{
    public const string RedactedPlaceholder = "[REDACTED]";

    private static readonly string[] SecretColumnPatterns =
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "ssn",
        "cpf",
        "tax_id",
        "phone"
    ];

    [GeneratedRegex(@"\b([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b", RegexOptions.Compiled, matchTimeoutMilliseconds: 200)]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"\b\d{3}-\d{2}-\d{4}\b", RegexOptions.Compiled, matchTimeoutMilliseconds: 200)]
    private static partial Regex SsnRegex();

    [GeneratedRegex(@"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b", RegexOptions.Compiled, matchTimeoutMilliseconds: 200)]
    private static partial Regex CpfRegex();

    [GeneratedRegex(@"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", RegexOptions.IgnoreCase | RegexOptions.Compiled, matchTimeoutMilliseconds: 200)]
    private static partial Regex BearerTokenRegex();

    public RedactionResult RedactRows(
        IReadOnlyList<string> columns,
        IReadOnlyList<Dictionary<string, object?>> rows)
    {
        if (rows.Count == 0 || columns.Count == 0)
        {
            return new RedactionResult(rows, [], 0);
        }

        var redactedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int redactedFieldCount = 0;

        var sanitizedRows = new List<Dictionary<string, object?>>(rows.Count);

        foreach (Dictionary<string, object?> row in rows)
        {
            var sanitizedRow = new Dictionary<string, object?>(row.Count, StringComparer.OrdinalIgnoreCase);

            foreach (KeyValuePair<string, object?> kvp in row)
            {
                string col = kvp.Key;
                object? val = kvp.Value;

                if (val is null)
                {
                    sanitizedRow[col] = null;
                    continue;
                }

                if (IsSecretColumn(col))
                {
                    sanitizedRow[col] = RedactedPlaceholder;
                    redactedColumns.Add(col);
                    redactedFieldCount++;
                    continue;
                }

                if (IsEmailColumn(col))
                {
                    string? rawStr = val.ToString();
                    if (string.IsNullOrEmpty(rawStr))
                    {
                        sanitizedRow[col] = val;
                    }
                    else
                    {
                        string masked = MaskEmails(rawStr, out bool didMask);
                        sanitizedRow[col] = didMask ? masked : RedactedPlaceholder;
                        redactedColumns.Add(col);
                        redactedFieldCount++;
                    }
                    continue;
                }

                if (val is string textVal && textVal.Length > 0)
                {
                    string scrubbed = ScrubSensitiveText(textVal, out bool changed);
                    sanitizedRow[col] = scrubbed;
                    if (changed)
                    {
                        redactedColumns.Add(col);
                        redactedFieldCount++;
                    }
                }
                else
                {
                    sanitizedRow[col] = val;
                }
            }

            sanitizedRows.Add(sanitizedRow);
        }

        return new RedactionResult(
            sanitizedRows,
            redactedColumns.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToArray(),
            redactedFieldCount);
    }

    public static bool IsSensitiveColumnName(string columnName) =>
        IsSecretColumn(columnName) || IsEmailColumn(columnName);

    public string ScrubValue(string value) => ScrubSensitiveText(value, out _);

    private static bool IsEmailColumn(string columnName) =>
        columnName.Contains("email", StringComparison.OrdinalIgnoreCase);

    private static bool IsSecretColumn(string columnName)
    {
        foreach (string pattern in SecretColumnPatterns)
        {
            if (columnName.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static string ScrubSensitiveText(string input, out bool changed)
    {
        string current = input;
        bool anyChange = false;

        string afterBearer = BearerTokenRegex().Replace(current, RedactedPlaceholder);
        if (!string.Equals(afterBearer, current, StringComparison.Ordinal))
        {
            current = afterBearer;
            anyChange = true;
        }

        string afterSsn = SsnRegex().Replace(current, RedactedPlaceholder);
        if (!string.Equals(afterSsn, current, StringComparison.Ordinal))
        {
            current = afterSsn;
            anyChange = true;
        }

        string afterCpf = CpfRegex().Replace(current, RedactedPlaceholder);
        if (!string.Equals(afterCpf, current, StringComparison.Ordinal))
        {
            current = afterCpf;
            anyChange = true;
        }

        string afterEmail = MaskEmails(current, out bool emailMasked);
        if (emailMasked)
        {
            current = afterEmail;
            anyChange = true;
        }

        changed = anyChange;
        return current;
    }

    private static string MaskEmails(string input, out bool masked)
    {
        bool didMask = false;
        string result = EmailRegex().Replace(input, match =>
        {
            didMask = true;
            string local = match.Groups[1].Value;
            string domain = match.Groups[2].Value;
            char firstChar = local.Length > 0 ? local[0] : '*';
            return $"{firstChar}***@{domain}";
        });
        masked = didMask;
        return result;
    }
}
