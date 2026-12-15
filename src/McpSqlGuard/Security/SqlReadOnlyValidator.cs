using System.Text;

namespace McpSqlGuard.Security;

public sealed record SqlValidationResult(
    bool IsAllowed,
    string StatementType,
    string? Reason = null)
{
    public static SqlValidationResult Allow(string statementType) =>
        new(true, statementType, null);

    public static SqlValidationResult Block(string reason, string statementType = "UNKNOWN") =>
        new(false, statementType, reason);
}

public sealed class SqlReadOnlyValidator
{
    private static readonly HashSet<string> ForbiddenKeywords = new(StringComparer.Ordinal)
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "REPLACE",
        "MERGE",
        "GRANT",
        "REVOKE",
        "EXEC",
        "EXECUTE",
        "CALL",
        "COPY",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "VACUUM",
        "INTO",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "RELEASE",
        "REINDEX"
    };

    private enum TokenKind
    {
        Word,
        QuotedIdentifier,
        StringLiteral,
        Number,
        OpenParen,
        CloseParen,
        Comma,
        Semicolon,
        Symbol
    }

    private readonly record struct Token(TokenKind Kind, string Value);

    public SqlValidationResult Validate(string? sql)
    {
        if (string.IsNullOrWhiteSpace(sql))
        {
            return SqlValidationResult.Block("SQL query must not be empty.");
        }

        if (!TryTokenize(sql, out List<Token> rawTokens, out string? lexError))
        {
            return SqlValidationResult.Block(lexError ?? "Failed to tokenize SQL query.");
        }

        // Strip string literals from keyword analysis while preserving token positions
        // for structural validation (e.g., VALUES ('a', 'b'), AS aliases, semicolons).
        if (rawTokens.Count == 0)
        {
            return SqlValidationResult.Block("SQL query contains no executable statements.");
        }

        // Reject multiple statements: any semicolon followed by another token.
        for (int i = 0; i < rawTokens.Count; i++)
        {
            if (rawTokens[i].Kind == TokenKind.Semicolon && i < rawTokens.Count - 1)
            {
                return SqlValidationResult.Block("Multiple SQL statements are not allowed.");
            }
        }

        // Allow a single trailing semicolon.
        if (rawTokens[^1].Kind == TokenKind.Semicolon)
        {
            rawTokens.RemoveAt(rawTokens.Count - 1);
        }

        if (rawTokens.Count == 0)
        {
            return SqlValidationResult.Block("SQL query contains no executable statements.");
        }

        // Verify balanced parentheses.
        int parenDepth = 0;
        foreach (Token token in rawTokens)
        {
            if (token.Kind == TokenKind.OpenParen)
            {
                parenDepth++;
            }
            else if (token.Kind == TokenKind.CloseParen)
            {
                parenDepth--;
                if (parenDepth < 0)
                {
                    return SqlValidationResult.Block("Unbalanced closing parenthesis in SQL query.");
                }
            }
        }

        if (parenDepth != 0)
        {
            return SqlValidationResult.Block("Unbalanced opening parenthesis in SQL query.");
        }

        // Validate top-level statement type first so alias exception only applies inside read-only statements.
        SqlValidationResult structureResult = ValidateStatementStructure(rawTokens, 0, rawTokens.Count, allowExplain: true);
        if (!structureResult.IsAllowed)
        {
            return structureResult;
        }

        // Scan all tokens for forbidden keywords (comments and string literals are already isolated).
        for (int i = 0; i < rawTokens.Count; i++)
        {
            Token token = rawTokens[i];
            if (token.Kind != TokenKind.Word)
            {
                continue;
            }

            if (!ForbiddenKeywords.Contains(token.Value))
            {
                continue;
            }

            // Allow SQL's built-in REPLACE(text, old, new) string function inside read-only queries,
            // while still blocking REPLACE INTO (which is never followed by '(').
            if (token.Value == "REPLACE" &&
                i + 1 < rawTokens.Count &&
                rawTokens[i + 1].Kind == TokenKind.OpenParen)
            {
                continue;
            }

            // Allow explicit column/table aliases like `SELECT id AS delete FROM t`
            // (where AS is immediately followed by an unquoted word, NOT '(' as in CTEs).
            if (i > 0 &&
                rawTokens[i - 1].Kind == TokenKind.Word &&
                rawTokens[i - 1].Value == "AS" &&
                (i + 1 >= rawTokens.Count || rawTokens[i + 1].Kind != TokenKind.OpenParen))
            {
                continue;
            }

            return SqlValidationResult.Block(
                $"Forbidden SQL keyword '{token.Value}' is not permitted in read-only mode.",
                structureResult.StatementType);
        }

        return structureResult;
    }

    private static SqlValidationResult ValidateStatementStructure(
        List<Token> tokens,
        int start,
        int end,
        bool allowExplain)
    {
        if (start >= end)
        {
            return SqlValidationResult.Block("Empty SQL statement.");
        }

        // Unwrap outer parentheses for compound queries like `(SELECT 1) UNION (SELECT 2)`.
        if (tokens[start].Kind == TokenKind.OpenParen)
        {
            int matchingClose = FindMatchingCloseParen(tokens, start, end);
            if (matchingClose < 0)
            {
                return SqlValidationResult.Block("Unbalanced parentheses in SQL query.");
            }

            return ValidateStatementStructure(tokens, start + 1, matchingClose, allowExplain: false);
        }

        if (tokens[start].Kind != TokenKind.Word)
        {
            return SqlValidationResult.Block($"SQL statement must start with SELECT, WITH, EXPLAIN, or VALUES.");
        }

        string firstKeyword = tokens[start].Value;

        return firstKeyword switch
        {
            "SELECT" => SqlValidationResult.Allow("SELECT"),
            "VALUES" => SqlValidationResult.Allow("VALUES"),
            "EXPLAIN" when allowExplain => ValidateExplain(tokens, start, end),
            "WITH" => ValidateWithCte(tokens, start, end),
            _ => SqlValidationResult.Block(
                $"Statement type '{firstKeyword}' is not allowed. Only SELECT, WITH ... SELECT, EXPLAIN, and VALUES are permitted.",
                firstKeyword)
        };
    }

    private static SqlValidationResult ValidateExplain(List<Token> tokens, int start, int end)
    {
        int index = start + 1;
        if (index >= end)
        {
            return SqlValidationResult.Block("EXPLAIN must be followed by a read-only query.", "EXPLAIN");
        }

        // Support SQLite `EXPLAIN QUERY PLAN <query>`
        if (tokens[index].Kind == TokenKind.Word &&
            tokens[index].Value == "QUERY" &&
            index + 1 < end &&
            tokens[index + 1].Kind == TokenKind.Word &&
            tokens[index + 1].Value == "PLAN")
        {
            index += 2;
        }

        if (index >= end)
        {
            return SqlValidationResult.Block("EXPLAIN must be followed by a read-only query.", "EXPLAIN");
        }

        SqlValidationResult innerResult = ValidateStatementStructure(tokens, index, end, allowExplain: false);
        if (!innerResult.IsAllowed)
        {
            return SqlValidationResult.Block(
                innerResult.Reason ?? "EXPLAIN target must be a read-only query.",
                "EXPLAIN");
        }

        return SqlValidationResult.Allow("EXPLAIN");
    }

    private static SqlValidationResult ValidateWithCte(List<Token> tokens, int start, int end)
    {
        int index = start + 1;

        if (index < end && tokens[index].Kind == TokenKind.Word && tokens[index].Value == "RECURSIVE")
        {
            index++;
        }

        while (index < end)
        {
            // Expect CTE name
            if (tokens[index].Kind is not (TokenKind.Word or TokenKind.QuotedIdentifier))
            {
                return SqlValidationResult.Block("Invalid CTE syntax: expected CTE name after WITH.", "WITH");
            }
            index++;

            // Optional column list: cte_name(col1, col2)
            if (index < end && tokens[index].Kind == TokenKind.OpenParen)
            {
                int closeCols = FindMatchingCloseParen(tokens, index, end);
                if (closeCols < 0)
                {
                    return SqlValidationResult.Block("Invalid CTE column list.", "WITH");
                }
                index = closeCols + 1;
            }

            // Expect AS
            if (index >= end || tokens[index].Kind != TokenKind.Word || tokens[index].Value != "AS")
            {
                return SqlValidationResult.Block("Invalid CTE syntax: expected AS.", "WITH");
            }
            index++;

            // Optional MATERIALIZED / NOT MATERIALIZED
            if (index < end && tokens[index].Kind == TokenKind.Word && tokens[index].Value == "NOT")
            {
                index++;
            }
            if (index < end && tokens[index].Kind == TokenKind.Word && tokens[index].Value == "MATERIALIZED")
            {
                index++;
            }

            // Expect ( <cte_query> )
            if (index >= end || tokens[index].Kind != TokenKind.OpenParen)
            {
                return SqlValidationResult.Block("Invalid CTE syntax: expected '(' after AS.", "WITH");
            }

            int closeCteBody = FindMatchingCloseParen(tokens, index, end);
            if (closeCteBody < 0)
            {
                return SqlValidationResult.Block("Unclosed CTE subquery.", "WITH");
            }

            SqlValidationResult cteBodyResult = ValidateStatementStructure(tokens, index + 1, closeCteBody, allowExplain: false);
            if (!cteBodyResult.IsAllowed)
            {
                return SqlValidationResult.Block(
                    $"Writable or non-read-only CTE is not allowed: {cteBodyResult.Reason}",
                    "WITH");
            }

            index = closeCteBody + 1;

            if (index < end && tokens[index].Kind == TokenKind.Comma)
            {
                index++;
                continue;
            }

            break;
        }

        if (index >= end)
        {
            return SqlValidationResult.Block("WITH clause must be followed by a SELECT or VALUES statement.", "WITH");
        }

        SqlValidationResult mainQueryResult = ValidateStatementStructure(tokens, index, end, allowExplain: false);
        if (!mainQueryResult.IsAllowed)
        {
            return SqlValidationResult.Block(
                $"CTE main query must be read-only: {mainQueryResult.Reason}",
                "WITH");
        }

        return SqlValidationResult.Allow("WITH");
    }

    private static int FindMatchingCloseParen(List<Token> tokens, int openIndex, int end)
    {
        int depth = 0;
        for (int i = openIndex; i < end; i++)
        {
            if (tokens[i].Kind == TokenKind.OpenParen)
            {
                depth++;
            }
            else if (tokens[i].Kind == TokenKind.CloseParen)
            {
                depth--;
                if (depth == 0)
                {
                    return i;
                }
            }
        }
        return -1;
    }

    private static bool TryTokenize(string sql, out List<Token> tokens, out string? error)
    {
        tokens = [];
        error = null;
        int i = 0;
        int len = sql.Length;

        while (i < len)
        {
            char c = sql[i];

            if (char.IsWhiteSpace(c))
            {
                i++;
                continue;
            }

            // Single-line comment: -- ...
            if (c == '-' && i + 1 < len && sql[i + 1] == '-')
            {
                i += 2;
                while (i < len && sql[i] != '\n')
                {
                    i++;
                }
                continue;
            }

            // Block comment: /* ... */
            if (c == '/' && i + 1 < len && sql[i + 1] == '*')
            {
                i += 2;
                bool closed = false;
                while (i + 1 < len)
                {
                    if (sql[i] == '*' && sql[i + 1] == '/')
                    {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i++;
                }

                if (!closed)
                {
                    error = "Unclosed block comment in SQL query.";
                    return false;
                }
                continue;
            }

            // Single-quoted string literal: '...' (with '' escape)
            if (c == '\'')
            {
                i++;
                bool closed = false;
                while (i < len)
                {
                    if (sql[i] == '\'')
                    {
                        if (i + 1 < len && sql[i + 1] == '\'')
                        {
                            i += 2;
                            continue;
                        }
                        i++;
                        closed = true;
                        break;
                    }
                    i++;
                }

                if (!closed)
                {
                    error = "Unclosed string literal in SQL query.";
                    return false;
                }

                tokens.Add(new Token(TokenKind.StringLiteral, "'...'"));
                continue;
            }

            // Double-quoted identifier: "..."
            if (c == '"')
            {
                if (!TryReadDelimitedIdentifier(sql, ref i, '"', '"', out string ident))
                {
                    error = "Unclosed double-quoted identifier in SQL query.";
                    return false;
                }
                tokens.Add(new Token(TokenKind.QuotedIdentifier, ident));
                continue;
            }

            // Bracketed identifier: [...]
            if (c == '[')
            {
                if (!TryReadDelimitedIdentifier(sql, ref i, '[', ']', out string ident))
                {
                    error = "Unclosed bracketed identifier in SQL query.";
                    return false;
                }
                tokens.Add(new Token(TokenKind.QuotedIdentifier, ident));
                continue;
            }

            // Backticked identifier: `...`
            if (c == '`')
            {
                if (!TryReadDelimitedIdentifier(sql, ref i, '`', '`', out string ident))
                {
                    error = "Unclosed backtick identifier in SQL query.";
                    return false;
                }
                tokens.Add(new Token(TokenKind.QuotedIdentifier, ident));
                continue;
            }

            // Punctuation
            switch (c)
            {
                case '(':
                    tokens.Add(new Token(TokenKind.OpenParen, "("));
                    i++;
                    continue;
                case ')':
                    tokens.Add(new Token(TokenKind.CloseParen, ")"));
                    i++;
                    continue;
                case ',':
                    tokens.Add(new Token(TokenKind.Comma, ","));
                    i++;
                    continue;
                case ';':
                    tokens.Add(new Token(TokenKind.Semicolon, ";"));
                    i++;
                    continue;
            }

            // Number literal
            if (char.IsAsciiDigit(c))
            {
                int start = i;
                while (i < len && (char.IsAsciiLetterOrDigit(sql[i]) || sql[i] == '.'))
                {
                    i++;
                }
                tokens.Add(new Token(TokenKind.Number, sql[start..i]));
                continue;
            }

            // Unquoted keyword or identifier
            if (char.IsAsciiLetter(c) || c == '_')
            {
                int start = i;
                while (i < len && (char.IsAsciiLetterOrDigit(sql[i]) || sql[i] == '_'))
                {
                    i++;
                }
                tokens.Add(new Token(TokenKind.Word, sql[start..i].ToUpperInvariant()));
                continue;
            }

            tokens.Add(new Token(TokenKind.Symbol, c.ToString()));
            i++;
        }

        return true;
    }

    private static bool TryReadDelimitedIdentifier(
        string sql,
        ref int index,
        char openChar,
        char closeChar,
        out string identifier)
    {
        var sb = new StringBuilder();
        index++; // skip opening delimiter

        while (index < sql.Length)
        {
            char current = sql[index];
            if (current == closeChar)
            {
                if (index + 1 < sql.Length && sql[index + 1] == closeChar)
                {
                    sb.Append(closeChar);
                    index += 2;
                    continue;
                }
                index++;
                identifier = sb.ToString();
                return true;
            }

            // For non-matching open char like '[', just append normally
            _ = openChar;
            sb.Append(current);
            index++;
        }

        identifier = string.Empty;
        return false;
    }
}
