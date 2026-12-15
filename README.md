# mcp-sql-guard

A security-hardened **Model Context Protocol (MCP)** server over JSON-RPC 2.0 `stdio` for relational databases, written in C# (.NET 8).

Built with SQLite out of the box and clean provider abstractions + connection-string guards for **PostgreSQL** and **SQL Server**.

## Problem Statement

Connecting AI coding assistants or autonomous agents directly to SQL databases exposes three recurring failure modes:

1. **Prompt-only guardrails are bypassable.** Asking an LLM to "only run `SELECT` queries" fails against multi-statement payloads (`SELECT 1; DROP TABLE ...`), writable CTEs (`WITH d AS (DELETE ...)`), `SELECT ... INTO`, or administrative statements (`PRAGMA`, `ATTACH`, `EXEC`).
2. **Naive regex SQL blockers create false positives.** Substring checks reject legitimate queries containing words like `delete` or `drop` inside string literals (`SELECT 'DROP TABLE users' AS note`) or column aliases.
3. **Unfiltered query results leak PII and secrets.** Even read-only `SELECT` queries return raw emails, phone numbers, tax identifiers, passwords, and bearer tokens into model context windows and logs.

`mcp-sql-guard` solves this at the protocol and database adapter boundary with deterministic tokenization, engine-enforced read-only sessions, bounded execution, automatic PII redaction, and SHA-256 JSONL audit logging.

## Architecture

```mermaid
flowchart LR
    Client["MCP Client (Claude Code / Desktop)"] -->|"JSON-RPC 2.0 stdio"| Server["McpServer Protocol Handler"]
    Server -->|"SQL Query"| Guard["Layer 1: SqlReadOnlyValidator (Lexer & AST Guard)"]
    Guard -->|"Blocked"| Audit["QueryAuditLogger (SHA-256 JSONL)"]
    Guard -->|"Allowed: SELECT / WITH / EXPLAIN / VALUES"| ConnGuard["Layer 2: ReadOnlyConnectionGuard & Adapter"]
    ConnGuard -->|"Mode=ReadOnly, Timeout, MaxRows"| DB[("Relational DB (SQLite / PG / MSSQL)")]
    DB -->|"Bounded Rows"| Redactor["Layer 3: PiiRedactor (Columns & Regex)"]
    Redactor -->|"Redacted JSON"| Server
    Redactor -->|"Metrics & Status"| Audit
    Server -->|"Tool Result"| Client
```

## 3-Layer Security Model

| Layer | Component | Controls Enforced |
| :--- | :--- | :--- |
| **1. Deterministic SQL Guard** | [`SqlReadOnlyValidator`](src/McpSqlGuard/Security/SqlReadOnlyValidator.cs) | Custom SQL lexer strips `--` / `/* */` comments and `'...'` string literals (avoiding false positives on literals and aliases), rejects multi-statement `;` chains, blocks DML/DDL/DCL/admin keywords (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `TRUNCATE`, `REPLACE INTO`, `MERGE`, `GRANT`, `REVOKE`, `EXEC`, `EXECUTE`, `CALL`, `COPY`, `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM`), blocks `SELECT ... INTO`, and blocks writable CTEs (`WITH ... (DELETE ...)`). Allows only `SELECT`, `WITH ... SELECT`, `EXPLAIN`, and `VALUES`. |
| **2. Session & Resource Guard** | [`ReadOnlyConnectionGuard`](src/McpSqlGuard/Database/ReadOnlyConnectionGuard.cs) & [`SqliteDatabaseAdapter`](src/McpSqlGuard/Database/SqliteDatabaseAdapter.cs) | Rewrites/validates driver-level read-only flags (`Mode=ReadOnly` + `PRAGMA query_only = ON` for SQLite, `ApplicationIntent=ReadOnly` for SQL Server, `Default Transaction Read Only=true` for PostgreSQL), enforces per-query timeouts, and truncates results at `MaxRows`. |
| **3. Output & Audit Guard** | [`PiiRedactor`](src/McpSqlGuard/Security/PiiRedactor.cs) & [`QueryAuditLogger`](src/McpSqlGuard/Audit/QueryAuditLogger.cs) | Redacts sensitive columns by name (`password`, `secret`, `token`, `api_key`, `ssn`, `cpf`, `tax_id`, `email`, `phone`) and scrubs embedded values via regex (emails to `j***@domain.com`; SSN, CPF, and `Bearer` tokens to `[REDACTED]`). Emits structured JSONL audit logs containing UTC timestamp, tool name, SHA-256 query hash (never raw SQL), duration in ms, row count, status, and reason. |

## MCP Tools Exposed

| Tool | Description |
| :--- | :--- |
| `list_tables` | Lists all user tables and views in the configured read-only database. |
| `describe_table` | Returns column names, types, nullability, default values, and primary key flags for a validated `table_name`. |
| `explain_query` | Validates a read-only SQL query and returns its execution plan (`EXPLAIN QUERY PLAN`). |
| `execute_readonly_query` | Validates and executes a read-only query with `max_rows` capping, timeout enforcement, PII redaction, and SHA-256 audit logging. |

## Quickstart

Run immediately with the built-in `--demo` flag (seeds a temporary SaaS billing SQLite database with `plans`, `customers`, `subscriptions`, `invoices`, `api_credentials`, and `active_customer_mrr`, then opens it strictly with `Mode=ReadOnly`):

```bash
dotnet run --project src/McpSqlGuard -- --demo
```

Or connect to an existing SQLite database file:

```bash
dotnet run --project src/McpSqlGuard -- --connection ./billing.db --max-rows 200 --timeout 15 --audit-log ./audit.jsonl
```

### CLI Options

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--demo` | — | `false` | Creates and seeds a temporary read-only SQLite SaaS billing database. |
| `-c`, `--connection` | `MCP_SQL_GUARD_CONNECTION` | — | SQLite file path or connection string. |
| `--max-rows` | — | `200` | Server-wide maximum rows returned per query. |
| `--timeout` | — | `15` | Query timeout in seconds. |
| `--audit-log` | `MCP_SQL_GUARD_AUDIT_LOG` | `stderr` | Path to JSONL audit log file. |

## Claude Code / Claude Desktop MCP Configuration

Add `mcp-sql-guard` to your MCP client configuration (e.g., `~/.claude.json`, `.mcp.json`, or `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "sql-guard-demo": {
      "command": "dotnet",
      "args": [
        "run",
        "--project",
        "/absolute/path/to/mcp-sql-guard/src/McpSqlGuard",
        "--",
        "--demo",
        "--max-rows",
        "200",
        "--timeout",
        "15"
      ]
    }
  }
}
```

For production usage, point `--connection` to your read-only database file (or build a Release binary with `dotnet publish -c Release` and invoke the compiled executable directly for faster startup).

## Building and Testing

```bash
dotnet restore
dotnet build --configuration Release --no-restore
dotnet test --configuration Release --no-build --verbosity normal
```

## License

[MIT](LICENSE) — Copyright (c) 2026 Emanuel Chagas
