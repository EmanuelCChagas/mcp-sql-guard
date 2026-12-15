using Microsoft.Data.Sqlite;

namespace McpSqlGuard.Database;

public sealed class DemoDatabase : IAsyncDisposable, IDisposable
{
    private readonly string _filePath;

    private DemoDatabase(string filePath)
    {
        _filePath = filePath;
        ConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = filePath,
            Mode = SqliteOpenMode.ReadOnly
        }.ToString();
    }

    public string FilePath => _filePath;

    public string ConnectionString { get; }

    public static async Task<DemoDatabase> CreateSeededAsync(CancellationToken cancellationToken = default)
    {
        string tempPath = Path.Combine(
            Path.GetTempPath(),
            $"mcp-sql-guard-demo-{Guid.NewGuid():N}.db");

        string writeConnString = new SqliteConnectionStringBuilder
        {
            DataSource = tempPath,
            Mode = SqliteOpenMode.ReadWriteCreate
        }.ToString();

        await using (var connection = new SqliteConnection(writeConnString))
        {
            await connection.OpenAsync(cancellationToken);

            await using SqliteCommand cmd = connection.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE plans (
                    id INTEGER PRIMARY KEY,
                    code TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    monthly_price_cents INTEGER NOT NULL,
                    max_seats INTEGER NOT NULL
                );

                CREATE TABLE customers (
                    id INTEGER PRIMARY KEY,
                    company_name TEXT NOT NULL,
                    contact_name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    tax_id TEXT NOT NULL,
                    plan_id INTEGER NOT NULL REFERENCES plans(id),
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE subscriptions (
                    id INTEGER PRIMARY KEY,
                    customer_id INTEGER NOT NULL REFERENCES customers(id),
                    plan_id INTEGER NOT NULL REFERENCES plans(id),
                    seats INTEGER NOT NULL,
                    billing_cycle TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_period_end TEXT NOT NULL
                );

                CREATE TABLE invoices (
                    id INTEGER PRIMARY KEY,
                    customer_id INTEGER NOT NULL REFERENCES customers(id),
                    invoice_number TEXT NOT NULL UNIQUE,
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL,
                    status TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    paid_at TEXT,
                    notes TEXT
                );

                CREATE TABLE api_credentials (
                    id INTEGER PRIMARY KEY,
                    customer_id INTEGER NOT NULL REFERENCES customers(id),
                    label TEXT NOT NULL,
                    api_key TEXT NOT NULL,
                    access_token TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                INSERT INTO plans (id, code, name, monthly_price_cents, max_seats) VALUES
                    (1, 'starter', 'Starter', 4900, 5),
                    (2, 'growth', 'Growth', 19900, 25),
                    (3, 'enterprise', 'Enterprise', 79900, 250);

                INSERT INTO customers (id, company_name, contact_name, email, phone, tax_id, plan_id, status, created_at) VALUES
                    (1, 'Acme Cloud Corp', 'Alice Mercer', 'alice.mercer@acmecloud.example', '+1-415-555-0101', '123-45-6789', 3, 'active', '2026-01-15T09:00:00Z'),
                    (2, 'Northstar Analytics', 'Bruno Silva', 'bruno.silva@northstar.example', '+55-11-95555-0199', '123.456.789-01', 2, 'active', '2026-03-02T14:30:00Z'),
                    (3, 'Beacon DevTools', 'Claire Vance', 'claire@beacondt.example', '+1-212-555-0148', '987-65-4321', 1, 'past_due', '2026-06-11T11:15:00Z'),
                    (4, 'Summit Telemetry', 'Daniel Park', 'dpark@summittelem.example', '+1-650-555-0177', '456-78-9012', 2, 'active', '2026-08-20T16:45:00Z');

                INSERT INTO subscriptions (id, customer_id, plan_id, seats, billing_cycle, status, current_period_end) VALUES
                    (1, 1, 3, 120, 'annual', 'active', '2027-01-15T00:00:00Z'),
                    (2, 2, 2, 18, 'monthly', 'active', '2026-12-31T00:00:00Z'),
                    (3, 3, 1, 4, 'monthly', 'past_due', '2026-12-10T00:00:00Z'),
                    (4, 4, 2, 22, 'annual', 'active', '2027-08-20T00:00:00Z');

                INSERT INTO invoices (id, customer_id, invoice_number, amount_cents, currency, status, issued_at, paid_at, notes) VALUES
                    (1, 1, 'INV-2026-0001', 79900, 'USD', 'paid', '2026-11-01T00:00:00Z', '2026-11-02T10:12:00Z', 'Annual enterprise renewal approved by billing@acmecloud.example'),
                    (2, 2, 'INV-2026-0002', 19900, 'USD', 'paid', '2026-11-05T00:00:00Z', '2026-11-05T13:40:00Z', 'Processed via webhook Bearer tok_live_abc123xyz'),
                    (3, 3, 'INV-2026-0003', 4900, 'USD', 'open', '2026-12-01T00:00:00Z', NULL, 'Retry scheduled; contact claire@beacondt.example'),
                    (4, 4, 'INV-2026-0004', 19900, 'USD', 'paid', '2026-12-02T00:00:00Z', '2026-12-03T08:05:00Z', 'Standard monthly cycle');

                INSERT INTO api_credentials (id, customer_id, label, api_key, access_token, created_at) VALUES
                    (1, 1, 'production-ingest', 'sk_live_demo_9911223344', 'tok_prod_secret_887766', '2026-01-16T12:00:00Z'),
                    (2, 2, 'bi-sync', 'sk_live_demo_5566778899', 'tok_prod_secret_443322', '2026-03-04T09:20:00Z');

                CREATE VIEW active_customer_mrr AS
                SELECT
                    c.id AS customer_id,
                    c.company_name,
                    p.code AS plan_code,
                    p.monthly_price_cents,
                    s.seats,
                    s.billing_cycle
                FROM customers c
                JOIN subscriptions s ON s.customer_id = c.id
                JOIN plans p ON p.id = s.plan_id
                WHERE c.status = 'active';
                """;
            await cmd.ExecuteNonQueryAsync(cancellationToken);
        }

        // Release SQLite connection pool locks before re-opening strictly in Mode=ReadOnly.
        SqliteConnection.ClearAllPools();
        return new DemoDatabase(tempPath);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        DeleteTempFile();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    private void DeleteTempFile()
    {
        try
        {
            if (File.Exists(_filePath))
            {
                File.Delete(_filePath);
            }
        }
        catch
        {
            // Best-effort cleanup for temp demo database.
        }
    }
}
