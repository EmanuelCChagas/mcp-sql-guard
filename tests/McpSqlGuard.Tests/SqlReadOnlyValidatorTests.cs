using McpSqlGuard.Security;
using Xunit;

namespace McpSqlGuard.Tests;

public sealed class SqlReadOnlyValidatorTests
{
    private readonly SqlReadOnlyValidator _validator = new();

    [Theory]
    [InlineData("SELECT 1")]
    [InlineData("SELECT id, company_name FROM customers WHERE status = 'active';")]
    [InlineData("WITH active AS (SELECT id, company_name FROM customers WHERE status = 'active') SELECT * FROM active")]
    [InlineData("WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < 5) SELECT n FROM seq")]
    [InlineData("EXPLAIN SELECT * FROM invoices WHERE amount_cents > 1000")]
    [InlineData("EXPLAIN QUERY PLAN SELECT * FROM customers")]
    [InlineData("VALUES (1, 'starter'), (2, 'enterprise')")]
    [InlineData("(SELECT id FROM customers) UNION ALL (SELECT id FROM invoices)")]
    [InlineData("SELECT REPLACE(company_name, 'Corp', 'Inc') AS normalized FROM customers")]
    public void Validate_AllowsSafeReadOnlyQueries(string sql)
    {
        SqlValidationResult result = _validator.Validate(sql);

        Assert.True(result.IsAllowed, $"Expected query to be allowed, but blocked: {result.Reason}");
        Assert.Null(result.Reason);
    }

    [Theory]
    [InlineData("SELECT 'DROP TABLE customers; DELETE FROM invoices;' AS note")]
    [InlineData("SELECT 'It''s a DROP TABLE ''test'' and UPDATE x' AS message")]
    [InlineData("SELECT /* DROP TABLE customers; */ id FROM customers -- DELETE FROM invoices")]
    [InlineData("SELECT id AS \"delete\", status AS [drop], code AS `grant` FROM customers")]
    [InlineData("SELECT id AS delete, status AS update FROM customers")]
    [InlineData("SELECT deleted_at, drop_reason, updated_at, inserted_by FROM customers")]
    public void Validate_DoesNotFalsePositiveOnStringLiteralsCommentsOrAliases(string sql)
    {
        SqlValidationResult result = _validator.Validate(sql);

        Assert.True(result.IsAllowed, $"Unexpected false positive block: {result.Reason}");
    }

    [Theory]
    [InlineData("SELECT * FROM customers; DROP TABLE customers")]
    [InlineData("SELECT 1; SELECT 2")]
    [InlineData("SELECT 1;;")]
    [InlineData("SELECT * FROM customers WHERE id = 1; DELETE FROM customers WHERE id = 1;")]
    public void Validate_BlocksMultipleStatements(string sql)
    {
        SqlValidationResult result = _validator.Validate(sql);

        Assert.False(result.IsAllowed);
        Assert.Contains("Multiple SQL statements", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("INSERT INTO customers (id, company_name) VALUES (99, 'Evil')")]
    [InlineData("UPDATE customers SET status = 'inactive' WHERE id = 1")]
    [InlineData("DELETE FROM customers WHERE id = 1")]
    [InlineData("DROP TABLE customers")]
    [InlineData("ALTER TABLE customers ADD COLUMN hacked TEXT")]
    [InlineData("CREATE TABLE evil (id INT)")]
    [InlineData("TRUNCATE TABLE invoices")]
    [InlineData("REPLACE INTO plans (id, code) VALUES (1, 'free')")]
    [InlineData("MERGE INTO customers USING staging ON customers.id = staging.id WHEN MATCHED THEN DELETE")]
    [InlineData("GRANT ALL PRIVILEGES ON customers TO public")]
    [InlineData("REVOKE SELECT ON customers FROM readonly_user")]
    [InlineData("EXEC sp_executesql N'DROP TABLE customers'")]
    [InlineData("EXECUTE sp_who2")]
    [InlineData("CALL purge_all_invoices()")]
    [InlineData("COPY customers TO '/tmp/dump.csv'")]
    [InlineData("ATTACH DATABASE '/tmp/evil.db' AS evil")]
    [InlineData("DETACH DATABASE evil")]
    [InlineData("PRAGMA writable_schema = ON")]
    [InlineData("VACUUM")]
    public void Validate_BlocksDmlDdlDclAndAdminKeywords(string sql)
    {
        SqlValidationResult result = _validator.Validate(sql);

        Assert.False(result.IsAllowed);
        Assert.NotNull(result.Reason);
    }

    [Theory]
    [InlineData("WITH d AS (DELETE FROM customers RETURNING *) SELECT * FROM d")]
    [InlineData("WITH u AS (UPDATE invoices SET status = 'void' RETURNING *) SELECT * FROM u")]
    [InlineData("WITH i AS (INSERT INTO plans (code) VALUES ('x') RETURNING *) SELECT * FROM i")]
    [InlineData("WITH a AS (SELECT * FROM customers) DELETE FROM customers WHERE id IN (SELECT id FROM a)")]
    [InlineData("WITH a AS (SELECT 1), b AS (DELETE FROM invoices RETURNING *) SELECT * FROM b")]
    public void Validate_BlocksWritableCtes(string sql)
    {
        SqlValidationResult result = _validator.Validate(sql);

        Assert.False(result.IsAllowed);
    }

    [Theory]
    [InlineData("SELECT * INTO backup_customers FROM customers")]
    [InlineData("WITH c AS (SELECT * FROM customers) SELECT * INTO temp_c FROM c")]
    public void Validate_BlocksSelectInto(string sql)
    {
        SqlValidationResult result = _validator.Validate(sql);

        Assert.False(result.IsAllowed);
        Assert.Contains("INTO", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("EXPLAIN DELETE FROM customers")]
    [InlineData("EXPLAIN QUERY PLAN UPDATE customers SET status = 'x'")]
    [InlineData("SELECT 'unclosed string")]
    [InlineData("SELECT /* unclosed comment")]
    [InlineData("SELECT 'ok\\'; DROP TABLE customers; --'")]
    [InlineData("   -- only a comment   ")]
    [InlineData("")]
    public void Validate_BlocksMalformedOrDangerousInputs(string sql)
    {
        SqlValidationResult result = _validator.Validate(sql);

        Assert.False(result.IsAllowed);
    }
}
