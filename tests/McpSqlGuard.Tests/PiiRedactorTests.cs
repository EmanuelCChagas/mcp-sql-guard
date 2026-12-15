using McpSqlGuard.Security;
using Xunit;

namespace McpSqlGuard.Tests;

public sealed class PiiRedactorTests
{
    private readonly PiiRedactor _redactor = new();

    [Fact]
    public void RedactRows_RedactsSensitiveColumnsByNamePattern()
    {
        string[] columns =
        [
            "id",
            "company_name",
            "password_hash",
            "client_secret",
            "access_token",
            "api_key",
            "ssn",
            "cpf",
            "tax_id",
            "phone_number",
            "email"
        ];

        var rows = new List<Dictionary<string, object?>>
        {
            new(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = 42L,
                ["company_name"] = "Acme Cloud Corp",
                ["password_hash"] = "bcrypt$2a$12$hash",
                ["client_secret"] = "sec_12345",
                ["access_token"] = "tok_99999",
                ["api_key"] = "sk_live_abc",
                ["ssn"] = "123-45-6789",
                ["cpf"] = "123.456.789-01",
                ["tax_id"] = "99-8877665",
                ["phone_number"] = "+1-415-555-0101",
                ["email"] = "john.doe@domain.com"
            }
        };

        RedactionResult result = _redactor.RedactRows(columns, rows);

        Dictionary<string, object?> row = result.Rows[0];
        Assert.Equal(42L, row["id"]);
        Assert.Equal("Acme Cloud Corp", row["company_name"]);
        Assert.Equal("[REDACTED]", row["password_hash"]);
        Assert.Equal("[REDACTED]", row["client_secret"]);
        Assert.Equal("[REDACTED]", row["access_token"]);
        Assert.Equal("[REDACTED]", row["api_key"]);
        Assert.Equal("[REDACTED]", row["ssn"]);
        Assert.Equal("[REDACTED]", row["cpf"]);
        Assert.Equal("[REDACTED]", row["tax_id"]);
        Assert.Equal("[REDACTED]", row["phone_number"]);
        Assert.Equal("j***@domain.com", row["email"]);
        Assert.Equal(9, result.RedactedFieldCount);
    }

    [Fact]
    public void RedactRows_RedactsPiiPatternsInsideNonSensitiveTextColumns()
    {
        string[] columns = ["invoice_number", "notes"];
        var rows = new List<Dictionary<string, object?>>
        {
            new(StringComparer.OrdinalIgnoreCase)
            {
                ["invoice_number"] = "INV-2026-0001",
                ["notes"] = "Owner alice.mercer@acme.io SSN 123-45-6789 CPF 123.456.789-01 auth Bearer tok_live_abc.123"
            }
        };

        RedactionResult result = _redactor.RedactRows(columns, rows);

        string? redactedNotes = result.Rows[0]["notes"] as string;
        Assert.NotNull(redactedNotes);
        Assert.Contains("a***@acme.io", redactedNotes);
        Assert.DoesNotContain("alice.mercer@acme.io", redactedNotes);
        Assert.DoesNotContain("123-45-6789", redactedNotes);
        Assert.DoesNotContain("123.456.789-01", redactedNotes);
        Assert.DoesNotContain("tok_live_abc.123", redactedNotes);
        Assert.Contains("[REDACTED]", redactedNotes);
        Assert.Equal(["notes"], result.RedactedColumns);
    }

    [Fact]
    public void RedactRows_PreservesNullValuesInSensitiveColumns()
    {
        string[] columns = ["id", "email", "api_key"];
        var rows = new List<Dictionary<string, object?>>
        {
            new(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = 1L,
                ["email"] = null,
                ["api_key"] = null
            }
        };

        RedactionResult result = _redactor.RedactRows(columns, rows);

        Assert.Null(result.Rows[0]["email"]);
        Assert.Null(result.Rows[0]["api_key"]);
        Assert.Equal(0, result.RedactedFieldCount);
    }
}
