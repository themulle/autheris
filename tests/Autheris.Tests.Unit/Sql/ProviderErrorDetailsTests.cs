namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Tests.Unit.Governance;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// Issue #1810: the log of a provider error carries the driver message, the inner exception and the SQL Server error list, with every
/// bound value, quoted literal and echoed data value removed, also when the statement binds a value of the caller.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProviderErrorDetailsTests
{
    private const string Secret = "secret-caller-4711";

    [Fact]
    public void Describe_redacts_bound_values_and_quoted_literals_from_the_driver_message()
    {
        var failure = new SqlServerLikeException(
            $"Conversion failed when converting the nvarchar value 'abc' to data type int. Key {Secret} rejected. The duplicate key value is (42, x). Arithmetic overflow, value = 300.",
            245, 16);

        var details = ProviderErrorDetails.Describe(new InvalidOperationException("wrap", failure), [Secret, 17]);

        details.Message.ShouldNotBeNull();
        details.Message.ShouldNotContain(Secret);
        details.Message.ShouldNotContain("abc");
        details.Message.ShouldNotContain("42, x");
        details.Message.ShouldNotContain("300");
        details.Message.ShouldContain("Conversion failed when converting the nvarchar value");
        details.Message.ShouldContain(ProviderErrorDetails.Redacted);
    }

    [Fact]
    public void Describe_redacts_bound_values_in_the_inner_exception_message()
    {
        var inner = new System.IO.IOException($"Unable to read data for {Secret}\r\nfrom the transport connection.");
        var failure = new SqlServerLikeException("A transport-level error has occurred when receiving results from the server.", 10054, 20, inner);

        var details = ProviderErrorDetails.Describe(failure, [Secret]);

        details.InnerError.ShouldNotBeNull();
        details.InnerError.ShouldStartWith("IOException: ");
        details.InnerError.ShouldNotContain(Secret);
        details.InnerError.ShouldNotContain("\n");
        details.Message.ShouldBe("A transport-level error has occurred when receiving results from the server.");
    }

    [Fact]
    public void Describe_redacts_client_list_elements_as_whole_tokens_only()
    {
        var text = ProviderErrorDetails.Redact("Error near 7 in 77 and token7", ["7"]);

        text.ShouldBe($"Error near {ProviderErrorDetails.Redacted} in 77 and token7");
    }

    [Fact]
    public void Describe_lists_sql_errors_without_message_or_server()
    {
        var failure = MigrationFailureDiagnosticsTests.TryCreateSqlException(0, lineNumber: 3, errorClass: 11, state: 2,
                message: $"A severe error occurred on the current command. Value '{Secret}'.", procedure: "usp_read")
            ?? throw new InvalidOperationException("SqlClient changed its internal SqlError API");

        var details = ProviderErrorDetails.Describe(failure, [Secret]);

        details.Errors.ShouldBe("number=0 class=11 state=2 procedure=usp_read line=3");
        details.Message.ShouldNotBeNull();
        details.Message.ShouldStartWith("A severe error occurred on the current command.");
        details.Message.ShouldNotContain(Secret);
        string.Join("|", details.Message, details.InnerError, details.Errors).ShouldNotContain("server", Case.Sensitive);
    }

    [Fact]
    public void Describe_drops_a_procedure_name_that_is_not_an_object_name()
    {
        var failure = MigrationFailureDiagnosticsTests.TryCreateSqlException(50000, lineNumber: 1, errorClass: 16, state: 1,
                message: "m", procedure: "x y'z")
            ?? throw new InvalidOperationException("SqlClient changed its internal SqlError API");

        ProviderErrorDetails.Describe(failure, null).Errors.ShouldBe("number=50000 class=16 state=1 procedure=- line=1");
    }

    [Fact]
    public void Describe_of_a_non_sql_server_error_has_no_error_list()
    {
        var details = ProviderErrorDetails.Describe(new SqlServerLikeException("plain", 1, 16), []);

        details.Errors.ShouldBeNull();
        details.ClientConnectionId.ShouldBeNull();
        details.Message.ShouldBe("plain");
    }

    [Fact]
    public void BoundValuesOf_expands_client_lists_and_compiled_values()
    {
        var compiled = new CompiledSql("SELECT 1",
            [new BoundParameter("@p0", "p0", 0, "policy-value", SqlParameterType.String, ParameterOrigin.Policy, "x")],
            TrinoSqlEngine.TargetSqlDialect.SqlServer, SqlStatementClass.Select, [], "test");
        var client = new Dictionary<string, object?>
        {
            ["ids"] = ClientListValue.Create(["a1", "b2"], SqlParameterType.String),
            ["n"] = 5
        };

        var values = Autheris.Application.Sql.Services.GovernedSqlExecutor.BoundValuesOf(compiled, client).ToList();

        values.ShouldBe(new object?[] { "a1", "b2", 5, "policy-value" }, ignoreOrder: true);
    }

    private sealed class SqlServerLikeException(string message, int number, byte severity, Exception? inner = null) : DbException(message, inner)
    {
        public int Number { get; } = number;
        public byte Class { get; } = severity;
    }
}
