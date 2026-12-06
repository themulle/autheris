namespace Autheris.Tests.Unit.Mcp;

using System;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Shouldly;
using Xunit;

/// <summary>A step-up raised in governed SQL reaches the MCP caller with the ticket its hint asks the agent to approve.</summary>
public sealed class McpToolErrorStepUpTests
{
    private static readonly TableIdentifier Salaries = new("pg", "hr", "salaries");

    [Fact]
    [Trait("Category", "Security")]
    public void FromSql_StepUp_CarriesTicketAndChallengeId()
    {
        // The governed rewriter wraps engine exceptions: the challenge is found in the inner chain.
        var exception = new InvalidOperationException("wrapped", new HitLStepUpRequiredException("tkt-0004abcd", Salaries));
        SqlCompilerErrorMapper.TryMap(exception, out var mapped).ShouldBeTrue();

        var envelope = McpToolError.Serialize(McpToolError.FromSql(exception, mapped));

        var error = McpErrorEnvelopeAssert.Error(envelope);
        error.GetProperty("code").GetString().ShouldBe(McpErrorCodes.StepUpRequired);
        error.GetProperty("message").GetString().ShouldBe(McpErrorCodes.FixedMessage(McpErrorCodes.StepUpRequired));
        error.GetProperty("ticketId").GetString().ShouldBe("tkt-0004abcd");
        error.GetProperty("challengeId").GetString().ShouldBe("tkt-0004abcd");
        envelope.ShouldNotContain("salaries");
        envelope.ShouldNotContain("wrapped");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void FromSql_OtherCode_NeverCarriesATicket()
    {
        var exception = new TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException();
        SqlCompilerErrorMapper.TryMap(exception, out var mapped).ShouldBeTrue();

        var error = McpErrorEnvelopeAssert.Error(McpToolError.Serialize(McpToolError.FromSql(exception, mapped)));

        error.TryGetProperty("ticketId", out _).ShouldBeFalse();
        error.TryGetProperty("challengeId", out _).ShouldBeFalse();
    }
}
