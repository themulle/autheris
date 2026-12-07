namespace Autheris.Tests.Unit.Sql.Errors;

using System;
using System.Security;
using Autheris.Application.Products;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>A product load failure keeps its own stable code and fixed text on every channel, whatever its inner exception is.</summary>
public sealed partial class SqlCompilerErrorMapperTests
{
    public static TheoryData<string, int> ProductLoadRows => new()
    {
        { ProductErrorCodes.Unavailable, 503 },
        { ProductErrorCodes.LoadFailed, 503 },
        { ProductErrorCodes.Stale, 503 },
        { ProductErrorCodes.LoadInProgress, 503 },
        { ProductErrorCodes.BaseObjectInactive, 503 },
        { ProductErrorCodes.LimitExceeded, 422 },
        { ProductErrorCodes.DefinitionChanged, 409 }
    };

    [Theory]
    [MemberData(nameof(ProductLoadRows))]
    public void TryMap_ProductLoadException_MapsCodeToStatus(string code, int status)
    {
        SqlCompilerErrorMapper.TryMap(new ProductLoadException(code), out var mapped).ShouldBeTrue();

        mapped.Status.ShouldBe(status);
        mapped.Code.ShouldBe(code);
        mapped.Title.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public void TryMap_UnknownProductLoadCode_Maps503LoadFailed()
    {
        SqlCompilerErrorMapper.TryMap(new ProductLoadException("PRODUCT_SOMETHING_NEW"), out var mapped).ShouldBeTrue();

        mapped.Status.ShouldBe(503);
        mapped.Code.ShouldBe(ProductErrorCodes.LoadFailed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TryMap_UnknownProductLoadCode_DoesNotEchoCode()
    {
        SqlCompilerErrorMapper.TryMap(new ProductLoadException("PRODUCT_secret-code-7"), out var mapped).ShouldBeTrue();

        mapped.Code.ShouldNotContain("secret");
        mapped.Title.ShouldNotContain("secret");
        mapped.Title.ShouldNotContain("PRODUCT_");
    }

    [Fact]
    public void TryMap_ProductLimitExceeded_CarriesProductLoadLimit()
    {
        SqlCompilerErrorMapper.TryMap(new ProductLoadException(ProductErrorCodes.LimitExceeded), out var mapped).ShouldBeTrue();

        mapped.Limit.ShouldBe("ProductLoad");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TryMap_ProductLoadException_WithSecurityInner_IsNotPolicyViolation()
    {
        var ex = new ProductLoadException(ProductErrorCodes.LoadFailed, new SecurityException("definer denied"));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();

        mapped.Status.ShouldBe(503);
        mapped.Code.ShouldBe(ProductErrorCodes.LoadFailed);
        mapped.Code.ShouldNotBe(GovernedSqlErrorCodes.PolicyViolation);
        mapped.Code.ShouldNotBe(GovernedSqlErrorCodes.PolicyDenied);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TryMap_ProductLoadException_WithPolicyInner_IsNotPolicyViolation()
    {
        var ex = new ProductLoadException(ProductErrorCodes.LoadFailed, new WebSqlPolicyException("definer denied", GovernedSqlErrorCodes.PolicyDenied));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();

        mapped.Status.ShouldBe(503);
        mapped.Code.ShouldBe(ProductErrorCodes.LoadFailed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TryMap_ProductLoadException_WithProviderInner_KeepsProductCode()
    {
        var ex = new ProductLoadException(ProductErrorCodes.Stale, new SqliteLikeProviderException("syntax error near secret-definer-table"));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();

        mapped.Status.ShouldBe(503);
        mapped.Code.ShouldBe(ProductErrorCodes.Stale);
    }

    [Fact]
    public void TryMap_ProductLoadException_WrappedInInvalidOperation_MapsProductCode()
    {
        var ex = new InvalidOperationException("wrapper", new ProductLoadException(ProductErrorCodes.DefinitionChanged));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();

        mapped.Status.ShouldBe(409);
        mapped.Code.ShouldBe(ProductErrorCodes.DefinitionChanged);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TryMap_ProductLoadException_NestedAnywhereInChain_FirstRuleWins()
    {
        var ex = new SecurityException("outer", new InvalidOperationException("mid", new ProductLoadException(ProductErrorCodes.Unavailable)));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();

        mapped.Status.ShouldBe(503);
        mapped.Code.ShouldBe(ProductErrorCodes.Unavailable);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TryMap_ProductLoadException_TitleNeverContainsInnerMessage()
    {
        var ex = new ProductLoadException(ProductErrorCodes.LoadFailed, new InvalidOperationException("secret-definer-table"));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();

        mapped.Title.ShouldNotContain("secret-definer-table");
        mapped.Title.ShouldNotContain(nameof(InvalidOperationException));
    }

    [Fact]
    public void TryMap_OperationCanceledOutsideProductLoad_IsNotMapped()
    {
        SqlCompilerErrorMapper.TryMap(new OperationCanceledException(), out _).ShouldBeFalse();
    }
}
