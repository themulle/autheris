namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Diagnostics.CodeAnalysis;
using Autheris.Application.Common;
using Shouldly;
using Xunit;

public sealed class AggregateGraphQlExceptionStackTraceTests
{
    [Fact]
    public void AggregateExecutionCore_And_MetricGraphQlTypes_ExcludeGraphQLExceptionFromRemap()
    {
        var repoRoot = FindRepositoryRoot();

        var aggregateCore = File.ReadAllText(Path.Combine(repoRoot, "src", "Autheris.GraphQL", "Catalog", "AggregateExecutionCore.cs"));
        var metricTypes = File.ReadAllText(Path.Combine(repoRoot, "src", "Autheris.GraphQL", "Catalog", "MetricGraphQlTypes.cs"));

        aggregateCore.ShouldContain("ex is not OperationCanceledException and not HotChocolate.GraphQLException");
        metricTypes.ShouldContain("ex is not OperationCanceledException and not GraphQLException");
    }

    [Theory]
    [InlineData(nameof(SafeLog.Warning))]
    [InlineData(nameof(SafeLog.Error))]
    public void SafeLog_TemplateParameter_HasConstantExpectedAttribute(string methodName)
    {
        var method = typeof(SafeLog).GetMethod(methodName, BindingFlags.Public | BindingFlags.Static);
        method.ShouldNotBeNull();

        var templateParam = method.GetParameters().Single(p => p.Name == "template");
        templateParam.GetCustomAttribute<ConstantExpectedAttribute>().ShouldNotBeNull();
    }

    private static string FindRepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Directory.Build.props")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }
}
