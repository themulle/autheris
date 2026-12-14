namespace Autheris.Tests.Unit.Data;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Linq;
using System.Threading;
using Autheris.Application.Analytics;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.Tests.Unit.Sql;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// #333 (REQ-PGP-01..04, REQ-PGP-08): the planned time-bucket SQL of PostgreSQL and SQL Server compiles through the real AST compiler
/// (date translation and time zone conversion on, like the governed path) and the dialect generator translates it.
/// </summary>
public sealed class TimeBucketingPlannedSqlCompileTests
{
    private static readonly TableIdentifier LogsTableId = new("ops", "dbo", "logs");

    private static TableMetadata Table(string sourceType, string tsType) => new()
    {
        Identifier = LogsTableId,
        PrimaryKeyColumns = ["id"],
        Table = new Table
        {
            SourceName = "LogsSource",
            SchemaName = "dbo",
            TableName = "logs",
            SourceType = sourceType,
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "bigint" },
            new TableColumn { ColumnName = "tenant_id", DataType = "varchar" },
            new TableColumn { ColumnName = "ts", DataType = tsType },
            new TableColumn { ColumnName = "d", DataType = "date" }
        ]
    };

    private static (string Provider, TargetSqlDialect Target, string TsType) Pg() => ("PostgreSQL", TargetSqlDialect.PostgreSql, "timestamp");

    private static (string Provider, TargetSqlDialect Target, string TsType) Mssql() => ("SqlServer", TargetSqlDialect.SqlServer, "datetime2");

    public static TheoryData<string, TimeBucketInterval, string> Cases()
    {
        var data = new TheoryData<string, TimeBucketInterval, string>();
        foreach (var dialect in new[] { "PostgreSQL", "SqlServer" })
        {
            foreach (var interval in Enum.GetValues<TimeBucketInterval>())
            {
                foreach (var zone in new[] { "UTC", "Europe/Berlin" })
                {
                    data.Add(dialect, interval, zone);
                }
            }
        }

        return data;
    }

    private static PlannedTableAggregate Plan(string provider, string tsType, string column, TimeBucketInterval interval, string zone)
    {
        var metadata = Table(provider, tsType);
        var decision = TableAccessDecision.Allowed(LogsTableId, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        var intent = new TableAggregateIntent(
            LogsTableId,
            GroupBy: [column],
            Aggregates: [new AggregateSelection(AggregateFunction.Count, Alias: "cnt")],
            Filter: null,
            OrderBy: null,
            Limit: 100,
            TimeBuckets: [new TimeBucketSpecification(column, interval, zone)]);
        return new GovernedTableReadPlanner().PlanAggregate(intent, metadata, decision);
    }

    private static CompiledSql Compile(string sql, TargetSqlDialect dialect, string tsType, TrinoSqlEngine.Governance.PolicyPredicate? rowPolicy = null)
    {
        var env = new TestCompileEnv(dialect, "dbo").Table("logs", null, "id:bigint", "region:varchar", $"ts:{tsType}", "d:date");
        if (rowPolicy != null)
        {
            env.Policy("logs", rowPolicy);
        }

        var policy = env.Request().Policy;
        var allowed = SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.GetDefault(dialect));
        var request = CompileRequestFactory.Create(policy, dialect, new WebSqlOptions(), false, 1000, allowed, null, true, true);
        return env.Engine.Compile(sql.AsMemory(), request, CancellationToken.None);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void PlannedBucket_Compiles(string provider, TimeBucketInterval interval, string zone)
    {
        var (_, target, tsType) = provider == "SqlServer" ? Mssql() : Pg();
        var planned = Plan(provider, tsType, "ts", interval, zone);

        var compiled = Compile(planned.Sql, target, tsType);

        compiled.Sql.ShouldNotBeNullOrWhiteSpace();
        if (provider == "PostgreSQL")
        {
            compiled.Sql.ShouldContain($"DATE_TRUNC('{interval.ToString().ToLowerInvariant()}'");
        }
        else
        {
            compiled.Sql.ShouldNotContain("DATE_TRUNC", Case.Insensitive);
            compiled.Sql.ShouldContain("datetimeoffset");
        }
    }

    [Fact]
    public void PlannedBucket_DateColumn_CastsToTimestamp()
    {
        var planned = Plan("PostgreSQL", "timestamp", "d", TimeBucketInterval.Month, "UTC");

        planned.Sql.ShouldContain("date_trunc('month', CAST(\"d\" AS timestamp)) AS \"d\"");
    }

    [Fact]
    public void PlannedBucket_DateColumn_IgnoresZone()
    {
        var planned = Plan("PostgreSQL", "timestamp", "d", TimeBucketInterval.Month, "Europe/Berlin");
        planned.Sql.ShouldContain("date_trunc('month', CAST(\"d\" AS timestamp)) AS \"d\"");
        planned.Sql.ShouldNotContain("convert_timezone");
    }

    [Fact]
    public void PlannedBucket_Hour_WholeHourZone_GroupsByUtcInstant_NoConvertCall()
    {
        var planned = Plan("PostgreSQL", "timestamp", "ts", TimeBucketInterval.Hour, "Europe/Berlin");
        planned.Sql.ShouldContain("date_trunc('hour', \"ts\") AS \"ts\"");
        planned.Sql.ShouldNotContain("convert_timezone");
    }

    [Fact]
    public void PlannedBucket_Hour_Kolkata_ShiftsByThirtyMinutes()
    {
        var planned = Plan("PostgreSQL", "timestamp", "ts", TimeBucketInterval.Hour, "Asia/Kolkata");
        planned.Sql.ShouldContain("date_add('minute', -30, date_trunc('hour', date_add('minute', 30, \"ts\"))) AS \"ts\"");
    }

    [Fact]
    public void PlannedBucket_Hour_LordHowe_FallsBackToWallHour()
    {
        var planned = Plan("PostgreSQL", "timestamp", "ts", TimeBucketInterval.Hour, "Australia/Lord_Howe");
        planned.Sql.ShouldContain("date_trunc('hour', convert_timezone('UTC', 'Australia/Lord_Howe', \"ts\")) AS \"ts\"");
    }

    [Theory]
    [InlineData("PostgreSQL", "timestamptz")]
    [InlineData("PostgreSQL", "timestamp with time zone")]
    [InlineData("SqlServer", "datetimeoffset")]
    public void PlannedBucket_ZonedColumn_CompilesWithTwoArgConvert(string provider, string type)
    {
        var (_, target, _) = provider == "SqlServer" ? Mssql() : Pg();
        var planned = Plan(provider, type, "ts", TimeBucketInterval.Day, "Europe/Berlin");

        planned.Sql.ShouldContain("convert_timezone('Europe/Berlin', \"ts\")");

        var compiled = Compile(planned.Sql, target, type);
        compiled.Sql.ShouldNotBeNullOrWhiteSpace();
    }

    [Theory]
    [InlineData("SqlServer", "varchar")]
    [InlineData("PostgreSQL", "text")]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-TBZ-07")]
    public void PlannedBucket_NonTemporalColumn_TimeBucketUnsupported_NoTypeLeak(string provider, string type)
    {
        var ex = Should.Throw<AggregationTimeBucketUnsupportedException>(() => Plan(provider, type, "ts", TimeBucketInterval.Day, "UTC"));

        ex.Message.ShouldBe(AggregationTimeBucketUnsupportedException.FixedMessage);
        AggregateFailureMapper.ForAggregate(ex)!.Errors[0].Code.ShouldBe("AGGREGATION_TIME_BUCKET_UNSUPPORTED");
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-TBZ-07")]
    public void PlannedBucket_SqlServerRowversion_TimeBucketUnsupported()
    {
        var ex = Should.Throw<AggregationTimeBucketUnsupportedException>(() => Plan("SqlServer", "timestamp", "ts", TimeBucketInterval.Day, "UTC"));

        AggregateFailureMapper.ForAggregate(ex)!.Errors[0].Code.ShouldBe("AGGREGATION_TIME_BUCKET_UNSUPPORTED");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("geometry")]
    [InlineData("timestamp(x)")]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-TBZ-07")]
    public void PlannedBucket_UnknownOrNullColumnMetadata_TimeBucketUnsupported(string? dataType)
    {
        foreach (var dialect in new[] { DatabaseDialect.PostgreSql, DatabaseDialect.SqlServer })
        {
            var ex = Should.Throw<AggregationTimeBucketUnsupportedException>(() => GovernedTableReadPlanner.BuildTimeBucketExpression(
                "secret_col", new TimeBucketSpecification("secret_col", TimeBucketInterval.Day, "Europe/Berlin"), dialect, dataType));

            ex.Message.ShouldBe(AggregationTimeBucketUnsupportedException.FixedMessage);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void PlannedBucket_Databricks_NonUtcZone_TimeBucketUnsupported()
    {
        var ex = Should.Throw<AggregationTimeBucketUnsupportedException>(() => GovernedTableReadPlanner.BuildTimeBucketExpression(
            "ts", new TimeBucketSpecification("ts", TimeBucketInterval.Day, "Europe/Berlin"), DatabaseDialect.Databricks));
        ex.Message.ShouldBe(AggregationTimeBucketUnsupportedException.FixedMessage);
    }

    [Fact]
    public void PlannedBucket_UnknownZone_ThrowsArgument() =>
        Should.Throw<ArgumentException>(() => Plan("PostgreSQL", "timestamp", "ts", TimeBucketInterval.Day, "Mars/Olympus"));

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-PGP-01")]
    public void PlannedBucket_UnitText_ComesOnlyFromEnum()
    {
        foreach (var interval in Enum.GetValues<TimeBucketInterval>())
        {
            var planned = Plan("PostgreSQL", "timestamp", "ts", interval, "UTC");
            Regex.IsMatch(planned.Sql, @"date_trunc\('(hour|day|week|month|quarter|year)', ").ShouldBeTrue();
        }

        Should.Throw<ArgumentOutOfRangeException>(() => Plan("PostgreSQL", "timestamp", "ts", (TimeBucketInterval)99, "UTC"));
    }

    [Theory]
    [InlineData("PostgreSQL")]
    [InlineData("SqlServer")]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-PGP-01")]
    public void PlannedBucket_ZoneLiteral_IsRegistryCanonicalKey_QuotesEscaped(string provider)
    {
        var tsType = provider == "SqlServer" ? "datetime2" : "timestamp";
        foreach (var evil in new[] { "Europe/Berlin'); DROP TABLE--", "europe/berlin", "Europe/Berlin ", "Europe/Berlin\0", new string('A', 65) })
        {
            Should.Throw<ArgumentException>(() => Plan(provider, tsType, "ts", TimeBucketInterval.Day, evil));
        }

        var planned = Plan(provider, tsType, "ts", TimeBucketInterval.Day, "Europe/Berlin");
        planned.Sql.ShouldContain("convert_timezone('UTC', 'Europe/Berlin', \"ts\")");
        planned.Sql.ShouldNotContain("AT TIME ZONE", Case.Insensitive);
    }

    [Theory]
    [InlineData("PostgreSQL")]
    [InlineData("SqlServer")]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-PGP-04")]
    public void BucketedAggregation_RowPolicy_StillApplied_PgSqlServer(string provider)
    {
        var (_, target, tsType) = provider == "SqlServer" ? Mssql() : Pg();
        var planned = Plan(provider, tsType, "ts", TimeBucketInterval.Day, "Europe/Berlin");
        var regionPolicy = TrinoSqlEngine.Governance.PolicyPredicate.Create(
            new TrinoSqlEngine.Ast.Nodes.BinaryExpression(
                new TrinoSqlEngine.Ast.Nodes.ColumnReference(new TrinoSqlEngine.Ast.Nodes.SqlQualifiedName(new[] { new TrinoSqlEngine.Ast.Nodes.SqlIdentifier("region", true) })),
                TrinoSqlEngine.Ast.Nodes.BinaryOperator.Equal,
                new TrinoSqlEngine.Ast.Nodes.PolicyParameterExpression("__pol_region", SqlParameterType.String)),
            new Dictionary<string, TrinoSqlEngine.Governance.PolicyValue> { ["__pol_region"] = new("t1", SqlParameterType.String) });

        var compiled = Compile(planned.Sql, target, tsType, regionPolicy);

        compiled.Sql.ShouldContain("region", Case.Insensitive);
        compiled.Parameters.Length.ShouldBeGreaterThan(0);
        compiled.Parameters.ToArray().ShouldContain(p => Equals(p.Value, "t1"));
    }

    [Fact]
    public void PlannedKey_ZoneWallDayBerlin_Issue449_CarriesOffset()
    {
        var spec = new TimeBucketSpecification("ts", TimeBucketInterval.Day, "Europe/Berlin");
        GovernedAggregationService.NormalizePlannedBucketKey(new DateTime(2026, 10, 6, 0, 0, 0), spec, TimeBucketKeyShape.ZoneWall)
            .ShouldBe("2026-10-06T00:00:00+02:00");
    }

    [Fact]
    public void PlannedKey_UtcInstantHour_ConvertsToZoneOffset()
    {
        var spec = new TimeBucketSpecification("ts", TimeBucketInterval.Hour, "Europe/Berlin");
        GovernedAggregationService.NormalizePlannedBucketKey(new DateTimeOffset(2026, 10, 25, 0, 0, 0, TimeSpan.Zero), spec, TimeBucketKeyShape.UtcInstant)
            .ShouldBe("2026-10-25T02:00:00+02:00");
        GovernedAggregationService.NormalizePlannedBucketKey(new DateTimeOffset(2026, 10, 25, 1, 0, 0, TimeSpan.Zero), spec, TimeBucketKeyShape.UtcInstant)
            .ShouldBe("2026-10-25T02:00:00+01:00");
    }

    [Fact]
    public void PlannedKey_DateColumn_IsYyyyMmDd()
    {
        var spec = new TimeBucketSpecification("d", TimeBucketInterval.Month, "Europe/Berlin");
        GovernedAggregationService.NormalizePlannedBucketKey(new DateOnly(2026, 10, 5), spec, TimeBucketKeyShape.Date)
            .ShouldBe("2026-10-05");
    }

    [Fact]
    public void PlannedTimeBucketKey_IsInvariantIsoText()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("de-DE");
            var dayUtc = new TimeBucketSpecification("ts", TimeBucketInterval.Day, "UTC");
            var dateBerlin = new TimeBucketSpecification("d", TimeBucketInterval.Month, "Europe/Berlin");

            GovernedAggregationService.NormalizePlannedBucketKey(new DateTime(2023, 1, 1, 0, 0, 0, DateTimeKind.Unspecified), dayUtc, TimeBucketKeyShape.ZoneWall).ShouldBe("2023-01-01T00:00:00+00:00");
            GovernedAggregationService.NormalizePlannedBucketKey(new DateTimeOffset(2023, 1, 1, 0, 0, 0, TimeSpan.Zero), dayUtc, TimeBucketKeyShape.ZoneWall).ShouldBe("2023-01-01T00:00:00+00:00");
            GovernedAggregationService.NormalizePlannedBucketKey(new DateOnly(2023, 1, 1), dateBerlin, TimeBucketKeyShape.Date).ShouldBe("2023-01-01");
            GovernedAggregationService.NormalizePlannedBucketKey(null, dayUtc, TimeBucketKeyShape.ZoneWall).ShouldBeNull();
            GovernedAggregationService.NormalizePlannedBucketKey("2023-01-01 00:00:00", dayUtc, TimeBucketKeyShape.ZoneWall).ShouldBe("2023-01-01T00:00:00+00:00");
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Theory]
    [InlineData("tr-TR")]
    [InlineData("de-DE")]
    [InlineData("ar-SA")]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-PGP-06")]
    public void PlannedTimeBucketKey_InvariantUnderTrTrAndDeDe_NoLogLeak(string culture)
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo(culture);
            var dayUtc = new TimeBucketSpecification("ts", TimeBucketInterval.Day, "UTC");
            foreach (var kind in new[] { DateTimeKind.Unspecified, DateTimeKind.Utc, DateTimeKind.Local })
            {
                GovernedAggregationService.NormalizePlannedBucketKey(new DateTime(2023, 12, 31, 23, 0, 0, kind), dayUtc, TimeBucketKeyShape.ZoneWall).ShouldBe("2023-12-31T23:00:00+00:00");
            }

            GovernedAggregationService.NormalizePlannedBucketKey(new DateTimeOffset(2023, 6, 1, 0, 0, 0, TimeSpan.FromHours(2)), dayUtc, TimeBucketKeyShape.ZoneWall).ShouldBe("2023-06-01T00:00:00+00:00");
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    public sealed class FailureMapperTests
    {
        private const string Sentinel = "SENTINEL-SELECT-secret-FROM-t";

        [Fact]
        [Trait("Category", "Security")]
        [Trait("SecurityCondition", "I389-T-03")]
        public void AggregateFailureMapper_MapsByType_NotMessage()
        {
            // A message that looks like another code must not change the code; derived types win over the generic base arm.
            AggregateFailureMapper.ForAggregate(new GatewayInvalidQueryException("AGGREGATION_PRIVACY_RESTRICTED " + Sentinel))!
                .Errors[0].Code.ShouldBe("AGGREGATION_ARGUMENT_INVALID");
            AggregateFailureMapper.ForAggregate(new Autheris.Application.Analytics.AggregationPrivacyRestrictedException())!
                .Errors[0].Code.ShouldBe("AGGREGATION_PRIVACY_RESTRICTED");
            AggregateFailureMapper.ForAggregate(new TrinoSqlEngine.Ast.Builder.AstBuildException("AGGREGATION_ARGUMENT_INVALID"))!
                .Errors[0].Code.ShouldBe("AGGREGATION_NOT_SUPPORTED");
            AggregateFailureMapper.ForAggregate(new InvalidOperationException("AGGREGATION_NOT_SUPPORTED " + Sentinel)).ShouldBeNull();
        }

        [Fact]
        [Trait("Category", "Security")]
        [Trait("SecurityCondition", "I389-T-04")]
        public void NotSupported_AstBuild_CompileNotSupported_DialectUnsupported_FixedMessage_NoDialectOrSecretEcho()
        {
            Exception[] errors =
            [
                new TrinoSqlEngine.Ast.Builder.AstBuildException(Sentinel),
                new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Dialect, Sentinel),
                new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.StatementClass, Sentinel),
                new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, Sentinel),
                new SqlTimeZoneException(GovernedSqlErrorCodes.FunctionUnsupportedDialect)
            ];

            var messages = errors.Select(e => AggregateFailureMapper.ForAggregate(e)!).ToList();

            messages.ShouldAllBe(m => m.Errors[0].Code == "AGGREGATION_NOT_SUPPORTED");
            messages.Select(m => m.Errors[0].Message).Distinct().Single().ShouldBe("The requested aggregation is not supported for this dataset.");
            messages.ShouldAllBe(m => !m.Errors[0].Message.Contains(Sentinel) && m.InnerException == null);
        }

        [Fact]
        [Trait("Category", "Security")]
        [Trait("SecurityCondition", "SEC-PGP-03")]
        public void AggregateFailureMapper_CompilerErrors_NoExceptionTextInResponse()
        {
            (Exception Error, string Code)[] errors =
            [
                (new TrinoSqlEngine.Ast.Builder.AstBuildException(Sentinel, new InvalidOperationException(Sentinel)), "AGGREGATION_NOT_SUPPORTED"),
                (new SqlTimeZoneException(GovernedSqlErrorCodes.TimeZoneInvalid), "AGGREGATION_ARGUMENT_INVALID"),
                (new SqlTimeZoneException(GovernedSqlErrorCodes.TimeZoneArgument), "AGGREGATION_ARGUMENT_INVALID"),
                (new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, Sentinel), "AGGREGATION_NOT_SUPPORTED")
            ];

            foreach (var (error, code) in errors)
            {
                var mapped = AggregateFailureMapper.ForAggregate(error);

                mapped.ShouldNotBeNull();
                mapped.Errors[0].Code.ShouldBe(code);
                mapped.Errors[0].Message.ShouldNotContain(Sentinel);
                mapped.Errors[0].Message.ShouldNotContain("SQL_TIMEZONE");
                mapped.Errors[0].Extensions!.Keys.ShouldBe(["code"]);
                mapped.InnerException.ShouldBeNull();
            }
        }

        [Fact]
        [Trait("Category", "Security")]
        [Trait("SecurityCondition", "SEC-PGP-03")]
        public void AggregateFailureMapper_TimeZoneUnavailable_IsTheOnlyUnavailableMapping()
        {
            var mapped = AggregateFailureMapper.ForAggregate(new SqlTimeZoneException(GovernedSqlErrorCodes.TimeZoneUnavailable));

            mapped!.Errors[0].Code.ShouldBe("UNAVAILABLE");
            mapped.Errors[0].Message.ShouldBe("The database is currently unavailable.");
        }

        [Fact]
        [Trait("Category", "Security")]
        public void AggregateFailureMapper_TimeBucketUnsupported_OwnCode_FixedMessage_NoColumnName()
        {
            var mapped = AggregateFailureMapper.ForAggregate(new AggregationTimeBucketUnsupportedException());
            mapped.ShouldNotBeNull();
            mapped.Errors[0].Code.ShouldBe("AGGREGATION_TIME_BUCKET_UNSUPPORTED");
            mapped.Errors[0].Message.ShouldBe("Time bucketing is not supported for this column.");
            mapped.Errors[0].Extensions!.Keys.ShouldBe(["code"]);
        }
    }
}
