namespace Autheris.Tests.Unit.Usage;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Middleware;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class UsageQuotaSecurityTests
{
    private static readonly Sid UserAlice = new("S-1-5-21-1000-1");
    private static readonly Sid GroupLow = new("S-1-5-21-1000-200");
    private static readonly Sid GroupHigh = new("S-1-5-21-1000-300");

    [Fact]
    public async Task Exceeded_returns_429_code_scope_and_retry_after()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 22, 30, 0, TimeSpan.Zero));
        var options = Options.Create(new UsageAccountingOptions
        {
            Quotas =
            [
                new UsageQuota
                {
                    Scope = UsageQuotaScope.User,
                    Subject = UserAlice.Value,
                    Period = UsageQuotaPeriod.Day,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 2m
                }
            ]
        });

        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var repo = new InMemoryQuotaUsageRepo
        {
            Snapshot = new UsageQuotaTenantSnapshot(
                [
                    new UsageQuotaSeriesEntry(
                        new DateOnly(2026, 6, 15),
                        UserAlice.Value,
                        "none",
                        string.Empty,
                        "pg",
                        Requests: 1,
                        Queries: 1,
                        RowsReturned: 10,
                        Bytes: 100,
                        DurationMs: 5,
                        AnalysisCost: 0,
                        SourceComputeMs: 0,
                        SourceComputeMeasured: 0,
                        SourceCostMicros: 0,
                        AllowCount: 1)
                ],
                new Dictionary<string, IReadOnlyList<Sid>>(StringComparer.Ordinal),
                [])
        };

        var quotaService = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);
        await quotaService.RefreshAsync();

        // One more unflushed request reaches limit (1 + 1 = 2)
        aggregator.Record(
            new UsageIdentity(UserAlice, new HashSet<Sid>()),
            DataSourceTransportFlags.Rest,
            caller: null,
            durationMs: 1,
            bytes: 10,
            statusCode: 200,
            facts: []);

        var body = new MemoryStream();
        var ctx = CreateHttpContext("/api/v1/query", UserAlice, new HashSet<Sid>(), body);
        bool nextCalled = false;
        var middleware = new UsageMeteringMiddleware(_ =>
        {
            nextCalled = true;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(ctx, aggregator, quotaService: quotaService);

        nextCalled.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        ctx.Response.Headers.RetryAfter.ToString().ShouldBe("5400"); // 1.5h until 2026-06-16T00:00:00Z

        body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(body);
        var root = doc.RootElement;
        root.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.UsageQuotaExceeded);
        root.GetProperty("scope").GetString().ShouldBe(UsageQuotaScope.User.ToString());
        root.GetProperty("metric").GetString().ShouldBe(UsageQuotaMetric.Requests.ToString());
        root.GetProperty("period").GetString().ShouldBe(UsageQuotaPeriod.Day.ToString());
        root.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(5400);

        var flushed = aggregator.Swap();
        flushed.Series.Values.Sum(v => v.DenyQuota).ShouldBe(1);
    }

    [Fact]
    public async Task Most_restrictive_group_quota_applies()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new UsageAccountingOptions
        {
            Quotas =
            [
                new UsageQuota
                {
                    Scope = UsageQuotaScope.Group,
                    Subject = GroupHigh.Value,
                    Period = UsageQuotaPeriod.Month,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 100m
                },
                new UsageQuota
                {
                    Scope = UsageQuotaScope.Group,
                    Subject = GroupLow.Value,
                    Period = UsageQuotaPeriod.Month,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 3m
                }
            ]
        });

        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var repo = new InMemoryQuotaUsageRepo();
        var quotaService = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);
        await quotaService.RefreshAsync();

        var userGroups = new HashSet<Sid> { GroupHigh, GroupLow };
        for (int i = 0; i < 3; i++)
        {
            aggregator.Record(
                new UsageIdentity(UserAlice, userGroups),
                DataSourceTransportFlags.Rest,
                caller: null,
                durationMs: 1,
                bytes: 10,
                statusCode: 200,
                facts: []);
        }

        var body = new MemoryStream();
        var ctx = CreateHttpContext("/api/v1/query", UserAlice, userGroups, body);
        var middleware = new UsageMeteringMiddleware(_ => Task.CompletedTask);
        await middleware.InvokeAsync(ctx, aggregator, quotaService: quotaService);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.UsageQuotaExceeded);
        doc.RootElement.GetProperty("scope").GetString().ShouldBe(UsageQuotaScope.Group.ToString());
        doc.RootElement.GetProperty("limit").GetDecimal().ShouldBe(3m);
    }

    [Fact]
    public async Task Stale_totals_fail_closed_503_for_quota_subjects()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new UsageAccountingOptions
        {
            QuotaStalenessSeconds = 60,
            Quotas =
            [
                new UsageQuota
                {
                    Scope = UsageQuotaScope.Global,
                    Subject = "*",
                    Period = UsageQuotaPeriod.Day,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 100m
                }
            ]
        });

        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var repo = new InMemoryQuotaUsageRepo();
        var quotaService = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);

        await quotaService.RefreshAsync();

        // Advance beyond QuotaStalenessSeconds (60s) and simulate outage on refresh
        clock.Advance(TimeSpan.FromSeconds(61));
        repo.ThrowOnQuery = new InvalidOperationException("DB unreachable");
        await quotaService.RefreshAsync();

        var body = new MemoryStream();
        var ctx = CreateHttpContext("/api/v1/query", UserAlice, new HashSet<Sid>(), body);
        bool nextCalled = false;
        var middleware = new UsageMeteringMiddleware(_ =>
        {
            nextCalled = true;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(ctx, aggregator, quotaService: quotaService);

        nextCalled.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        ctx.Response.Headers.RetryAfter.ToString().ShouldBe("30");

        body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.UsageQuotaUnavailable);
    }

    [Fact]
    public async Task Callers_without_quota_unaffected_by_store_outage()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new UsageAccountingOptions
        {
            QuotaStalenessSeconds = 60,
            Quotas =
            [
                new UsageQuota
                {
                    Scope = UsageQuotaScope.User,
                    Subject = "S-1-5-21-1000-999",
                    Period = UsageQuotaPeriod.Day,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 100m
                }
            ]
        });

        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var repo = new InMemoryQuotaUsageRepo { ThrowOnQuery = new InvalidOperationException("DB unreachable") };
        var quotaService = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);
        await quotaService.RefreshAsync();

        var body = new MemoryStream();
        var ctx = CreateHttpContext("/api/v1/query", UserAlice, new HashSet<Sid>(), body);
        bool nextCalled = false;
        var middleware = new UsageMeteringMiddleware(c =>
        {
            nextCalled = true;
            c.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(ctx, aggregator, quotaService: quotaService);

        nextCalled.ShouldBeTrue();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/me/usage", true)]
    [InlineData("/api/v1/me/usage/", true)]
    [InlineData("/api/v1/me/2fa/enroll", false)]
    [InlineData("/api/v1/me/inbox", false)]
    [InlineData("/api/v1/me/limits", false)]
    [InlineData("/api/v1/me/usage/x", false)]
    [InlineData("/api/v1/usage/me", false)]
    [InlineData("/api/v1/usage/report", false)]
    public async Task QuotaExemption_OnlyMeUsage(string path, bool exempt)
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new UsageAccountingOptions
        {
            Quotas =
            [
                new UsageQuota
                {
                    Scope = UsageQuotaScope.User,
                    Subject = UserAlice.Value,
                    Period = UsageQuotaPeriod.Day,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 1m
                }
            ]
        });

        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var repo = new InMemoryQuotaUsageRepo();
        var quotaService = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);
        await quotaService.RefreshAsync();

        aggregator.Record(
            new UsageIdentity(UserAlice, new HashSet<Sid>()),
            DataSourceTransportFlags.Rest,
            caller: null,
            durationMs: 1,
            bytes: 10,
            statusCode: 200,
            facts: []);

        var body = new MemoryStream();
        var ctx = CreateHttpContext(path, UserAlice, new HashSet<Sid>(), body);
        bool nextCalled = false;
        var middleware = new UsageMeteringMiddleware(c =>
        {
            nextCalled = true;
            c.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(ctx, aggregator, quotaService: quotaService);

        nextCalled.ShouldBe(exempt);
        ctx.Response.StatusCode.ShouldBe(exempt ? StatusCodes.Status200OK : StatusCodes.Status429TooManyRequests);
    }

    [Fact]
    public async Task Soft_limit_emits_warning_header_and_allows_request()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new UsageAccountingOptions
        {
            Quotas =
            [
                new UsageQuota
                {
                    Scope = UsageQuotaScope.BillingGroup,
                    Subject = GroupLow.Value,
                    Period = UsageQuotaPeriod.Month,
                    Metric = UsageQuotaMetric.CostUnits,
                    Limit = 10m,
                    SoftLimitRatio = 0.8,
                    UnitLabel = "credits"
                }
            ],
            BillingGroups = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
            {
                [UsageAttribution.BillingGroupsKey] = [GroupLow.Value]
            }
        });

        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var repo = new InMemoryQuotaUsageRepo
        {
            Snapshot = new UsageQuotaTenantSnapshot(
                [
                    new UsageQuotaSeriesEntry(
                        new DateOnly(2026, 6, 10),
                        UserAlice.Value,
                        "gs-1",
                        GroupLow.Value,
                        "pg",
                        Requests: 8,
                        Queries: 8,
                        RowsReturned: 0,
                        Bytes: 0,
                        DurationMs: 0,
                        AnalysisCost: 0,
                        SourceComputeMs: 0,
                        SourceComputeMeasured: 0,
                        SourceCostMicros: 0,
                        AllowCount: 8)
                ],
                new Dictionary<string, IReadOnlyList<Sid>>(StringComparer.Ordinal),
                [
                    new UsageTariffVersion(
                        "pg",
                        1,
                        new DateOnly(2026, 6, 1),
                        null,
                        BasePerQuery: 1m,
                        PerRow: 0m,
                        PerMib: 0m,
                        PerComputeSecond: 0m,
                        PerAnalysisCost: 0m,
                        SourceCostFactor: 0m,
                        SourceCostUnit: null,
                        UnitLabel: "credits",
                        ComputeBasis: 0,
                        CreatedBy: "admin",
                        CreatedAt: new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero),
                        Reason: "test")
                ])
        };

        var quotaService = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);
        await quotaService.RefreshAsync();

        var body = new MemoryStream();
        var ctx = CreateHttpContext("/api/v1/query", UserAlice, new HashSet<Sid> { GroupLow }, body);
        var middleware = new UsageMeteringMiddleware(c =>
        {
            c.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(ctx, aggregator, quotaService: quotaService);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        ctx.Response.Headers["X-Usage-Quota-Warning"].ToString().ShouldBe("BillingGroup;CostUnits");
    }

    [Fact]
    public async Task OpaqueSidsDifferingOnlyByCase_DoNotCrossMatchQuotas()
    {
        var opaqueUserUpper = new Sid("opaque-User-AbC");
        var opaqueUserLower = new Sid("opaque-user-abc");
        var opaqueGroupUpper = new Sid("opaque-Group-XyZ");
        var opaqueGroupLower = new Sid("opaque-group-xyz");

        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new UsageAccountingOptions
        {
            Quotas =
            [
                new UsageQuota
                {
                    Scope = UsageQuotaScope.User,
                    Subject = opaqueUserUpper.Value,
                    Period = UsageQuotaPeriod.Day,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 1m
                },
                new UsageQuota
                {
                    Scope = UsageQuotaScope.Group,
                    Subject = opaqueGroupUpper.Value,
                    Period = UsageQuotaPeriod.Day,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 1m
                }
            ]
        });

        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var repo = new InMemoryQuotaUsageRepo();
        var quotaService = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);
        await quotaService.RefreshAsync();

        // Record usage against the exact-case principal; the quota limit (1) is now reached for exact match.
        aggregator.Record(
            new UsageIdentity(opaqueUserUpper, new HashSet<Sid> { opaqueGroupUpper }),
            DataSourceTransportFlags.Rest,
            caller: null,
            durationMs: 1,
            bytes: 10,
            statusCode: 200,
            facts: []);

        quotaService.Evaluate(new UsageIdentity(opaqueUserUpper, new HashSet<Sid>())).Kind
            .ShouldBe(UsageQuotaDecisionKind.Exceeded);
        quotaService.Evaluate(new UsageIdentity(new Sid("other-user"), new HashSet<Sid> { opaqueGroupUpper })).Kind
            .ShouldBe(UsageQuotaDecisionKind.Exceeded);

        // Differing case on opaque user/group SIDs must NOT match the quota rule.
        quotaService.Evaluate(new UsageIdentity(opaqueUserLower, new HashSet<Sid> { opaqueGroupLower })).Kind
            .ShouldBe(UsageQuotaDecisionKind.Allow);
    }

    [Fact]
    public async Task GroupQuotaOnGroupBeyondTruncationLimit_IsStillEnforced()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var groups = new HashSet<Sid>();
        for (int i = 0; i < 300; i++)
        {
            groups.Add(new Sid($"S-1-5-21-999999999-888888888-777777777-{1000 + i:D4}"));
        }

        var group290 = new Sid("S-1-5-21-999999999-888888888-777777777-1290");
        var options = Options.Create(new UsageAccountingOptions
        {
            MaxGroupsPerUser = 256,
            Quotas =
            [
                new UsageQuota
                {
                    Scope = UsageQuotaScope.Group,
                    Subject = group290.Value,
                    Period = UsageQuotaPeriod.Day,
                    Metric = UsageQuotaMetric.Requests,
                    Limit = 2m
                }
            ]
        });

        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var repo = new InMemoryQuotaUsageRepo();
        var quotaService = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);
        await quotaService.RefreshAsync();

        var middleware = new UsageMeteringMiddleware(c =>
        {
            c.Response.StatusCode = StatusCodes.Status200OK;
            return Task.CompletedTask;
        });

        // First two requests consume the quota for group #290 (beyond the 256-group truncation cut-off).
        for (int i = 0; i < 2; i++)
        {
            var body = new MemoryStream();
            var ctx = CreateHttpContext("/api/v1/query", UserAlice, groups, body);
            await middleware.InvokeAsync(ctx, aggregator, quotaService: quotaService);
            ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        }

        // Third request must fail with 429 because group #290 cannot be escaped via 256-group truncation.
        var deniedBody = new MemoryStream();
        var deniedCtx = CreateHttpContext("/api/v1/query", UserAlice, groups, deniedBody);
        await middleware.InvokeAsync(deniedCtx, aggregator, quotaService: quotaService);

        deniedCtx.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        deniedBody.Position = 0;
        using var doc = await JsonDocument.ParseAsync(deniedBody);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.UsageQuotaExceeded);
        doc.RootElement.GetProperty("scope").GetString().ShouldBe(UsageQuotaScope.Group.ToString());
    }

    private static UsageQuotaSeriesEntry Row(DateOnly day, Sid user, long requests, string groupSet = "none") =>
        new(day, user.Value, groupSet, string.Empty, "pg", requests, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    private static UsageQuota Quota(UsageQuotaScope scope, string subject, UsageQuotaPeriod period, decimal limit) =>
        new() { Scope = scope, Subject = subject, Period = period, Metric = UsageQuotaMetric.Requests, Limit = limit };

    private static UsageQuotaDecisionKind Evaluate(UsageQuotaService service, params Sid[] groups) =>
        service.Evaluate(new UsageIdentity(UserAlice, groups.ToHashSet())).Kind;

    [Fact]
    public async Task Refresh_reads_the_earlier_days_of_the_month_only_from_time_to_time()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var options = Options.Create(new UsageAccountingOptions { Quotas = [Quota(UsageQuotaScope.User, "*", UsageQuotaPeriod.Month, 10m)] });
        var today = new DateOnly(2026, 6, 15);
        var repo = new InMemoryQuotaUsageRepo
        {
            Snapshot = UsageQuotaTenantSnapshot.Empty with { Series = [Row(new DateOnly(2026, 6, 2), UserAlice, 6), Row(today.AddDays(-1), UserAlice, 2), Row(today, UserAlice, 1)] }
        };
        var service = new UsageQuotaService(repo, new UsageAggregator(options, timeProvider: clock), options, timeProvider: clock);

        for (int i = 0; i < 4; i++)
        {
            await service.RefreshAsync();
            clock.Advance(TimeSpan.FromSeconds(15));
        }

        var earlier = (new DateOnly(2026, 6, 1), new DateOnly(2026, 6, 13));
        repo.Reads.Count(r => r == earlier).ShouldBe(1);
        repo.Reads.Where(r => r != earlier).ShouldBe(Enumerable.Repeat((today.AddDays(-1), today), 4));
        Evaluate(service).ShouldBe(UsageQuotaDecisionKind.AllowWithWarning, "6 + 2 + 1 of 10");

        // a correction of an earlier day counts after the interval, new usage of today with the next refresh
        repo.Snapshot = repo.Snapshot with { Series = [.. repo.Snapshot.Series, Row(today, UserAlice, 1)] };
        await service.RefreshAsync();
        Evaluate(service).ShouldBe(UsageQuotaDecisionKind.Exceeded);

        repo.Snapshot = repo.Snapshot with { Series = [Row(today, UserAlice, 1)] };
        clock.Advance(UsageQuotaService.EarlierDaysInterval);
        await service.RefreshAsync();
        Evaluate(service).ShouldBe(UsageQuotaDecisionKind.Allow);
        repo.Reads.Count(r => r == earlier).ShouldBe(2);
    }

    [Fact]
    public async Task Changed_tariff_prices_the_earlier_days_again_with_the_next_refresh()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var quota = Quota(UsageQuotaScope.Global, "*", UsageQuotaPeriod.Month, 10m);
        (quota.Metric, quota.UnitLabel) = (UsageQuotaMetric.CostUnits, "Credits");
        var options = Options.Create(new UsageAccountingOptions { Quotas = [quota] });
        UsageTariffVersion Tariff(int version, decimal perQuery) => new(
            "*", version, new DateOnly(2026, 6, 1), null, perQuery, 0m, 0m, 0m, 0m, 0m, null, "credits", 0, "admin", DateTimeOffset.UnixEpoch, "test");
        var repo = new InMemoryQuotaUsageRepo
        {
            Snapshot = UsageQuotaTenantSnapshot.Empty with { Series = [Row(new DateOnly(2026, 6, 2), UserAlice, 5) with { Queries = 5, AllowCount = 5 }], Tariffs = [Tariff(1, 1m)] }
        };
        var service = new UsageQuotaService(repo, new UsageAggregator(options, timeProvider: clock), options, timeProvider: clock);
        await service.RefreshAsync();
        Evaluate(service).ShouldBe(UsageQuotaDecisionKind.Allow);

        repo.Snapshot = repo.Snapshot with { Tariffs = [Tariff(2, 2m)] };
        await service.RefreshAsync();

        Evaluate(service).ShouldBe(UsageQuotaDecisionKind.Exceeded);
    }

    [Fact]
    public async Task Day_quota_starts_over_at_midnight_before_the_next_refresh_and_the_month_goes_on()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 23, 59, 50, TimeSpan.Zero));
        var repo = new InMemoryQuotaUsageRepo { Snapshot = UsageQuotaTenantSnapshot.Empty with { Series = [Row(new DateOnly(2026, 6, 15), UserAlice, 5)] } };
        UsageQuotaService Create(UsageQuotaPeriod period)
        {
            var options = Options.Create(new UsageAccountingOptions { Quotas = [Quota(UsageQuotaScope.User, UserAlice.Value, period, 5m)] });
            return new UsageQuotaService(repo, new UsageAggregator(options, timeProvider: clock), options, timeProvider: clock);
        }

        var (day, month) = (Create(UsageQuotaPeriod.Day), Create(UsageQuotaPeriod.Month));
        await day.RefreshAsync();
        await month.RefreshAsync();
        (Evaluate(day), Evaluate(month)).ShouldBe((UsageQuotaDecisionKind.Exceeded, UsageQuotaDecisionKind.Exceeded));

        clock.Advance(TimeSpan.FromSeconds(20));

        (Evaluate(day), Evaluate(month)).ShouldBe((UsageQuotaDecisionKind.Allow, UsageQuotaDecisionKind.Exceeded));
    }

    [Fact]
    public async Task Quota_for_every_group_counts_each_group_on_its_own_across_all_members()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 6, 15, 12, 0, 0, TimeSpan.Zero));
        var today = new DateOnly(2026, 6, 15);
        var options = Options.Create(new UsageAccountingOptions { Quotas = [Quota(UsageQuotaScope.Group, "*", UsageQuotaPeriod.Day, 5m)] });
        var repo = new InMemoryQuotaUsageRepo
        {
            Snapshot = UsageQuotaTenantSnapshot.Empty with
            {
                Series = [Row(today, new Sid("S-1-5-21-1000-2"), 3, "both"), Row(today, new Sid("S-1-5-21-1000-3"), 1, "low")],
                GroupSets = new Dictionary<string, IReadOnlyList<Sid>> { ["both"] = [GroupLow, GroupHigh], ["low"] = [GroupLow] }
            }
        };
        var aggregator = new UsageAggregator(options, timeProvider: clock);
        var service = new UsageQuotaService(repo, aggregator, options, timeProvider: clock);
        await service.RefreshAsync();
        Evaluate(service, GroupHigh, GroupLow).ShouldBe(UsageQuotaDecisionKind.AllowWithWarning, "4 of 5 for the group with the highest usage");

        aggregator.Record(new UsageIdentity(new Sid("S-1-5-21-1000-3"), new HashSet<Sid> { GroupLow }), DataSourceTransportFlags.Rest, null, 1, 10, 200, []);

        Evaluate(service, GroupHigh, GroupLow).ShouldBe(UsageQuotaDecisionKind.Exceeded);
        Evaluate(service, GroupHigh).ShouldBe(UsageQuotaDecisionKind.Allow);
    }

    private static DefaultHttpContext CreateHttpContext(
        string path,
        Sid userSid,
        IReadOnlySet<Sid> groups,
        Stream responseBody)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = path;
        context.Response.Body = responseBody;
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = userSid,
            GroupSids = groups,
            Roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            AuthenticationScheme = "Bearer",
            IsAuthenticated = true
        };
        return context;
    }

    private sealed class InMemoryQuotaUsageRepo : IUsageRepository
    {
        public UsageQuotaTenantSnapshot Snapshot { get; set; } = UsageQuotaTenantSnapshot.Empty;
        public Exception? ThrowOnQuery { get; set; }
        public List<(DateOnly From, DateOnly To)> Reads { get; } = [];

        public Task<UsageQuotaTenantSnapshot> GetQuotaSnapshotAsync(
            DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default)
        {
            if (ThrowOnQuery is not null) throw ThrowOnQuery;
            Reads.Add((fromUtc, toUtc));
            return Task.FromResult(Snapshot with { Series = [.. Snapshot.Series.Where(e => e.DayUtc >= fromUtc && e.DayUtc <= toUtc)] });
        }

        public Task AccumulateAsync(UsageGenerationSnapshot snapshot, CancellationToken ct = default) => Task.CompletedTask;
        public Task<UsageReportPage> QueryAsync(UsageReportQuery query, CancellationToken ct = default) => Task.FromResult(new UsageReportPage([], null));
        public Task<int> PurgeAsync(DateOnly cutoffExclusive, int batchSize = 10_000, CancellationToken ct = default) => Task.FromResult(0);
        public Task<int> EraseUserAsync(string userKey, CancellationToken ct = default) => Task.FromResult(0);
        public Task<IReadOnlyList<UsageTariffVersion>> GetTariffsAsync(DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<UsageTariffVersion>>([]);
        public Task<UsageTariffVersion> AddTariffVersionAsync(UsageTariffVersion tariff, int? expectedLatestVersion, CancellationToken ct = default) => Task.FromResult(tariff);
        public Task<UsageGrantRefRecord?> GetGrantRefAsync(string grantId, CancellationToken ct = default) => Task.FromResult<UsageGrantRefRecord?>(null);
        public Task<IReadOnlyList<ConsumerAppDailySummary>> QueryConsumerAppDailyAsync(TableIdentifier t, DateTimeOffset f, DateTimeOffset to, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ConsumerAppDailySummary>>([]);
        public Task<IReadOnlyDictionary<string, int>> QueryDistinctActorCountsAsync(TableIdentifier t, DateTimeOffset f, DateTimeOffset to, CancellationToken ct = default) => Task.FromResult<IReadOnlyDictionary<string, int>>(new Dictionary<string, int>());
    }

    private sealed class MutableTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }
}
