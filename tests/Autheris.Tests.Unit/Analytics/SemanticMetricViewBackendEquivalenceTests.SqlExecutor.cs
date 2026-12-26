namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed partial class SemanticMetricViewBackendEquivalenceTests
{
    private sealed class RecordingSqlExecutor(GovernedSqlRewriter rewriter) : IGovernedSqlExecutionService
    {
        public List<string> CompiledSqls { get; } = [];
        public List<OrderRow> Orders { get; set; } = OrdersData;
        public List<CustomerRow> Customers { get; set; } = CustomersData;

        public async Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            CancellationToken ct = default)
        {
            var rewrite = await rewriter.RewriteCoreAsync(
                request.Sql,
                user,
                request.DataSourceName,
                dmlContext: null,
                ct,
                plannedTableRead: request.PlannedTableRead,
                transport: request.Transport,
                plannedTableDecisions: request.PlannedTableDecisions,
                plannedMinGroupSize: request.PlannedMinGroupSize,
                plannedMetricViewRowReadEquivalent: request.PlannedMetricViewRowReadEquivalent,
                plannedSmallGroupsReturned: request.PlannedSmallGroupsReturned).ConfigureAwait(false);
            var compiled = rewrite.Compiled.Sql;
            CompiledSqls.Add(compiled);
            return SelectedOnly(ThroughGroupSizeReader(EvaluateInMemory(compiled, request.Parameters, rewrite.Compiled.Parameters), rewrite), compiled);
        }

        /// <summary>The group count is part of the rows only when the statement selects it.</summary>
        private static GovernedSqlResult SelectedOnly(GovernedSqlResult result, string sql)
        {
            const string GroupCount = "__autheris_group_count";
            return sql.Contains(GroupCount, StringComparison.Ordinal)
                ? result
                : result with
                {
                    Columns = [.. result.Columns.Where(static c => c != GroupCount)],
                    Rows = [.. result.Rows.Select(static r => (IReadOnlyDictionary<string, object?>)r.Where(static kv => kv.Key != GroupCount).ToDictionary(StringComparer.OrdinalIgnoreCase))]
                };
        }

        /// <summary>What production does to the source rows: a statement with the hidden count measure passes the group size reader.</summary>
        private static GovernedSqlResult ThroughGroupSizeReader(GovernedSqlResult source, Autheris.Application.Sql.Internal.GovernedRewrite rewrite)
        {
            if (rewrite.MetricViewHiddenCountAlias is not { } alias || source.Rows.Count == 0)
            {
                return source;
            }

            var columns = source.Columns.ToList();
            using var table = new System.Data.DataTable();
            foreach (var column in columns)
            {
                table.Columns.Add(column, typeof(object));
            }

            var hidden = table.Columns.Add(alias, typeof(long)).Ordinal;
            foreach (var row in source.Rows)
            {
                table.Rows.Add([.. columns.Select(c => row[c] ?? DBNull.Value), row["__autheris_group_count"]]);
            }

            using var reader = new MetricViewGroupSizeDataReader(table.CreateDataReader(), hidden, rewrite.MetricViewMinGroupSize);
            var kept = new List<IReadOnlyDictionary<string, object?>>();
            while (reader.Read())
            {
                kept.Add(columns.Select((c, i) => (c, Value: reader.GetValue(i))).ToDictionary(x => x.c, x => (object?)x.Value, StringComparer.OrdinalIgnoreCase));
            }

            return new GovernedSqlResult(source.OriginalSql, columns, kept, kept.Count, 1);
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            Task.CompletedTask;

        private static bool HasParam(
            IReadOnlyDictionary<string, object?>? reqParams,
            IReadOnlyList<TrinoSqlEngine.Ast.Emit.BoundParameter>? compiledParams,
            string expected) =>
            (reqParams is not null && reqParams.Values.Any(v => string.Equals(v?.ToString(), expected, StringComparison.OrdinalIgnoreCase))) ||
            (compiledParams is not null && compiledParams.Any(p => string.Equals(p.Value?.ToString(), expected, StringComparison.OrdinalIgnoreCase)));

        private GovernedSqlResult EvaluateInMemory(
            string sql,
            IReadOnlyDictionary<string, object?>? reqParams,
            IReadOnlyList<TrinoSqlEngine.Ast.Emit.BoundParameter>? compiledParams)
        {
            var joined = from o in Orders
                         join c in Customers on o.CustomerId equals c.CustomerId
                         select (Order: o, Customer: c);

            if (sql.Contains("= 'completed'", StringComparison.OrdinalIgnoreCase) ||
                HasParam(reqParams, compiledParams, "completed"))
            {
                joined = joined.Where(x => x.Order.Status == "completed");
            }

            if (sql.Contains("= 'EU'", StringComparison.OrdinalIgnoreCase) ||
                HasParam(reqParams, compiledParams, "EU"))
            {
                joined = joined.Where(x => x.Customer.Region == "EU");
            }

            if (sql.Contains("= 'gold'", StringComparison.OrdinalIgnoreCase) ||
                HasParam(reqParams, compiledParams, "gold"))
            {
                joined = joined.Where(x => x.Customer.Tier == "gold");
            }

            // The governed derived tables project only the columns a statement reads (#1681), so the tier column no longer shows up in
            // every statement: a GROUP BY on it (either quoting style) marks the tier grouping.
            bool hasTier = System.Text.RegularExpressions.Regex.IsMatch(sql, @"GROUP BY [^\n]*[\[""]tier[\]""]", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            bool hasRegion = sql.Contains("region", StringComparison.OrdinalIgnoreCase) && !hasTier;
            bool hasMonth = sql.Contains("DATE_TRUNC('month'", StringComparison.OrdinalIgnoreCase) ||
                            sql.Contains("DATETRUNC(month", StringComparison.OrdinalIgnoreCase) ||
                            sql.Contains("order_date__month", StringComparison.OrdinalIgnoreCase) ||
                            sql.Contains("order_date_month", StringComparison.OrdinalIgnoreCase);
            bool hasDay = sql.Contains("DATE_TRUNC('day'", StringComparison.OrdinalIgnoreCase) ||
                          sql.Contains("DATETRUNC(day", StringComparison.OrdinalIgnoreCase) ||
                          sql.Contains("order_date__day", StringComparison.OrdinalIgnoreCase);

            var outRows = new List<IReadOnlyDictionary<string, object?>>();
            if (hasTier)
            {
                foreach (var g in joined.GroupBy(x => x.Customer.Tier))
                {
                    outRows.Add(BuildRow(sql, g.Select(x => x.Order).ToList(), ("tier", g.Key)));
                }
            }
            else if (hasRegion && hasMonth)
            {
                foreach (var g in joined.GroupBy(x => (x.Customer.Region, Month: new DateOnly(x.Order.OrderDate.Year, x.Order.OrderDate.Month, 1))))
                {
                    outRows.Add(BuildRow(
                        sql,
                        g.Select(x => x.Order).ToList(),
                        ("customer__region", g.Key.Region),
                        ("region", g.Key.Region),
                        ("order_date__month", g.Key.Month),
                        ("order_date_month", g.Key.Month)));
                }
            }
            else if (hasDay)
            {
                foreach (var g in joined.GroupBy(x => x.Order.OrderDate))
                {
                    outRows.Add(BuildRow(sql, g.Select(x => x.Order).ToList(), ("order_date__day", g.Key)));
                }
            }
            else if (hasRegion)
            {
                foreach (var g in joined.GroupBy(x => x.Customer.Region))
                {
                    outRows.Add(BuildRow(sql, g.Select(x => x.Order).ToList(), ("customer__region", g.Key), ("region", g.Key)));
                }
            }

            if (sql.Contains("ORDER BY \"total_revenue\" DESC", StringComparison.OrdinalIgnoreCase))
            {
                outRows = outRows.OrderByDescending(r => Convert.ToDecimal(r["total_revenue"])).ToList();
            }

            var cols = outRows.Count > 0 ? outRows[0].Keys.ToList() : [];
            return new GovernedSqlResult(sql, cols, outRows, outRows.Count, 1);
        }

        private static IReadOnlyDictionary<string, object?> BuildRow(
            string sql,
            List<OrderRow> orders,
            params (string Key, object? Val)[] dims)
        {
            var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var (k, v) in dims)
            {
                row[k] = v;
            }

            if (sql.Contains("total_revenue", StringComparison.OrdinalIgnoreCase))
            {
                row["total_revenue"] = orders.Sum(o => o.NetAmount);
            }

            if (sql.Contains("order_count", StringComparison.OrdinalIgnoreCase))
            {
                row["order_count"] = (long)orders.Count;
            }

            if (sql.Contains("discount_total", StringComparison.OrdinalIgnoreCase) || sql.Contains("legacy_discount", StringComparison.OrdinalIgnoreCase))
            {
                row["legacy_discount"] = orders.Sum(o => o.Discount);
                row["discount_total"] = orders.Sum(o => o.Discount);
            }

            row["__autheris_group_count"] = (long)orders.Count;
            return row;
        }
    }
}
