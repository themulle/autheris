namespace Autheris.Application.Sql.Functions;

using Autheris.Domain.Model;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.TimeZones;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Functions;

/// <summary>
/// Resolves function listings. Sources go through the SHOW TABLES visibility pipeline; the listing itself depends only on the dialect
/// combination and the live <c>AdditionalAllowedFunctions</c>, never on the caller.
/// </summary>
public sealed class WebSqlFunctionReferenceService : IWebSqlFunctionReferenceService
{
    private readonly ITableMetadataRepository _tables;
    private readonly IConsentRepository? _consents;
    private readonly IDiscoveryService _discovery;
    private readonly IAccessDecisionPoint _decisionPoint;
    private readonly IOptionsMonitor<GatewayOptions> _options;
    private readonly ITimeZoneConversionState? _timeZoneState;
    private readonly IIndividualGrantLimits _grantLimits;
    private readonly Autheris.Application.DataSources.IDataSourceOptionsResolver? _liveEnablement;

    public WebSqlFunctionReferenceService(
        ITableMetadataRepository tables,
        IDiscoveryService discovery,
        IAccessDecisionPoint decisionPoint,
        IOptionsMonitor<GatewayOptions> options,
        IConsentRepository? consents = null,
        ITimeZoneConversionState? timeZoneState = null,
        IIndividualGrantLimits? individualGrantLimits = null,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? liveEnablement = null)
    {
        _liveEnablement = liveEnablement;
        _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;
        _tables = tables ?? throw new ArgumentNullException(nameof(tables));
        _discovery = discovery ?? throw new ArgumentNullException(nameof(discovery));
        _decisionPoint = decisionPoint ?? throw new ArgumentNullException(nameof(decisionPoint));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _consents = consents;
        _timeZoneState = timeZoneState;
    }

    public async Task<SqlFunctionSet> ResolveAsync(IReadOnlyList<string> sources, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(user);
        var options = _options.CurrentValue;
        if (sources.Count == 0)
        {
            return BuildSet(sources, null, options.WebSql?.AdditionalAllowedFunctions, _timeZoneState);
        }

        var shapes = await TrinoMetadataQueryHandler.ResolveVisibleSourcesAsync(
            sources, user, tenantId, _tables, _consents, options, new TrinoMetadataVisibility(_discovery, _decisionPoint, _grantLimits), ct,
            _liveEnablement).ConfigureAwait(false);
        return BuildSet(sources, shapes, options.WebSql?.AdditionalAllowedFunctions, _timeZoneState);
    }

    public async Task<GovernedSqlResult> ShowAsync(string sql, ClaimsPrincipal user, TenantId tenantId, int? rowLimit, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(sql);
        // Same refusal as any unparsable statement: this method is only reached for an exact SHOW FUNCTIONS.
        if (!TrinoMetadataQueryHandler.TryParseShowFunctions(NormalizeForParse(sql), out var sources, out var like))
        {
            throw new ArgumentException("The statement is not SHOW FUNCTIONS.", nameof(sql));
        }

        var set = await ResolveAsync(sources, user, tenantId, ct).ConfigureAwait(false);
        return TrinoMetadataQueryHandler.ShowFunctionsResult(sql, set, like, rowLimit);
    }

    private static string NormalizeForParse(string sql) => TrinoMetadataQueryHandler.NormalizeForFunctions(sql);

    /// <summary>
    /// Maps the visible shape of the named sources to a context and resolves it. One source on one SQL dialect and nothing else is a single
    /// source; every other combination (several sources, non-SQL tables) is treated as federated.
    /// </summary>
    internal static SqlFunctionSet BuildSet(
        IReadOnlyList<string> sources,
        IReadOnlyDictionary<string, TrinoMetadataQueryHandler.VisibleSourceShape>? shapes,
        IReadOnlyCollection<string>? additionalAllowedFunctions,
        ITimeZoneConversionState? timeZoneState)
    {
        var admitted = SqlDialectMapper.AdmittedDialects.Select(SqlDialectMapper.ToTargetDialect).ToArray();
        SqlFunctionContext context;
        if (sources.Count == 0 || shapes is null || shapes.Count == 0)
        {
            context = new SqlFunctionContext.CoreOnly();
        }
        else if (shapes.Count == 1 && shapes.Values.First() is { HasOtherTables: false, SqlDialects.Count: 1 } one)
        {
            context = new SqlFunctionContext.SingleSource(one.SqlDialects.First());
        }
        else
        {
            context = new SqlFunctionContext.Combination([.. shapes.Values.SelectMany(static s => s.SqlDialects).Distinct()]);
        }

        return SqlFunctionScopeResolver.Resolve(context, admitted, additionalAllowedFunctions, IsTimeZoneConversionAvailable(context, admitted, timeZoneState));
    }

    /// <summary>
    /// Whether <c>convert_timezone</c> can run in <paramref name="context"/>, decided as execution decides it: a single source on its own dialect,
    /// a combination on the federated engine (DuckDB). Without a source only a function every admitted dialect runs could be listed.
    /// </summary>
    internal static bool IsTimeZoneConversionAvailable(SqlFunctionContext context, IReadOnlyList<TargetSqlDialect> admitted, ITimeZoneConversionState? timeZoneState)
    {
        if (timeZoneState is null)
        {
            return false;
        }

        return context switch
        {
            SqlFunctionContext.SingleSource single => timeZoneState.IsAvailable(single.Dialect),
            SqlFunctionContext.Combination => timeZoneState.IsAvailable(TargetSqlDialect.DuckDb),
            _ => admitted.All(timeZoneState.IsAvailable),
        };
    }
}
