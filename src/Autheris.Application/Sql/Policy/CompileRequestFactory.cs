namespace Autheris.Application.Sql.Policy;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Security;
using Autheris.Domain.Options;
using TrinoSqlEngine;

/// <summary>
/// WP-X0l: builds the immutable <see cref="CompileRequest"/> that replaces the mutable <c>RlsOptions</c> bag of
/// <c>GovernedSqlRewriter</c> (every switch of the former options has exactly one counterpart here, or is fixed by the compiler).
/// </summary>
public static class CompileRequestFactory
{
    /// <summary>
    /// The expansion factor of every governed compile (no option governs it). It is set explicitly on the request below and read
    /// by the key-set stage input (D-WPC-1), so the text budget of the stage and the compiler cannot drift. A test pins it to the engine default
    /// and to <see cref="CompileLimits.MaxExpansionFactorLimit"/>.
    /// </summary>
    public const int DefaultMaxExpansionFactor = 64;

    /// <param name="policy">The assembled policy; its DML guards must be <see cref="DmlGuardOptions.Strict"/> (CR-ADG-38).</param>
    /// <param name="options">The WebSQL options (validated here; the governed switches are not configurable per request).</param>
    /// <param name="clientNulls">The value-free names of the referenced scalar client parameters whose value is null; part of the template cache key.</param>
    /// <param name="clientLists">The value-free shapes of the client lists the statement references; part of the template cache key.</param>
    /// <param name="timeZoneConversionAvailable">the node proved the conversion for<paramref name="dialect"/>; the default is false (fail closed).</param>
    /// <param name="gatewayLikePatternParameters">Aliases of the gateway-owned parameters of a planned read; the only non-literal SQL Server LIKE patterns admitted.</param>
    /// <param name="isDml">The statement is DML: the DML statement classes are permitted (the dialect capability entry still decides).</param>
    /// <param name="translateDateFunctions">governed WebSQL only; date_trunc, date_add, now and the date part functions become dialect-neutral date nodes (the caller widens<paramref name="allowedFunctions"/> with <c>SqlFunctionAllowlists.WithDateTranslation</c>).</param>
    /// <param name="sqlServerVersion">The configured SQL Server version of the source (2017, 2019 or 2022); unset is 2017. Ignored for other dialects.</param>
    /// <param name="maskedAggregates">What happens to a select item that aggregates a masked column; the default refuses the statement.</param>
    /// <exception cref="SecurityException">The row policies of <paramref name="policy"/> were assembled for another dialect.</exception>
    /// <exception cref="SqlCompileConfigurationException">The policy carries DML guards other than <see cref="DmlGuardOptions.Strict"/>.</exception>
    public static CompileRequest Create(
        GovernancePolicy policy,
        TargetSqlDialect dialect,
        WebSqlOptions options,
        bool isDml,
        long enforcedMaxRows,
        IReadOnlySet<string> allowedFunctions,
        TrinoSqlEngine.Ast.Emit.ClientListShapes? clientLists = null,
        bool timeZoneConversionAvailable = false,
        bool translateDateFunctions = false,
        bool bindPageOffset = false,
        long? pageOffset = null,
        long maxOffset = 1_000_000,
        IReadOnlySet<string>? gatewayLikePatternParameters = null,
        TrinoSqlEngine.Ast.Emit.ClientNullShapes? clientNulls = null,
        TrinoSqlEngine.KeysetCandidate? keyset = null,
        TrinoSqlEngine.KeysetSeek? keysetSeek = null,
        string? sqlServerVersion = null,
        MaskedAggregateMode maskedAggregates = MaskedAggregateMode.Refuse)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(allowedFunctions);
        ArgumentOutOfRangeException.ThrowIfNegative(enforcedMaxRows);

        // CR-ADG-38: the guards are not a per-request choice. They are never assigned here (production code must not); a policy that
        // carries another value is a configuration error, as it is for the compiler itself.
        if (policy.Dml is null || policy.Dml != DmlGuardOptions.Strict)
        {
            throw new SqlCompileConfigurationException();
        }

        if (policy.RowFilters is DecisionRowPolicyProvider { Dialect: { } policyDialect } && policyDialect != dialect)
        {
            throw new SecurityException("The row policies were assembled for another target dialect than the request.");
        }

        return new CompileRequest
        {
            TargetDialect = dialect,
            Policy = policy,
            TokenGuards = ClientSqlTokenPolicy.Compile(dialect),
            Statements = isDml
                ? StatementPermissions.Insert | StatementPermissions.Update | StatementPermissions.Delete | StatementPermissions.Merge
                : StatementPermissions.ReadOnly,
            EnforcedMaxRows = enforcedMaxRows,
            EnforceCatalogProjection = true,
            MaxExpansionFactor = DefaultMaxExpansionFactor,
            TranslateTrinoDateFunctions = translateDateFunctions,
            AllowedFunctions = allowedFunctions.ToFrozenSet(StringComparer.OrdinalIgnoreCase),
            ClientLists = clientLists ?? TrinoSqlEngine.Ast.Emit.ClientListShapes.Empty,
            ClientNulls = clientNulls ?? TrinoSqlEngine.Ast.Emit.ClientNullShapes.Empty,
            TimeZoneConversionAvailable = timeZoneConversionAvailable,
            // Issue #277 (-11): the only place that reads the flag; every governed compile (WebSQL, MCP, subtree) goes through here.
            // Virtual filters, row-policy fragments and stored endpoints never build their own CompileRequest, so they cannot enable it.
            AllowRecursiveCte = options.AllowRecursiveCte,
            MaxRecursionDepth = options.MaxRecursionDepth,
            BindPageOffset = bindPageOffset,
            PageOffset = pageOffset,
            MaxAllowedOffset = maxOffset,
            Keyset = keyset,
            KeysetSeek = keysetSeek,
            MaskedAggregates = maskedAggregates,
            GatewayLikePatternParameters = gatewayLikePatternParameters ?? FrozenSet<string>.Empty,
            SqlServerVersion = dialect == TargetSqlDialect.SqlServer ? ToSqlServerVersion(sqlServerVersion) : SqlServerVersion.Sql2017
        };
    }

    /// <summary>Maps the configured version; defence in depth behind the options validator, never upgrades an unknown value.</summary>
    internal static SqlServerVersion ToSqlServerVersion(string? version) => version switch
    {
        null => SqlServerVersion.Sql2017,
        "2017" => SqlServerVersion.Sql2017,
        "2019" => SqlServerVersion.Sql2019,
        "2022" => SqlServerVersion.Sql2022,
        _ => throw new SqlCompileConfigurationException()
    };
}
