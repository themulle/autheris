namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Security;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Sql.Paging;
using Autheris.Domain.Common;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;

public sealed partial class GovernedSqlExecutor
{
    /// <summary>
    /// Wraps the outermost reader of a page whose statement is keyset-eligible, so the key values of the last delivered row can seed the
    /// next token. Null when the request is not a page that reports an outcome, the statement has no keyset shape, an ordinal does not exist,
    /// or a leading CASE switch cannot be deterministically resolved against the request's bound parameters.
    /// </summary>
    internal static KeysetCaptureReader? KeysetCaptureFor(GovernedSqlQueryRequest request, GovernedRewrite rewrite, DbDataReader inner)
    {
        if (request.Page is null || request.OnPageOutcome is null || rewrite.Compiled.KeysetKey is not { } key)
        {
            return null;
        }

        var resolvedOrdinals = ResolveEffectiveKeysetOrdinals(key, request.TokenBoundParameters, rewrite.Compiled.Dialect, inner.FieldCount);
        if (resolvedOrdinals.IsDefault)
        {
            return null;
        }

        return new KeysetCaptureReader(
            inner,
            key,
            retainEveryRow: string.Equals(request.Transport, SqlTransports.Mcp, StringComparison.Ordinal),
            initialCapacity: request.Page.Size,
            resolvedOrdinals: resolvedOrdinals);
    }

    internal static ImmutableArray<int> ResolveEffectiveKeysetOrdinals(
        KeysetKeyInfo key,
        IReadOnlyDictionary<string, object?>? parameters,
        TargetSqlDialect dialect,
        int fieldCount)
    {
        if (key.LeadingSwitches.IsDefaultOrEmpty)
        {
            foreach (var ordinal in key.OutputOrdinals)
            {
                if (ordinal < 0 || ordinal >= fieldCount)
                {
                    return default;
                }
            }

            return key.OutputOrdinals;
        }

        if (key.LeadingSwitches.Length != key.OutputOrdinals.Length)
        {
            return default;
        }

        var resolved = ImmutableArray.CreateBuilder<int>(key.OutputOrdinals.Length);
        for (int i = 0; i < key.OutputOrdinals.Length; i++)
        {
            var caseSwitch = key.LeadingSwitches[i];
            if (caseSwitch is null)
            {
                int ordinal = key.OutputOrdinals[i];
                if (ordinal < 0 || ordinal >= fieldCount)
                {
                    return default;
                }

                resolved.Add(ordinal);
                continue;
            }

            if (!TryEvaluateKeysetCaseSwitch(caseSwitch, parameters, dialect, out int branchOrdinal)
                || branchOrdinal >= fieldCount)
            {
                return default;
            }

            resolved.Add(branchOrdinal);
        }

        return resolved.MoveToImmutable();
    }

    private static bool TryEvaluateKeysetCaseSwitch(
        KeysetCaseSwitch caseSwitch,
        IReadOnlyDictionary<string, object?>? parameters,
        TargetSqlDialect dialect,
        out int resolvedOrdinal)
    {
        foreach (var branch in caseSwitch.Branches)
        {
            if (!TryGetNormalizedParameter(parameters, branch.ParameterName, out var paramValue))
            {
                resolvedOrdinal = -1;
                return false;
            }

            if (paramValue is null or DBNull)
            {
                // Explicit SQL NULL never equals a WHEN literal; continue to subsequent branches / ELSE.
                continue;
            }

            if (!TryCompareCaseBranch(paramValue, branch.LiteralValue, branch.LiteralType, dialect, out bool matched))
            {
                resolvedOrdinal = -1;
                return false;
            }

            if (matched)
            {
                resolvedOrdinal = branch.OutputOrdinal;
                return true;
            }
        }

        resolvedOrdinal = caseSwitch.ElseOutputOrdinal;
        return true;
    }

    private static bool TryGetNormalizedParameter(
        IReadOnlyDictionary<string, object?>? parameters,
        string name,
        out object? normalized)
    {
        normalized = null;
        if (parameters is null || parameters.Count == 0)
        {
            return false;
        }

        foreach (var (key, value) in parameters)
        {
            if (string.Equals(key.TrimStart('@'), name, StringComparison.OrdinalIgnoreCase))
            {
                return TryNormalizeScalarParameter(value, out normalized);
            }
        }

        if (GovernedSqlExecutionService.TryGetGatewaySourceParameterName(name, out var gatewaySourceName))
        {
            foreach (var (key, value) in parameters)
            {
                if (string.Equals(key.TrimStart('@'), gatewaySourceName, StringComparison.OrdinalIgnoreCase))
                {
                    return TryNormalizeScalarParameter(value, out normalized);
                }
            }
        }

        return false;
    }

    private static bool TryNormalizeScalarParameter(object? value, out object? normalized)
    {
        if (value is JsonElement { ValueKind: JsonValueKind.Array or JsonValueKind.Object })
        {
            normalized = null;
            return false;
        }

        normalized = WebSqlParameterValues.Normalize(value);
        return true;
    }

    private static bool TryCompareCaseBranch(
        object paramValue,
        object literalValue,
        LiteralType literalType,
        TargetSqlDialect dialect,
        out bool matched)
    {
        matched = false;
        switch (literalType)
        {
            case LiteralType.String:
                if (paramValue is not string paramStr)
                {
                    return false;
                }

                var litStr = (string)literalValue;
                if (string.Equals(paramStr, litStr, StringComparison.Ordinal))
                {
                    matched = true;
                    return true;
                }

                // On SQL Server and Oracle, collations and blank-padding semantics can match values differing by
                // letter case, trailing whitespace, diacritics, or character width; fail closed so keyset capture
                // cannot disagree with the database.
                if (dialect is TargetSqlDialect.SqlServer or TargetSqlDialect.Oracle
                    && IsCollationAmbiguousMatch(paramStr, litStr))
                {
                    return false;
                }

                return true;

            case LiteralType.Integer:
                if (!TryAsExactInt64(paramValue, out long paramInt))
                {
                    return false;
                }

                matched = paramInt == Convert.ToInt64(literalValue, CultureInfo.InvariantCulture);
                return true;

            case LiteralType.Decimal:
                if (!TryAsDecimal(paramValue, out decimal paramDec))
                {
                    return false;
                }

                matched = paramDec == Convert.ToDecimal(literalValue, CultureInfo.InvariantCulture);
                return true;

            case LiteralType.Boolean:
                if (paramValue is not bool paramBool)
                {
                    return false;
                }

                matched = paramBool == (bool)literalValue;
                return true;

            default:
                return false;
        }
    }

    private static bool IsCollationAmbiguousMatch(string paramStr, string litStr)
    {
        var paramTrimmed = paramStr.TrimEnd();
        var litTrimmed = litStr.TrimEnd();

        return string.Equals(paramTrimmed, litTrimmed, StringComparison.Ordinal)
            || string.Equals(paramTrimmed, litTrimmed, StringComparison.OrdinalIgnoreCase)
            || CultureInfo.InvariantCulture.CompareInfo.Compare(
                paramTrimmed,
                litTrimmed,
                CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace | CompareOptions.IgnoreWidth) == 0;
    }

    private static bool TryAsExactInt64(object value, out long result)
    {
        switch (value)
        {
            case byte b: result = b; return true;
            case sbyte sb: result = sb; return true;
            case short s: result = s; return true;
            case ushort us: result = us; return true;
            case int i: result = i; return true;
            case uint ui: result = ui; return true;
            case long l: result = l; return true;
            case decimal d when decimal.Truncate(d) == d && d is >= long.MinValue and <= long.MaxValue:
                result = (long)d;
                return true;
            default:
                result = 0;
                return false;
        }
    }

    private static bool TryAsDecimal(object value, out decimal result)
    {
        switch (value)
        {
            case byte b: result = b; return true;
            case sbyte sb: result = sb; return true;
            case short s: result = s; return true;
            case ushort us: result = us; return true;
            case int i: result = i; return true;
            case uint ui: result = ui; return true;
            case long l: result = l; return true;
            case decimal d: result = d; return true;
            default:
                result = 0m;
                return false;
        }
    }

    /// <summary>
    /// The keyset token of the page that follows a truncated page, or null when none can be issued (the caller then applies the offset rules),
    /// also when a sort value may have been rounded by the reader: the page itself is right, only a token built from it could skip rows.
    /// Only the continuation that would pass the offset limit, or one that continues a keyset page, is a keyset token.
    /// </summary>
    private string? TryEncodeKeysetNextToken(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        KeysetCaptureReader? capture,
        long nextOffset,
        long maxOffset)
    {
        if (request.Keyset is null && nextOffset <= maxOffset)
        {
            return null;
        }

        if (capture is not { LastKeyValues: { } values } || request.Page is not { } page
            || capture.RowsRead != page.Size
            || capture.Key is not { } key
            || values.Length != key.Columns.Length
            || Array.Exists(values, NumericKeyGuard.MayBeRounded)
            || user.GetUserSid() == null)
        {
            return null;
        }

        return _pageTokenCodec.EncodeKeysetToken(
            request.Sql,
            request.TokenBoundParameters,
            user,
            PageTokenSourceBinding(request),
            request.Transport ?? "WebSql",
            nextOffset,
            page.Size,
            checked((int)((nextOffset / page.Size) + 1)),
            key.ShapeHash,
            values,
            TimeSpan.FromMinutes(_options.Value.WebSql.Paging?.TokenLifetimeMinutes ?? 15),
            key.LeadingCount);
    }

    /// <summary>
    /// The keyset token that resumes after the first <paramref name="rowsKept"/> rows of a page whose transport shortened it: the key values
    /// are those of the last row that page kept, not of the last row read. Null when the statement is not keyset-eligible, the capture did
    /// not retain that row, or the token cannot be signed; the caller then issues no continuation.
    /// </summary>
    private string? TryEncodeKeysetResumeToken(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        KeysetCaptureReader? capture,
        int rowsKept)
    {
        if (capture?.Key is not { } key || request.Page is not { } page
            || capture.KeyValuesOfRow(rowsKept) is not { } values
            || values.Length != key.Columns.Length
            || Array.Exists(values, NumericKeyGuard.MayBeRounded))
        {
            return null;
        }

        return _pageTokenCodec.EncodeKeysetToken(
            request.Sql,
            request.TokenBoundParameters,
            user,
            PageTokenSourceBinding(request),
            request.Transport ?? "WebSql",
            page.Offset + rowsKept,
            page.Size,
            checked((int)(((page.Offset + rowsKept) / page.Size) + 1)),
            key.ShapeHash,
            values,
            TimeSpan.FromMinutes(_options.Value.WebSql.Paging?.TokenLifetimeMinutes ?? 15),
            key.LeadingCount);
    }
}
