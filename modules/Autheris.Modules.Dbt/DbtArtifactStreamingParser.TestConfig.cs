namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

public static partial class DbtArtifactStreamingParser
{
    internal readonly record struct DbtTestConfig(
        bool Enabled,
        string? Where,
        string? Severity,
        bool? StoreFailures)
    {
        public static DbtTestConfig Merge(
            bool? configEnabled,
            string? configWhere,
            string? configSeverity,
            bool? configStoreFailures,
            bool? rootEnabled,
            string? rootWhere,
            string? rootSeverity,
            bool? rootStoreFailures) => new(
                Enabled: configEnabled ?? rootEnabled ?? true,
                Where: !string.IsNullOrWhiteSpace(configWhere)
                    ? configWhere
                    : (!string.IsNullOrWhiteSpace(rootWhere) ? rootWhere : null),
                Severity: !string.IsNullOrWhiteSpace(configSeverity)
                    ? configSeverity
                    : (!string.IsNullOrWhiteSpace(rootSeverity) ? rootSeverity : null),
                StoreFailures: configStoreFailures ?? rootStoreFailures);
    }

    private static async ValueTask<(bool? Enabled, string? Where, string? Severity, bool? StoreFailures)> ReadTestConfigObjectAsync(
        DbtManifestStreamReader reader,
        CancellationToken ct)
    {
        bool? enabled = null;
        string? where = null;
        string? severity = null;
        bool? storeFailures = null;

        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                break;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw new JsonException($"Expected PropertyName in test config, found {reader.TokenType}.");
            }

            if (reader.ValueTextEquals("enabled"u8))
            {
                enabled = await ReadOptionalBooleanAsync(reader, ct).ConfigureAwait(false);
            }
            else if (reader.ValueTextEquals("where"u8))
            {
                where = await ReadOptionalStringAsync(reader, ct).ConfigureAwait(false);
            }
            else if (reader.ValueTextEquals("severity"u8))
            {
                severity = await ReadOptionalStringAsync(reader, ct).ConfigureAwait(false);
            }
            else if (reader.ValueTextEquals("store_failures"u8))
            {
                storeFailures = await ReadOptionalBooleanAsync(reader, ct).ConfigureAwait(false);
            }
            else
            {
                await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
                await reader.SkipValueAsync(ct).ConfigureAwait(false);
            }
        }

        return (enabled, where, severity, storeFailures);
    }

    private static async ValueTask<bool?> ReadOptionalBooleanAsync(DbtManifestStreamReader reader, CancellationToken ct)
    {
        await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
        switch (reader.TokenType)
        {
            case JsonTokenType.True:
                return true;
            case JsonTokenType.False:
                return false;
            case JsonTokenType.String:
                return bool.TryParse(reader.GetString(), out var parsed) ? parsed : null;
            case JsonTokenType.StartObject:
            case JsonTokenType.StartArray:
                await reader.SkipValueAsync(ct).ConfigureAwait(false);
                return null;
            default:
                return null;
        }
    }

    private static async ValueTask<string?> ReadOptionalStringAsync(DbtManifestStreamReader reader, CancellationToken ct)
    {
        await ReadNextRequiredAsync(reader, ct).ConfigureAwait(false);
        switch (reader.TokenType)
        {
            case JsonTokenType.String:
                return reader.GetString();
            case JsonTokenType.StartObject:
            case JsonTokenType.StartArray:
                await reader.SkipValueAsync(ct).ConfigureAwait(false);
                return null;
            default:
                return null;
        }
    }

    private static string? TryExtractKwargsWhere(JsonElement? kwargs)
    {
        if (kwargs is not { ValueKind: JsonValueKind.Object } root)
        {
            return null;
        }

        return TryGetKwargProperty(root, "where", out var whereProp) &&
               whereProp.ValueKind == JsonValueKind.String &&
               !string.IsNullOrWhiteSpace(whereProp.GetString())
            ? whereProp.GetString()
            : null;
    }

    private static bool IsUniqueTestEligible(
        string testId,
        DbtTestConfig testConfig,
        JsonElement? kwargs,
        string? attached,
        IReadOnlyList<string> eligibleDependsOn,
        RelationCollector warnings)
    {
        // Intended: a disabled, conditional (where) or warn-only key test does not prove uniqueness for every row,
        // so it is skipped with a reason code instead of declaring a table-wide key.
        string? reasonCode = null;
        if (!testConfig.Enabled)
        {
            reasonCode = DbtSyncReasonCodes.KeyTestDisabled;
        }
        else if (!string.IsNullOrWhiteSpace(testConfig.Where) || !string.IsNullOrWhiteSpace(TryExtractKwargsWhere(kwargs)))
        {
            reasonCode = DbtSyncReasonCodes.KeyTestConditionalWhere;
        }
        else if (string.Equals(testConfig.Severity?.Trim(), "warn", StringComparison.OrdinalIgnoreCase))
        {
            reasonCode = DbtSyncReasonCodes.KeyTestSeverityWarn;
        }

        if (reasonCode is null)
        {
            return true;
        }

        var target = !string.IsNullOrWhiteSpace(attached)
            ? attached
            : DbtRelationReferenceResolution.DistinctEligible(eligibleDependsOn) is { Count: 1 } single
                ? single[0]
                : null;
        var targetSuffix = !string.IsNullOrWhiteSpace(target)
            ? $" on '{DbtIdentifierSanitizer.ForLog(target)}'"
            : string.Empty;
        warnings.Warn($"Key test '{DbtIdentifierSanitizer.ForLog(testId)}'{targetSuffix} skipped: {reasonCode}");
        return false;
    }
}
