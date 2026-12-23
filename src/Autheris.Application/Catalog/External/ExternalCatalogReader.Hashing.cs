namespace Autheris.Application.Catalog.External;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class ExternalCatalogReader
{
    [ThreadStatic]
    private static ArrayBufferWriter<byte>? t_hashBuffer;

    /// <summary>Computes the admin representation hash of a catalog object.</summary>
    /// <remarks>
    /// The hash is the change-detection key of the external catalog change feed (CatalogChangeIndexerHostedService),
    /// not a concurrency token. It covers exactly the fields emitted by ExternalCatalogObjectDto; fields not emitted
    /// there (long description, localized texts, source description/meta) are intentionally excluded and must be added
    /// here when the DTO starts emitting them. Registry-derived fields (callName, parameters, outputs) are not hashed. The container,
    /// the effective protection class, the classification codes and the role of every column are part of the hash.
    /// </remarks>
    public static string ComputeAdminRepresentationHash(
        TableMetadata table,
        IReadOnlyList<ContainerOwnerEntry> owners,
        DiscoveryArtifacts? artifacts,
        EffectiveProtection? protection = null)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(owners);

        var buffer = t_hashBuffer ?? new ArrayBufferWriter<byte>(4096);
        t_hashBuffer = null;
        try
        {
            using (var writer = new Utf8JsonWriter(buffer))
            {
                writer.WriteStartObject();
                writer.WriteString("objectId", table.Identifier.ToString());
                writer.WriteString("kind", KindName(table.Table.ObjectKind));
                writer.WriteString("domain", table.Identifier.Domain);
                writer.WriteString("schema", table.Identifier.Schema);
                writer.WriteString("name", table.Identifier.TableName);
                writer.WriteString("displayName", table.Table.DisplayName);
                writer.WriteString("description", table.Table.Description);
                writer.WriteString("protectionClass", (protection?.TableClass ?? ProtectionClass.Confidential).ToCanonicalName());
                writer.WriteString("container", protection is null ? null : $"{protection.Container.Kind}:{protection.Container.Id}");
                writer.WriteBoolean("isActive", table.Table.IsActive);
                writer.WriteBoolean("discoveryHidden", table.Table.DiscoveryHidden);
                writer.WriteBoolean("samplesDisabled", table.Table.SamplesDisabled);
                writer.WriteString("documentationSource", table.Table.DocumentationSource);

                writer.WriteStartArray("tags");
                foreach (var tag in table.CatalogTags.Concat(table.Table.Tags).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal))
                {
                    writer.WriteStringValue(tag);
                }
                writer.WriteEndArray();

                writer.WriteStartArray("owners");
                foreach (var owner in owners.Where(static o => o.IsActive).Select(static o => $"{o.DisplayName}|{o.Email}|{o.AdSid.Value}").Order(StringComparer.Ordinal))
                {
                    writer.WriteStringValue(owner);
                }
                writer.WriteEndArray();

                writer.WriteStartArray("columns");
                foreach (var c in table.Columns.OrderBy(static c => c.ColumnName, StringComparer.OrdinalIgnoreCase))
                {
                    writer.WriteStartObject();
                    writer.WriteString("ColumnName", c.ColumnName);
                    writer.WriteString("DisplayName", c.DisplayName);
                    writer.WriteString("DataType", c.DataType);
                    writer.WriteString("Description", c.Description);
                    writer.WriteBoolean("Classified", ClassificationMetadata.IsColumnSensitive(table, c));
                    writer.WriteBoolean("DiscoveryHidden", c.DiscoveryHidden);
                    writer.WriteBoolean("WriteProtected", c.WriteProtected);
                    writer.WriteString("masking", DefaultMaskingState(table, c));
                    var classified = ClassificationMetadata.IsColumnSensitive(table, c);
                    writer.WriteString("columnProtectionClass", ResolveColumnProtectionClass(c.ColumnName, classified || CatalogPiiDetector.IsPii(c.ColumnName, classified), protection));
                    writer.WriteString("role", c.Role?.ToWireName());
                    writer.WriteStartArray("classificationCodes");
                    if (table.ColumnClassifications.TryGetValue(c.ColumnName, out var codes))
                    {
                        foreach (var code in codes.Select(static k => $"{k.Scope}:{k.Code}").Order(StringComparer.Ordinal))
                        {
                            writer.WriteStringValue(code);
                        }
                    }

                    writer.WriteEndArray();
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();

                writer.WriteString("artifactsHash", artifacts?.ContentSha256);
                writer.WriteEndObject();
            }

            Span<byte> hashBytes = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(buffer.WrittenSpan, hashBytes);
            return Convert.ToHexStringLower(hashBytes);
        }
        finally
        {
            buffer.ResetWrittenCount();
            if (buffer.Capacity <= 256 * 1024)
            {
                t_hashBuffer = buffer;
            }
        }
    }
}
