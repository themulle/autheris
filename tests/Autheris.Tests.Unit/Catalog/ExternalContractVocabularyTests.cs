using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Autheris.Api.Endpoints;
using Autheris.Api.Serialization;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>
/// The external v1 contract speaks one vocabulary: a grantee is a <c>granteeRef {type, id}</c>, a table is addressed by
/// <c>objectId</c> or <c>datasetId</c> (both qualified, domain.schema.table), and enum values are UPPER_SNAKE.
/// </summary>
public sealed partial class ExternalContractVocabularyTests
{
    private const string EmbeddedSpecName = "Autheris.Api.Contracts.autheris-external-v1.openapi.json";

    private static readonly string[] ForbiddenSynonyms = ["granteeSid", "grantee", "granteeId", "tableId", "table", "targetTable"];

    [GeneratedRegex("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$")]
    private static partial Regex UpperSnake();

    private static JsonDocument LoadSpec()
    {
        var assembly = typeof(ExternalCatalogApiEndpoints).Assembly;
        using var stream = assembly.GetManifestResourceStream(EmbeddedSpecName)
            ?? throw new InvalidOperationException($"Missing embedded OpenAPI resource '{EmbeddedSpecName}'.");
        using var reader = new StreamReader(stream);
        return JsonDocument.Parse(reader.ReadToEnd());
    }

    private static JsonSerializerOptions HttpOptions() => ApiJson.Apply(new JsonSerializerOptions(JsonSerializerDefaults.Web));

    [Fact]
    public void Spec_HasNoGlossarySynonyms()
    {
        using var doc = LoadSpec();
        var offenders = new List<string>();

        foreach (var schema in doc.RootElement.GetProperty("components").GetProperty("schemas").EnumerateObject())
        {
            Walk(schema.Value, $"components.schemas.{schema.Name}", offenders);
        }

        foreach (var path in doc.RootElement.GetProperty("paths").EnumerateObject())
        {
            foreach (Match m in Regex.Matches(path.Name, @"\{([^}]+)\}"))
            {
                if (ForbiddenSynonyms.Contains(m.Groups[1].Value, StringComparer.Ordinal))
                {
                    offenders.Add($"path {path.Name} segment {m.Groups[1].Value}");
                }
            }

            foreach (var op in path.Value.EnumerateObject())
            {
                if (op.Value.ValueKind != JsonValueKind.Object || !op.Value.TryGetProperty("parameters", out var parameters))
                {
                    continue;
                }

                foreach (var p in parameters.EnumerateArray())
                {
                    var name = p.GetProperty("name").GetString()!;
                    if (p.GetProperty("in").GetString() == "path" && ForbiddenSynonyms.Contains(name, StringComparer.Ordinal))
                    {
                        offenders.Add($"path parameter {name} of {op.Name} {path.Name}");
                    }
                }
            }
        }

        offenders.ShouldBeEmpty();

        static void Walk(JsonElement schema, string location, List<string> offenders)
        {
            if (schema.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            if (schema.TryGetProperty("properties", out var props))
            {
                foreach (var prop in props.EnumerateObject())
                {
                    if (ForbiddenSynonyms.Contains(prop.Name, StringComparer.Ordinal))
                    {
                        offenders.Add($"{location}.{prop.Name}");
                    }

                    Walk(prop.Value, $"{location}.{prop.Name}", offenders);
                }
            }

            if (schema.TryGetProperty("items", out var items))
            {
                Walk(items, location + "[]", offenders);
            }
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Spec_DatasetAndObjectIds_AreNeverUuid()
    {
        using var doc = LoadSpec();
        var offenders = new List<string>();
        var names = new[] { "datasetId", "objectId", "columnId" };

        void Visit(JsonElement element, string path)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                if (element.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in props.EnumerateObject().Where(p => names.Contains(p.Name, StringComparer.Ordinal)))
                    {
                        if (prop.Value.ValueKind == JsonValueKind.Object && prop.Value.TryGetProperty("format", out var f) && f.ValueKind == JsonValueKind.String && f.GetString() == "uuid")
                        {
                            offenders.Add($"{path}.{prop.Name}");
                        }
                    }
                }

                if (element.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String && names.Contains(n.GetString() ?? string.Empty, StringComparer.Ordinal)
                    && element.TryGetProperty("schema", out var sch) && sch.ValueKind == JsonValueKind.Object && sch.TryGetProperty("format", out var pf) && pf.GetString() == "uuid")
                {
                    offenders.Add($"{path} parameter {n.GetString()}");
                }

                foreach (var child in element.EnumerateObject())
                {
                    Visit(child.Value, $"{path}.{child.Name}");
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                var i = 0;
                foreach (var child in element.EnumerateArray())
                {
                    Visit(child, $"{path}[{i++}]");
                }
            }
        }

        Visit(doc.RootElement, "$");
        offenders.ShouldBeEmpty();
    }

    [Fact]
    public void Spec_EnumValues_AreUpperSnake()
    {
        using var doc = LoadSpec();
        var offenders = new List<string>();
        WalkEnums(doc.RootElement, "$", offenders);
        offenders.ShouldBeEmpty();

        // Response properties of the glossary must be closed enums, not free strings.
        var schemas = doc.RootElement.GetProperty("components").GetProperty("schemas");
        (string Schema, string Property)[] mustBeEnums =
        [
            ("GranteeRefDto", "type"),
            ("ConsentGrantDto", "effect"),
            ("ConsentGrantDto", "grantKind"),
            ("ConsentGrantDto", "grantSource"),
            ("ConsentRequestDto", "status"),
            ("ConsentRequestDto", "workflowMode"),
            ("ConsentRequestDto", "requestKind"),
            ("CatalogGrantDto", "capacity"),
            ("CatalogGrantDto", "containerKind"),
            ("SelfGrantRequestBody", "kind"),
            ("CreateConsentRequestBody", "kind")
        ];
        foreach (var (schema, property) in mustBeEnums)
        {
            schemas.GetProperty(schema).GetProperty("properties").GetProperty(property).TryGetProperty("enum", out _)
                .ShouldBeTrue($"{schema}.{property} must declare a closed enum list");
        }
    }

    [Fact]
    public void Spec_EnumRequestStrings_HaveMaxLength()
    {
        using var doc = LoadSpec();
        var schemas = doc.RootElement.GetProperty("components").GetProperty("schemas");
        (string Schema, string Property)[] requestEnums =
        [
            ("GranteeRefDto", "type"),
            ("SelfGrantRequestBody", "kind"),
            ("CreateConsentRequestBody", "kind")
        ];

        foreach (var (schema, property) in requestEnums)
        {
            var prop = schemas.GetProperty(schema).GetProperty("properties").GetProperty(property);
            prop.GetProperty("type").GetString().ShouldBe("string");
            prop.GetProperty("maxLength").GetInt32().ShouldBeLessThanOrEqualTo(EnumWireFormat.MaxInputLength);
            prop.GetProperty("enum").EnumerateArray().ShouldAllBe(v => v.ValueKind == JsonValueKind.String, $"{schema}.{property} must not offer an integer alternative");
        }
    }

    [Fact]
    public void Request_LegacyGranteeSid_IsNotMappedToGrantee()
    {
        const string legacy = "{\"objectId\":\"pg.public.orders\",\"granteeSid\":\"S-1-5-21-VICTIM\",\"grantee\":\"S-1-5-21-VICTIM\",\"granteeType\":\"User\",\"tableId\":\"7a1b0000-0000-0000-0000-000000000000\",\"table\":\"pg.public.other\"}";

        var create = JsonSerializer.Deserialize<CreateConsentRequestBody>(legacy, HttpOptions());
        var self = JsonSerializer.Deserialize<SelfGrantRequestBody>(legacy, HttpOptions());

        create!.GranteeRef.ShouldBeNull();
        create.ObjectId.ShouldBe("pg.public.orders");
        self!.GranteeRef.ShouldBeNull();
        self.ObjectId.ShouldBe("pg.public.orders");
    }

    [Fact]
    public void ToGrantDto_ServicePrincipal_UsesGranteeRefAndUpperSnake()
    {
        var consent = new Consent
        {
            Id = Guid.NewGuid(),
            TenantId = new TenantId("tenant-a"),
            TableIdentifier = new TableIdentifier("pg", "public", "orders"),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.ServicePrincipal,
            GranteeSid = new Sid("sp-1"),
            GrantKind = PermissionGrantKind.Unmask,
            ValidFrom = DateTimeOffset.UtcNow,
            ValidTo = DateTimeOffset.UtcNow.AddDays(1)
        };

        using var json = JsonDocument.Parse(JsonSerializer.Serialize(ConsentApiEndpoints.ToGrantDto(consent), HttpOptions()));
        var root = json.RootElement;

        root.GetProperty("granteeRef").GetProperty("type").GetString().ShouldBe("SERVICE_PRINCIPAL");
        root.GetProperty("granteeRef").GetProperty("id").GetString().ShouldBe("sp-1");
        root.GetProperty("effect").GetString().ShouldBe("ALLOW");
        root.GetProperty("grantKind").GetString().ShouldBe("UNMASK");
        root.GetProperty("objectId").GetString().ShouldBe("pg.public.orders");
        root.TryGetProperty("granteeSid", out _).ShouldBeFalse();
        root.TryGetProperty("granteeType", out _).ShouldBeFalse();
        root.TryGetProperty("table", out _).ShouldBeFalse();
    }

    private static void WalkEnums(JsonElement element, string path, List<string> offenders)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    var child = $"{path}.{prop.Name}";
                    if (prop.Name == "enum" && prop.Value.ValueKind == JsonValueKind.Array)
                    {
                        // The catalog vocabulary (lowercase kinds, relation kinds, masking states) is migrated together with the
                        // catalog channel and is the only temporary exception.
                        if (IsCatalogVocabulary(path))
                        {
                            continue;
                        }

                        foreach (var value in prop.Value.EnumerateArray())
                        {
                            var text = value.ValueKind == JsonValueKind.String ? value.GetString()! : value.GetRawText();
                            if (value.ValueKind != JsonValueKind.String || !UpperSnake().IsMatch(text))
                            {
                                offenders.Add($"{child}: {text}");
                            }
                        }
                    }
                    else
                    {
                        WalkEnums(prop.Value, child, offenders);
                    }
                }

                break;
            case JsonValueKind.Array:
                var i = 0;
                foreach (var item in element.EnumerateArray())
                {
                    WalkEnums(item, $"{path}[{i++}]", offenders);
                }

                break;
        }
    }

    private static bool IsCatalogVocabulary(string path) =>
        path.Contains("ExternalCatalog", StringComparison.Ordinal) || path.Contains("/api/v1/catalog", StringComparison.Ordinal);
}
