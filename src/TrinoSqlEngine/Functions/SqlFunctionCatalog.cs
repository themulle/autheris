namespace TrinoSqlEngine.Functions;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>Kind of a catalog function.</summary>
public enum SqlFunctionKind
{
    /// <summary>Returns one value per row.</summary>
    Scalar,

    /// <summary>Aggregates rows.</summary>
    Aggregate,

    /// <summary>Window function (needs an OVER clause).</summary>
    Window,
}

/// <summary>One overload of a function in Trino-style types (varchar, bigint, double, decimal, date, timestamp, boolean, T).</summary>
public sealed record SqlFunctionSignature(ImmutableArray<string> Args, string Returns);

/// <summary>
/// Documentation of one function name. Which names are permitted where is computed from the allowlists, never stored here.
/// <paramref name="Dialects"/> overrides description, signatures or example for a single source of one dialect (for example SQL Server's
/// <c>datediff(day, a, b)</c> against Databricks' <c>datediff(end, start)</c>).
/// </summary>
public sealed record SqlFunctionCatalogEntry(
    string Name,
    SqlFunctionKind Kind,
    string Description,
    ImmutableArray<SqlFunctionSignature> Signatures,
    string? Example,
    FrozenDictionary<TargetSqlDialect, SqlFunctionDialectVariant>? Dialects = null)
{
    /// <summary>The documentation for a single source of <paramref name="dialect"/>: the variant's members where set, else the shared ones.</summary>
    public (string Description, ImmutableArray<SqlFunctionSignature> Signatures, string? Example) For(TargetSqlDialect? dialect)
    {
        if (dialect is { } d && Dialects is not null && Dialects.TryGetValue(d, out var variant))
        {
            return (variant.Description ?? Description, variant.Signatures.IsDefaultOrEmpty ? Signatures : variant.Signatures, variant.Example ?? Example);
        }

        return (Description, Signatures, Example);
    }
}

/// <summary>Dialect-specific documentation of a function; a null or empty member keeps the shared one.</summary>
public sealed record SqlFunctionDialectVariant(string? Description, ImmutableArray<SqlFunctionSignature> Signatures, string? Example);

/// <summary>A syntax construct that needs no allowlist entry (CAST, CASE, ...).</summary>
public sealed record SqlConstructEntry(string Name, string Syntax, string Description);

/// <summary>
/// The documentation of the WebSQL functions (embedded <c>function-catalog.json</c>), loaded once and strictly: an unknown member, a
/// duplicate or upper-case name, an empty description or an unknown kind stops the load with <see cref="InvalidOperationException"/>.
/// Examples are one select-list expression over literals or the placeholder columns <c>x</c>, <c>name</c>, <c>amount</c> and
/// <c>created_at</c>; aggregates and window functions include their syntax (for example <c>row_number() OVER (ORDER BY created_at)</c>).
/// </summary>
public static class SqlFunctionCatalog
{
    private const string ResourceName = "TrinoSqlEngine.Functions.function-catalog.json";

    private static readonly Lazy<Loaded> Data = new(LoadEmbedded);

    /// <summary>Version of the catalog file format.</summary>
    public static int Version => Data.Value.Version;

    /// <summary>All documented functions by lower-case name.</summary>
    public static FrozenDictionary<string, SqlFunctionCatalogEntry> Functions => Data.Value.Functions;

    /// <summary>The syntax constructs.</summary>
    public static ImmutableArray<SqlConstructEntry> Constructs => Data.Value.Constructs;

    internal static (int Version, FrozenDictionary<string, SqlFunctionCatalogEntry> Functions, ImmutableArray<SqlConstructEntry> Constructs) Parse(Stream json)
    {
        ArgumentNullException.ThrowIfNull(json);
        var loaded = ParseCore(json);
        return (loaded.Version, loaded.Functions, loaded.Constructs);
    }

    private static Loaded LoadEmbedded()
    {
        using var stream = typeof(SqlFunctionCatalog).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException("The function catalog resource is missing.");
        return ParseCore(stream);
    }

    private static readonly JsonSerializerOptions Options = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        PropertyNameCaseInsensitive = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
    };

    private static Loaded ParseCore(Stream json)
    {
        CatalogFile? file;
        try
        {
            file = JsonSerializer.Deserialize<CatalogFile>(json, Options);
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException("The function catalog is not valid: " + ex.Message, ex);
        }

        if (file is null || file.Version != 1 || file.Functions is null || file.Constructs is null)
        {
            throw new InvalidOperationException("The function catalog is not valid: version 1 with functions and constructs is required.");
        }

        var functions = new Dictionary<string, SqlFunctionCatalogEntry>(StringComparer.Ordinal);
        foreach (var f in file.Functions)
        {
            if (f is null) throw new InvalidOperationException("The function catalog has an empty function entry.");
            if (string.IsNullOrWhiteSpace(f.Name) || f.Name != f.Name.Trim() || f.Name.Any(char.IsUpper))
            {
                throw new InvalidOperationException("The function catalog has an empty, untrimmed or non lower-case function name.");
            }

            if (string.IsNullOrWhiteSpace(f.Description))
            {
                throw new InvalidOperationException($"The function catalog entry '{f.Name}' has no description.");
            }

            var kind = f.Kind switch
            {
                "scalar" => SqlFunctionKind.Scalar,
                "aggregate" => SqlFunctionKind.Aggregate,
                "window" => SqlFunctionKind.Window,
                _ => throw new InvalidOperationException($"The function catalog entry '{f.Name}' has an unknown kind."),
            };

            var signatures = ParseSignatures(f.Name, f.Signatures);
            if (f.Example is not null && string.IsNullOrWhiteSpace(f.Example))
            {
                throw new InvalidOperationException($"The function catalog entry '{f.Name}' has an empty example.");
            }

            var dialects = ParseDialects(f.Name, f.Dialects);
            if (!functions.TryAdd(f.Name, new SqlFunctionCatalogEntry(f.Name, kind, f.Description, signatures, f.Example, dialects)))
            {
                throw new InvalidOperationException($"The function catalog lists '{f.Name}' twice.");
            }
        }

        var constructs = ImmutableArray.CreateBuilder<SqlConstructEntry>();
        var constructNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in file.Constructs)
        {
            if (c is null || string.IsNullOrWhiteSpace(c.Name) || string.IsNullOrWhiteSpace(c.Syntax) || string.IsNullOrWhiteSpace(c.Description)
                || !constructNames.Add(c.Name))
            {
                throw new InvalidOperationException("The function catalog has an incomplete or duplicate construct.");
            }

            constructs.Add(new SqlConstructEntry(c.Name, c.Syntax, c.Description));
        }

        return new Loaded(file.Version, functions.ToFrozenDictionary(StringComparer.Ordinal), constructs.ToImmutable());
    }

    private static ImmutableArray<SqlFunctionSignature> ParseSignatures(string name, List<SignatureDto>? dtos)
    {
        var signatures = ImmutableArray.CreateBuilder<SqlFunctionSignature>();
        foreach (var s in dtos ?? [])
        {
            if (s is null || s.Args is null || string.IsNullOrWhiteSpace(s.Returns) || s.Args.Exists(string.IsNullOrWhiteSpace))
            {
                throw new InvalidOperationException($"The function catalog entry '{name}' has an incomplete signature.");
            }

            signatures.Add(new SqlFunctionSignature([.. s.Args], s.Returns));
        }

        return signatures.ToImmutable();
    }

    private static FrozenDictionary<TargetSqlDialect, SqlFunctionDialectVariant>? ParseDialects(string name, Dictionary<string, DialectDto?>? dtos)
    {
        if (dtos is null)
        {
            return null;
        }

        var result = new Dictionary<TargetSqlDialect, SqlFunctionDialectVariant>();
        foreach (var (key, dto) in dtos)
        {
            var dialect = key switch
            {
                "sqlserver" => TargetSqlDialect.SqlServer,
                "postgresql" => TargetSqlDialect.PostgreSql,
                "oracle" => TargetSqlDialect.Oracle,
                "duckdb" => TargetSqlDialect.DuckDb,
                "databricks" => TargetSqlDialect.Databricks,
                _ => throw new InvalidOperationException($"The function catalog entry '{name}' names an unknown dialect."),
            };

            if (dto is null || (dto.Description is null && dto.Signatures is null && dto.Example is null)
                || (dto.Description is not null && string.IsNullOrWhiteSpace(dto.Description))
                || (dto.Example is not null && string.IsNullOrWhiteSpace(dto.Example)))
            {
                throw new InvalidOperationException($"The function catalog entry '{name}' has an empty dialect variant.");
            }

            result[dialect] = new SqlFunctionDialectVariant(dto.Description, ParseSignatures(name, dto.Signatures), dto.Example);
        }

        return result.ToFrozenDictionary();
    }

    private sealed record Loaded(int Version, FrozenDictionary<string, SqlFunctionCatalogEntry> Functions, ImmutableArray<SqlConstructEntry> Constructs);

    private sealed class CatalogFile
    {
        [JsonPropertyName("version")] public int Version { get; init; }
        [JsonPropertyName("functions")] public List<FunctionDto>? Functions { get; init; }
        [JsonPropertyName("constructs")] public List<ConstructDto>? Constructs { get; init; }
    }

    private sealed class FunctionDto
    {
        [JsonPropertyName("name")] public string? Name { get; init; }
        [JsonPropertyName("kind")] public string? Kind { get; init; }
        [JsonPropertyName("description")] public string? Description { get; init; }
        [JsonPropertyName("signatures")] public List<SignatureDto>? Signatures { get; init; }
        [JsonPropertyName("example")] public string? Example { get; init; }
        [JsonPropertyName("dialects")] public Dictionary<string, DialectDto?>? Dialects { get; init; }
    }

    private sealed class DialectDto
    {
        [JsonPropertyName("description")] public string? Description { get; init; }
        [JsonPropertyName("signatures")] public List<SignatureDto>? Signatures { get; init; }
        [JsonPropertyName("example")] public string? Example { get; init; }
    }

    private sealed class SignatureDto
    {
        [JsonPropertyName("args")] public List<string>? Args { get; init; }
        [JsonPropertyName("returns")] public string? Returns { get; init; }
    }

    private sealed class ConstructDto
    {
        [JsonPropertyName("name")] public string? Name { get; init; }
        [JsonPropertyName("syntax")] public string? Syntax { get; init; }
        [JsonPropertyName("description")] public string? Description { get; init; }
    }
}
