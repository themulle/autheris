namespace TrinoSqlEngine.Ast.Builder;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;

/// <summary>
/// The closed set of constructs a rejection may name. Every label is a constant of this type; nothing derived from an exception message,
/// a policy or a client literal can be added. Emit-time expression constructs (casts, literals, intervals, masks, policy predicates) are
/// deliberately absent: a row policy or a mask can contain them. The exceptions, <see cref="LikePatternExpression"/> and
/// <see cref="TryCast"/>, are raised only by the security visitor on the client tree (never by the generator, which also emits policy
/// and mask trees). The expression-level labels the builder raises (for example <see cref="BetweenSymmetric"/> or
/// <see cref="JsonQuery"/>) are named only by a builder that parses client statement text; a policy-text builder keeps them unnamed.
/// <see cref="JsonValue"/> and <see cref="JsonExists"/> (#1966) name nodes that only the client tree can hold (the policy parser rejects them
/// and masks never produce them), so the capability validator and the generator may raise them as well.
/// </summary>
public static class SqlConstructCatalog
{
    public const string TableSample = "TABLESAMPLE";
    public const string Pivot = "PIVOT";
    public const string MatchRecognize = "MATCH_RECOGNIZE";
    public const string Corresponding = "CORRESPONDING";
    public const string WindowClause = "WINDOW clause";
    public const string GroupsWindowFrame = "GROUPS window frame";
    public const string NamedWindowReference = "named window reference";
    public const string WindowInheritance = "window inheritance";
    public const string NullTreatment = "IGNORE NULLS / RESPECT NULLS";
    public const string RunningOrFinal = "RUNNING / FINAL";
    public const string NamedFunctionArguments = "named function arguments";
    public const string RowFieldNames = "ROW field names";
    public const string TableBranch = "table branch";
    public const string GroupByAll = "GROUP BY ALL";
    public const string Lateral = "LATERAL";
    public const string WithRecursive = "WITH RECURSIVE";
    public const string CteSelfReference = "CTE self-reference without RECURSIVE";
    public const string FetchWithTies = "FETCH ... WITH TIES";
    public const string JoinUsing = "JOIN ... USING";
    public const string JoinNatural = "NATURAL JOIN";
    public const string IntersectMixed = "INTERSECT mixed with UNION or EXCEPT";
    public const string LikePatternExpression = "like_pattern_expression";
    public const string ParenthesizedQuery = "parenthesized query";
    public const string TryCast = "TRY_CAST";
    public const string BetweenSymmetric = "BETWEEN SYMMETRIC / ASYMMETRIC";
    public const string SimpleCasePartialWhen = "partial WHEN predicate in a simple CASE";
    public const string AtLocal = "AT LOCAL";
    public const string WindowFrameExclusion = "window frame EXCLUDE";
    public const string JsonQuery = "JSON_QUERY";
    public const string JsonTable = "JSON_TABLE";
    public const string JsonObject = "JSON_OBJECT";
    public const string JsonArray = "JSON_ARRAY";

    /// <summary>#1966: a <c>JSON_VALUE</c> outside the supported subset (path syntax, clauses, returning type, dialect). Policies never contain it.</summary>
    public const string JsonValue = "JSON_VALUE";

    /// <summary>#1966: a <c>JSON_EXISTS</c> outside the supported subset (path syntax, clauses, dialect). Policies never contain it.</summary>
    public const string JsonExists = "JSON_EXISTS";

    /// <summary>#2022: the request option <c>maskedAggregates</c> on a path that cannot honour it. It is not part of the statement text.</summary>
    public const string MaskedAggregates = "maskedAggregates";

    private static readonly string[] NoAnchor = [];

    /// <summary>Label to the upper-case keyword sequence that locates it in the client text; empty when the construct has no keyword.</summary>
    public static IReadOnlyDictionary<string, string[]> Anchors { get; } = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        [TableSample] = [TableSample],
        [Pivot] = [Pivot],
        [MatchRecognize] = [MatchRecognize],
        [Corresponding] = [Corresponding],
        [WindowClause] = ["WINDOW"],
        [GroupsWindowFrame] = ["GROUPS"],
        [NamedWindowReference] = NoAnchor,
        [WindowInheritance] = NoAnchor,
        [NullTreatment] = NoAnchor,
        [RunningOrFinal] = NoAnchor,
        [NamedFunctionArguments] = NoAnchor,
        [RowFieldNames] = NoAnchor,
        [TableBranch] = NoAnchor,
        [GroupByAll] = ["GROUP", "BY", "ALL"],
        [Lateral] = [Lateral],
        [WithRecursive] = ["WITH", "RECURSIVE"],
        [CteSelfReference] = NoAnchor,
        [FetchWithTies] = ["WITH", "TIES"],
        [JoinUsing] = ["USING"],
        [JoinNatural] = ["NATURAL"],
        [IntersectMixed] = ["INTERSECT"],
        [LikePatternExpression] = ["LIKE"],
        [ParenthesizedQuery] = NoAnchor,
        [TryCast] = [TryCast],
        [BetweenSymmetric] = NoAnchor,
        [SimpleCasePartialWhen] = NoAnchor,
        [AtLocal] = ["AT", "LOCAL"],
        [WindowFrameExclusion] = ["EXCLUDE"],
        [JsonQuery] = [JsonQuery],
        [JsonTable] = [JsonTable],
        [JsonObject] = [JsonObject],
        [JsonArray] = [JsonArray],
        [JsonValue] = [JsonValue],
        [JsonExists] = [JsonExists],
        [MaskedAggregates] = NoAnchor,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>True when <paramref name="label"/> is exactly one of the catalogued labels.</summary>
    public static bool IsPublic(string? label) => label is not null && Anchors.ContainsKey(label);
}
