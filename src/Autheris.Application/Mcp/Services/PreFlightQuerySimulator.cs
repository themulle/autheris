namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using HotChocolate.Language;
using Microsoft.Extensions.Logging;

/// <summary>
/// Pre-flight query simulation engine analyzing AST complexity, token volume, and hard safety limits for AI agents (F-AI-04).
/// </summary>
public sealed class PreFlightQuerySimulator(ILogger<PreFlightQuerySimulator> logger) : IPreFlightQuerySimulator
{
    private readonly ILogger<PreFlightQuerySimulator> _logger = logger ?? throw new ArgumentNullException(nameof(logger));

    public const int MaxTokenBudget = 4000;
    public const long MaxDbScanBytes = 1_000_000_000L; // 1 GB

    public Task<PreFlightQuerySimulationResult> SimulateQueryAsync(
        string query,
        TableIdentifier? targetTable = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return Task.FromResult(NotEstimated("The query must not be empty."));
        }

        DocumentNode doc;
        try
        {
            doc = Utf8GraphQLParser.Parse(query);
        }
        catch (SyntaxException ex)
        {
            return Task.FromResult(NotEstimated($"GraphQL syntax error: {ex.Message}"));
        }

        if (BoundedFragmentWalk.TryCreate(doc, ct) is not { } walk)
        {
            return Task.FromResult(NotEstimated("Fragment names must be unique in the query."));
        }

        var estimate = new Estimate(walk);
        if (!doc.Definitions.OfType<OperationDefinitionNode>().All(op => estimate.Visit(op.SelectionSet, 1, 0)))
        {
            return Task.FromResult(NotEstimated(
                "The query is too complex to estimate, or it spreads an unknown fragment or fragments in a cycle. Select fewer fields and nest fewer fragments."));
        }

        long cells = estimate.Cells;
        long maxRows = estimate.MaxRows;
        if (cells == 0)
        {
            cells = 5 * DefaultRows; // default fallback
            maxRows = DefaultRows;
        }

        bool requestedLimitGiven = estimate.HasLimit;
        bool hasFilter = estimate.HasFilter;
        int estimatedRows = (int)Math.Min(maxRows, int.MaxValue);
        int estimatedTokens = (int)Math.Min(cells * 4, int.MaxValue);
        long estimatedScanBytes = Math.Min(cells, long.MaxValue / 128L) * 128L;

        var recommendations = new List<string>();
        if (!requestedLimitGiven)
        {
            recommendations.Add("Add a 'first' or 'limit' argument (e.g. first: 50) to bound the number of returned tokens.");
        }
        if (!hasFilter)
        {
            recommendations.Add("Add filter conditions to exclude irrelevant rows early.");
        }

        // Hard Safety Limits
        if (estimatedTokens > MaxTokenBudget)
        {
            return Task.FromResult(new PreFlightQuerySimulationResult(
                IsAllowed: false,
                EstimatedRowCount: estimatedRows,
                EstimatedDbBytesScan: estimatedScanBytes,
                EstimatedResponseTokens: estimatedTokens,
                AppliedMaskingRules: new[] { "COLUMN_MASKING_ACTIVE" },
                ActiveRlsFilters: new[] { "ROW_LEVEL_SECURITY" },
                OptimizationRecommendations: recommendations,
                BlockReason: $"The query produces an estimated {estimatedTokens} tokens and exceeds the Hard-Safety-Limit of {MaxTokenBudget} tokens. Page with 'first: 50' or select fewer fields."
            ));
        }

        if (estimatedScanBytes > MaxDbScanBytes)
        {
            return Task.FromResult(new PreFlightQuerySimulationResult(
                IsAllowed: false,
                EstimatedRowCount: estimatedRows,
                EstimatedDbBytesScan: estimatedScanBytes,
                EstimatedResponseTokens: estimatedTokens,
                AppliedMaskingRules: new[] { "COLUMN_MASKING_ACTIVE" },
                ActiveRlsFilters: new[] { "ROW_LEVEL_SECURITY" },
                OptimizationRecommendations: recommendations,
                BlockReason: $"The estimated database scan ({estimatedScanBytes / (1024 * 1024)} MB) exceeds the limit of 1 GB. Filter the query."
            ));
        }

        return Task.FromResult(new PreFlightQuerySimulationResult(
            IsAllowed: true,
            EstimatedRowCount: estimatedRows,
            EstimatedDbBytesScan: estimatedScanBytes,
            EstimatedResponseTokens: estimatedTokens,
            AppliedMaskingRules: new[] { "COLUMN_MASKING_ACTIVE" },
            ActiveRlsFilters: new[] { "ROW_LEVEL_SECURITY" },
            OptimizationRecommendations: recommendations,
            BlockReason: null
        ));
    }

    private static PreFlightQuerySimulationResult NotEstimated(string reason) => new(
        IsAllowed: false,
        EstimatedRowCount: 0,
        EstimatedDbBytesScan: 0,
        EstimatedResponseTokens: 0,
        AppliedMaskingRules: [],
        ActiveRlsFilters: [],
        OptimizationRecommendations: [],
        BlockReason: reason);

    private const int MaxAstDepth = 40;
    private const int DefaultRows = 100;
    private const long RowCap = 1_000_000_000_000L;

    /// <summary>
    /// Counts the values a query can return: every field counts once per row of its level, and the limits of the nested levels multiply.
    /// Every spread of a fragment counts, within the bounds of <see cref="BoundedFragmentWalk"/>; a limit that is not a literal is unknown and counts as the default row count.
    /// </summary>
    private sealed class Estimate(BoundedFragmentWalk walk)
    {
        public long Cells { get; private set; }
        public long MaxRows { get; private set; }
        public bool HasLimit { get; private set; }
        public bool HasFilter { get; private set; }

        /// <summary>Adds the values of a selection set; false when the document exceeds the bounds of the walk.</summary>
        public bool Visit(SelectionSetNode selectionSet, long parentRows, int depth)
        {
            if (depth > MaxAstDepth)
            {
                return false;
            }

            foreach (var sel in selectionSet.Selections)
            {
                var counted = walk.Visit() && sel switch
                {
                    FieldNode fn => VisitField(fn, parentRows, depth),
                    InlineFragmentNode inline => Visit(inline.SelectionSet, parentRows, depth),
                    FragmentSpreadNode spread => walk.Spread(spread.Name.Value, string.Empty, fragment => Visit(fragment.SelectionSet, parentRows, depth)),
                    _ => false
                };
                if (!counted)
                {
                    return false;
                }
            }

            return true;
        }

        private bool VisitField(FieldNode fn, long parentRows, int depth)
        {
            long? own = null;
            foreach (var arg in fn.Arguments)
            {
                var argName = arg.Name.Value;
                if (argName is "first" or "limit" or "top" or "take")
                {
                    HasLimit = true;
                    own = arg.Value is IntValueNode ivn && long.TryParse(ivn.Value, out var parsed) && parsed > 0 ? parsed : DefaultRows;
                }
                else if (argName is "filter" or "where")
                {
                    HasFilter = true;
                }
            }

            // A root field without a limit is estimated with the default row count; a nested field without one adds no multiplier.
            var rows = Math.Min(parentRows * (own ?? (depth == 0 ? DefaultRows : 1)), RowCap);
            Cells = Math.Min(Cells + rows, RowCap);
            MaxRows = Math.Max(MaxRows, rows);
            return fn.SelectionSet is null || Visit(fn.SelectionSet, rows, depth + 1);
        }
    }
}
