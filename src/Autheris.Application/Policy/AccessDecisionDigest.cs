namespace Autheris.Application.Policy;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Policy.RowScopes;
using Autheris.Domain.Interfaces;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;

/// <summary>
/// One digest of everything in a read decision that decides which rows and which cell values a result contains: the row policies, the
/// mandatory policy, the scopes and column branches per cell, the masks and the applied virtual filters, each with the values that are bound to
/// it, and for a data product the state of the product (definition, column classes, masks of the source columns). A stored result (a finished statement, a job file) keeps the digest of the decision it was produced under; the result may be delivered
/// only while the current decision still matches.
/// <para>
/// The digest is keyed with a random salt that is part of the text, so it never contains a value and equal decisions give different texts:
/// compare with <see cref="Matches"/>. Names of bound parameters and the order of grants, conditions and list values do not count. The
/// column access levels are not part of it; the callers compare them per column.
/// </para>
/// </summary>
internal static class AccessDecisionDigest
{
    private const int SaltBytes = 16;

    /// <param name="decision">The decision.</param>
    /// <param name="context">Further facts the result depends on (the column levels, where the caller does not compare them itself).</param>
    public static string Create(TableAccessDecision decision, string? context = null) => Compute(decision, RandomNumberGenerator.GetBytes(SaltBytes), context);

    /// <summary>True when the digest was created from a decision that gives the same rows and cell values. A missing or malformed digest never matches.</summary>
    public static bool Matches(string? digest, TableAccessDecision decision, string? context = null)
    {
        const int separator = SaltBytes * 2;
        if (digest is null || digest.IndexOf(':', StringComparison.Ordinal) != separator)
        {
            return false;
        }

        byte[] salt;
        try
        {
            salt = Convert.FromHexString(digest.AsSpan(0, separator));
        }
        catch (FormatException)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(digest), Encoding.ASCII.GetBytes(Compute(decision, salt, context)));
    }

    /// <summary>
    /// Names the mask of one column with the salt of <paramref name="digest"/>: two decisions that mask the column alike give the same name for the
    /// same digest. Null when the digest is malformed.
    /// </summary>
    /// <param name="digest">A digest of <see cref="Create"/>.</param>
    /// <param name="masks">The masks of the decision.</param>
    /// <param name="column">The masked column.</param>
    /// <param name="rule">Further facts the mask depends on (the rule behind it).</param>
    public static string? NameOfMask(string digest, IColumnMaskPolicy? masks, string column, string rule)
    {
        const int length = SaltBytes * 2;
        if (digest.Length <= length || digest[length] != ':' || !digest.AsSpan(0, length).ContainsOnlyHexDigits())
        {
            return null;
        }

        using var buffer = new MemoryStream();
        using (var writer = new BinaryWriter(buffer, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write(column.ToUpperInvariant());
            writer.Write(rule);
            if (masks is ColumnMaskPolicy typed && typed.TryGetSpec(column, out var spec))
            {
                Write(writer, spec);
            }
        }

        return Convert.ToHexString(HMACSHA256.HashData(Convert.FromHexString(digest.AsSpan(0, length)), buffer.ToArray()).AsSpan(0, SaltBytes));
    }

    private static bool ContainsOnlyHexDigits(this ReadOnlySpan<char> text)
    {
        foreach (var c in text)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    private static string Compute(TableAccessDecision decision, byte[] salt, string? context)
    {
        ArgumentNullException.ThrowIfNull(decision);
        using var buffer = new MemoryStream();
        using (var writer = new BinaryWriter(buffer, Encoding.UTF8, leaveOpen: true))
        {
            Write(writer, decision.RowPolicy);
            Write(writer, decision.MandatoryRowPolicy);
            WriteText(writer, decision);
            Write(writer, decision.PerCellColumns);
            Write(writer, decision.ColumnMasks);
            WriteSorted(writer, decision.AppliedVirtualFilters ?? []);
            if (decision.ProductBinding is { } product)
            {
                writer.Write(product);
            }

            if (context is not null)
            {
                writer.Write(context);
            }
        }

        return Convert.ToHexString(salt) + ":" + Convert.ToHexString(HMACSHA256.HashData(salt, buffer.ToArray()));
    }

    /// <summary>The row filter text, unless it is the projection of the typed policy: then it adds nothing. A filter can be added as text to a typed policy.</summary>
    private static void WriteText(BinaryWriter writer, TableAccessDecision decision)
    {
        var hasOwnText = !string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql)
            && !string.Equals(decision.CombinedRowFilterSql, decision.RowPolicy?.Project().Sql, StringComparison.Ordinal);
        writer.Write(hasOwnText);
        if (hasOwnText)
        {
            writer.Write(decision.CombinedRowFilterSql!);
            Write(writer, decision.RowFilterParameters);
        }
    }

    private static void Write(BinaryWriter writer, IRowPolicy? policy)
    {
        writer.Write(policy is not null);
        if (policy is PolicyPredicateRowPolicy typed)
        {
            writer.Write(Canonical(typed.Predicate));
        }
        else if (policy is not null)
        {
            var text = policy.Project();
            writer.Write(policy.Fingerprint);
            writer.Write(text.Sql);
            Write(writer, text.Parameters);
        }
    }

    private static void Write(BinaryWriter writer, IReadOnlyDictionary<string, object?>? parameters)
    {
        writer.Write(parameters?.Count ?? 0);
        foreach (var (name, value) in (parameters ?? new Dictionary<string, object?>()).OrderBy(static p => p.Key, StringComparer.Ordinal))
        {
            writer.Write(name);
            WriteValue(writer, value);
        }
    }

    private static void Write(BinaryWriter writer, IPerCellColumnPolicy? cells)
    {
        writer.Write(cells is not null);
        if (cells is null)
        {
            return;
        }

        if (cells is not PerCellColumnPolicy { TypedPolicy: var policy })
        {
            // The values of an unknown implementation cannot be compared: its digest matches nothing.
            writer.Write(RandomNumberGenerator.GetBytes(SaltBytes));
            return;
        }

        WriteSorted(writer, policy.Signatures.Select((signature, index) => string.Join('\n',
            signature.IsUnfiltered ? "*" : Canonical(signature.Scope),
            ColumnsOf(policy, rule => rule.ClearSignatures.Contains(index)),
            ColumnsOf(policy, rule => rule.MaskedSignatures.Contains(index)))));
        writer.Write(policy.NarrowingPredicate is { } narrowing ? Canonical(narrowing) : string.Empty);
    }

    private static string ColumnsOf(PerCellTablePolicy policy, Func<PerCellColumnRule, bool> branch) =>
        string.Join('\0', policy.Columns.Where(c => branch(c.Value)).Select(static c => c.Key.ToUpperInvariant()).Order(StringComparer.Ordinal));

    private static void Write(BinaryWriter writer, IColumnMaskPolicy? masks)
    {
        writer.Write(masks?.MaskedColumns.Count ?? 0);
        if (masks is not ColumnMaskPolicy typed)
        {
            writer.Write(masks?.Fingerprint ?? string.Empty);
            return;
        }

        foreach (var (column, spec) in typed.Specs.OrderBy(static m => m.Key, StringComparer.OrdinalIgnoreCase))
        {
            writer.Write(column.ToUpperInvariant());
            Write(writer, spec);
        }
    }

    private static void Write(BinaryWriter writer, MaskSpec spec)
    {
        writer.Write((int)spec.Kind);
        writer.Write(spec.Arguments.Decimals ?? int.MinValue);
        writer.Write((int?)spec.Arguments.TruncateUnit ?? -1);
        foreach (var (role, parameter) in ColumnMaskPolicy.Arguments(spec.Arguments))
        {
            if (parameter is not null)
            {
                writer.Write(role);
                WriteValue(writer, spec.Parameters[parameter.Name]);
            }
        }

        writer.Write(string.Empty);
    }

    private static void WriteSorted(BinaryWriter writer, IEnumerable<string> items)
    {
        var sorted = items.Order(StringComparer.Ordinal).ToList();
        writer.Write(sorted.Count);
        sorted.ForEach(writer.Write);
    }

    private static void WriteValue(BinaryWriter writer, PolicyValue value)
    {
        writer.Write((int)value.Type);
        WriteValue(writer, value.Value);
    }

    private static void WriteValue(BinaryWriter writer, object? value)
    {
        writer.Write(value?.GetType().FullName ?? string.Empty);
        var bytes = value as byte[] ?? Encoding.UTF8.GetBytes(value switch
        {
            null => string.Empty,
            DateTime or DateTimeOffset => ((IFormattable)value).ToString("O", CultureInfo.InvariantCulture),
            _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty
        });
        writer.Write(bytes.Length);
        writer.Write(bytes);
    }

    private static string Canonical(PolicyPredicate predicate)
    {
        var names = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in predicate.Parameters)
        {
            using var buffer = new MemoryStream();
            using (var writer = new BinaryWriter(buffer, Encoding.UTF8, leaveOpen: true))
            {
                WriteValue(writer, value);
            }

            names[name] = Convert.ToHexString(SHA256.HashData(buffer.ToArray()));
        }

        return AstFingerprint.Compute(new Canonicalizer(names).Visit(predicate.Expression));
    }

    /// <summary>
    /// Names every parameter after its value and sorts the operands of AND, OR and IN, so two predicates that select the same rows because they
    /// differ only in names or in the order of their parts get the same tree.
    /// </summary>
    private sealed class Canonicalizer(IReadOnlyDictionary<string, string> names) : SqlAstRewriter
    {
        public override SqlNode Visit(SqlNode node)
        {
            switch (node)
            {
                case PolicyParameterExpression parameter:
                    TickVisit();
                    return parameter with { Name = names[parameter.Name] };
                case ParenthesizedExpression group:
                    return Visit(group.Expression);
                case InListExpression list when base.Visit(list) is InListExpression visited:
                    return visited with { Items = [.. visited.Items.OrderBy(Key, StringComparer.Ordinal)] };
                case BinaryExpression { Operator: BinaryOperator.And or BinaryOperator.Or } chain:
                    return Operands(chain, chain.Operator)
                        .Select(operand => (Expression)Visit(operand))
                        .OrderBy(Key, StringComparer.Ordinal)
                        .Aggregate((left, right) => new BinaryExpression(left, chain.Operator, right));
                default:
                    return base.Visit(node);
            }
        }

        private static string Key(Expression expression) =>
            expression is PolicyParameterExpression parameter ? parameter.Name : AstFingerprint.Compute(expression);

        private static List<Expression> Operands(Expression root, BinaryOperator op)
        {
            var operands = new List<Expression>();
            var pending = new Stack<Expression>([root]);
            while (pending.TryPop(out var next))
            {
                if (next is ParenthesizedExpression group)
                {
                    pending.Push(group.Expression);
                }
                else if (next is BinaryExpression binary && binary.Operator == op)
                {
                    pending.Push(binary.Right);
                    pending.Push(binary.Left);
                }
                else
                {
                    operands.Add(next);
                }
            }

            return operands;
        }
    }
}
