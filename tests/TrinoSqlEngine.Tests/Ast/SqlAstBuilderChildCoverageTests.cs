namespace TrinoSqlEngine.Tests.Ast;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Antlr4.Runtime;
using Antlr4.Runtime.Tree;
using TrinoSqlEngine.Ast.Builder;
using Xunit;

/// <summary>
/// #1968 guard: every parser rule context the AST builder handles explicitly has each of its generated children (rule accessors, token
/// accessors, labels) classified as consumed, rejected or fixed syntax. A grammar change or a new visitor that adds an unclassified
/// child fails here, so a construct can no longer be parsed and then silently dropped by the builder.
/// </summary>
/// <remarks>
/// The handled contexts are every context with a <c>Visit*</c> override on <see cref="SqlAstBuilder"/>, plus (transitively) every
/// context the builder reads inline through a child classified <see cref="Use.Read"/>. A child classified <see cref="Use.Visited"/> is
/// passed to <c>Visit</c>: its context is either handled by an override (and therefore listed here) or rejected by the
/// <c>VisitChildren</c> fallback.
/// </remarks>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public sealed partial class SqlAstBuilderChildCoverageTests
{
    /// <summary>How the builder treats one generated child of a context.</summary>
    internal enum Use
    {
        /// <summary>Passed to <c>Visit</c> (dispatched to an override or rejected by the fallback).</summary>
        Visited,

        /// <summary>Read inline by the builder; the child's own context type is handled explicitly and listed as well.</summary>
        Read,

        /// <summary>Read in full as token text (identifiers, names, literal tokens).</summary>
        Text,

        /// <summary>Its presence makes the builder reject the construct.</summary>
        Rejected,

        /// <summary>A keyword or field fixed by the grammar alternative; it carries no meaning beyond the alternative the builder already handles.</summary>
        Syntax,
    }

    private static readonly HashSet<string> IgnoredMembers = new(StringComparer.Ordinal)
    {
        "GetRuleIndex", "Accept", "EnterRule", "ExitRule", "CopyFrom",
    };

    [Fact]
    public void EveryChildOfAHandledContext_IsConsumedOrRejected()
    {
        var problems = new List<string>();
        var required = RequiredContexts(problems);

        foreach (var type in required.OrderBy(t => t.Name, StringComparer.Ordinal))
        {
            if (RejectedContexts.Contains(type))
            {
                continue;
            }

            if (!Manifest.TryGetValue(type, out var classified))
            {
                problems.Add($"unclassified context {type.Name}: {{ {string.Join(", ", Accessors(type).Select(a => $"[\"{a}\"] = Use.?"))} }}");
                continue;
            }

            var actual = Accessors(type);
            foreach (var missing in actual.Where(a => !classified.ContainsKey(a)))
            {
                problems.Add($"unclassified child {type.Name}.{missing}");
            }

            foreach (var stale in classified.Keys.Where(k => !actual.Contains(k)))
            {
                problems.Add($"stale classification {type.Name}.{stale}");
            }
        }

        foreach (var stale in Manifest.Keys.Concat(RejectedContexts).Where(t => !required.Contains(t)))
        {
            problems.Add($"context {stale.Name} is classified but not handled by the builder");
        }

        foreach (var both in Manifest.Keys.Where(RejectedContexts.Contains))
        {
            problems.Add($"context {both.Name} is classified both as handled and as rejected");
        }

        Assert.True(problems.Count == 0, "AST builder child coverage:" + Environment.NewLine + string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void RejectedContexts_AreRejectedByTheBuilder()
    {
        // Contexts overridden to reject unconditionally must not be visited by the default implementation (it would visit the children).
        var overridden = typeof(SqlAstBuilder).GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .Where(IsContextVisitor)
            .Select(m => m.GetParameters()[0].ParameterType)
            .ToHashSet();
        Assert.Contains(typeof(SqlBaseParser.AtLocalContext), overridden);
        Assert.Contains(typeof(SqlBaseParser.JsonQueryContext), overridden);
        Assert.Contains(typeof(SqlBaseParser.JsonTableContext), overridden);
        Assert.Contains(typeof(SqlBaseParser.JsonObjectContext), overridden);
        Assert.Contains(typeof(SqlBaseParser.JsonArrayContext), overridden);
    }

    private static HashSet<Type> RequiredContexts(List<string> problems)
    {
        var required = typeof(SqlAstBuilder).GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .Where(IsContextVisitor)
            .Select(m => m.GetParameters()[0].ParameterType)
            .ToHashSet();

        var pending = new Queue<Type>(required);
        while (pending.Count > 0)
        {
            var type = pending.Dequeue();
            if (!Manifest.TryGetValue(type, out var classified))
            {
                continue;
            }

            foreach (var (name, use) in classified)
            {
                if (use != Use.Read)
                {
                    continue;
                }

                var childType = ChildContextType(type, name);
                if (childType is null)
                {
                    if (!IsTokenAccessor(type, name))
                    {
                        problems.Add($"{type.Name}.{name} is classified Read but is neither a context nor a token");
                    }

                    continue;
                }

                foreach (var concrete in ConcreteContexts(childType))
                {
                    if (required.Add(concrete))
                    {
                        pending.Enqueue(concrete);
                    }
                }
            }
        }

        return required;
    }

    private static bool IsContextVisitor(MethodInfo method) =>
        method.Name.StartsWith("Visit", StringComparison.Ordinal)
        && method.GetParameters() is [{ ParameterType: var p }]
        && typeof(ParserRuleContext).IsAssignableFrom(p)
        && method.GetBaseDefinition().DeclaringType != typeof(SqlAstBuilder);

    /// <summary>The labelled alternatives of a rule (its subclasses) or the context itself when it has none.</summary>
    private static IEnumerable<Type> ConcreteContexts(Type context)
    {
        var alternatives = typeof(SqlBaseParser).GetNestedTypes()
            .Where(t => t != context && context.IsAssignableFrom(t))
            .ToList();
        return alternatives.Count == 0 ? [context] : alternatives;
    }

    /// <summary>Every generated child of a context: accessor methods without parameters and public fields (labels), including the rule's base context.</summary>
    private static HashSet<string> Accessors(Type context)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        for (var type = context; type != null && type != typeof(ParserRuleContext); type = type.BaseType)
        {
            foreach (var method in type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
            {
                if (method.GetParameters().Length == 0 && !method.IsSpecialName && !IgnoredMembers.Contains(method.Name)
                    && IsChildType(method.ReturnType))
                {
                    names.Add(method.Name + "()");
                }
            }

            foreach (var field in type.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
            {
                names.Add(field.Name);
            }
        }

        return names;
    }

    private static bool IsChildType(Type type)
    {
        var element = type.IsArray ? type.GetElementType()! : type;
        return typeof(IParseTree).IsAssignableFrom(element);
    }

    private static Type? ChildContextType(Type context, string name)
    {
        Type? type = name.EndsWith("()", StringComparison.Ordinal)
            ? context.GetMethod(name[..^2], Type.EmptyTypes)?.ReturnType
            : FindField(context, name)?.FieldType;
        if (type is null)
        {
            return null;
        }

        if (type.IsArray)
        {
            type = type.GetElementType()!;
        }
        else if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(IList<>))
        {
            type = type.GetGenericArguments()[0];
        }

        return typeof(ParserRuleContext).IsAssignableFrom(type) && type != typeof(ParserRuleContext) ? type : null;
    }

    private static bool IsTokenAccessor(Type context, string name)
    {
        Type? type = name.EndsWith("()", StringComparison.Ordinal)
            ? context.GetMethod(name[..^2], Type.EmptyTypes)?.ReturnType
            : FindField(context, name)?.FieldType;
        return type is not null && (typeof(ITerminalNode).IsAssignableFrom(type) || typeof(IToken).IsAssignableFrom(type)
            || typeof(ITerminalNode[]).IsAssignableFrom(type));
    }

    private static FieldInfo? FindField(Type context, string name)
    {
        for (var type = context; type != null; type = type.BaseType)
        {
            var field = type.GetField(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly);
            if (field != null)
            {
                return field;
            }
        }

        return null;
    }
}
