namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>Single argument parsed from a governed WebSQL <c>CALL</c> statement.</summary>
public sealed record ParsedProcedureCallArgument(string? NamedTarget, string PlaceholderName);

/// <summary>Parsed governed WebSQL <c>CALL</c> statement.</summary>
public sealed record ParsedWebSqlProcedureCall(
    string ProcedureName,
    IReadOnlyList<ParsedProcedureCallArgument> Arguments,
    bool IsNamed);

/// <summary>
/// Strict linear-time parser for governed WebSQL <c>CALL</c> statements.
/// Only parameterized invocations (<c>CALL proc()</c>, <c>CALL proc(@p1, @p2)</c>, or <c>CALL proc(a =&gt; @p1)</c>)
/// are accepted; inline literals, multi-statement suffixes, comments and arbitrary SQL are rejected fail-closed.
/// </summary>
public static class WebSqlProcedureCallParser
{
    public const string InvalidCallSyntaxMessage =
        "Invalid procedure CALL syntax. Use CALL <procedure_name>(@p1, ...) or CALL <procedure_name>(param => @p1, ...) with bound @parameters only.";

    public const string MissingParameterMessage = "A parameter referenced in the CALL statement is missing from 'parameters'.";
    public const string InvalidArgumentMessage = "The procedure arguments are invalid.";

    private const int MaxProcedureNameLength = 64;
    private const int MaxIdentifierLength = 128;
    private const int MaxArguments = 128;

    /// <summary>Rejects gateway-reserved parameter name prefixes fail-closed.</summary>
    public static void EnsureNoReservedParameterNames(IReadOnlyDictionary<string, object?>? parameters) =>
        Autheris.Application.Sql.Services.GovernedSqlExecutionService.EnsureClientParameterNames(parameters);

    /// <summary>
    /// True when <paramref name="sql"/> starts with the <c>CALL</c> keyword (after leading whitespace).
    /// Any statement matching this predicate is handled exclusively by the governed procedure path and never compiled as raw SQL.
    /// </summary>
    public static bool IsCallStatement(string? sql)
    {
        if (string.IsNullOrWhiteSpace(sql))
        {
            return false;
        }

        ReadOnlySpan<char> span = sql.AsSpan().TrimStart();
        if (span.Length < 4 || !span[..4].Equals("CALL".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return span.Length == 4 || char.IsWhiteSpace(span[4]) || span[4] is '(' or ';';
    }

    /// <summary>
    /// Parses a governed WebSQL <c>CALL</c> statement. Returns false with a fixed error message on any syntax violation,
    /// inline literal, comment, mixed positional/named arguments, or trailing statement.
    /// </summary>
    public static bool TryParse(string? sql, out ParsedWebSqlProcedureCall? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = InvalidCallSyntaxMessage;

        if (!IsCallStatement(sql))
        {
            return false;
        }

        ReadOnlySpan<char> s = sql.AsSpan().Trim();
        int i = 4; // after "CALL"

        // At least one whitespace character must separate CALL from the procedure name.
        if (i >= s.Length || !char.IsWhiteSpace(s[i]))
        {
            return false;
        }

        SkipWhitespace(s, ref i);

        // Parse procedure name (unquoted or double-quoted).
        if (!TryReadProcedureName(s, ref i, out string procedureName))
        {
            return false;
        }

        SkipWhitespace(s, ref i);

        if (i >= s.Length || s[i] != '(')
        {
            return false;
        }

        i++; // consume '('
        SkipWhitespace(s, ref i);

        var args = new List<ParsedProcedureCallArgument>();
        bool? isNamed = null;
        HashSet<string>? seenTargets = null;

        if (i < s.Length && s[i] != ')')
        {
            while (true)
            {
                if (args.Count >= MaxArguments)
                {
                    return false;
                }

                SkipWhitespace(s, ref i);
                if (i >= s.Length)
                {
                    return false;
                }

                if (s[i] == '@')
                {
                    if (isNamed == true)
                    {
                        return false; // cannot mix positional and named arguments
                    }

                    isNamed = false;
                    i++; // consume '@'
                    if (!TryReadIdentifier(s, ref i, MaxIdentifierLength, allowHyphen: false, out string placeholder))
                    {
                        return false;
                    }

                    args.Add(new ParsedProcedureCallArgument(null, placeholder));
                }
                else
                {
                    if (isNamed == false)
                    {
                        return false; // cannot mix positional and named arguments
                    }

                    isNamed = true;
                    if (!TryReadIdentifier(s, ref i, MaxIdentifierLength, allowHyphen: false, out string targetName))
                    {
                        return false;
                    }

                    SkipWhitespace(s, ref i);
                    if (i + 1 >= s.Length || s[i] != '=' || s[i + 1] != '>')
                    {
                        return false;
                    }

                    i += 2; // consume "=>"
                    SkipWhitespace(s, ref i);

                    if (i >= s.Length || s[i] != '@')
                    {
                        return false; // inline literal or expression after =>
                    }

                    i++; // consume '@'
                    if (!TryReadIdentifier(s, ref i, MaxIdentifierLength, allowHyphen: false, out string placeholder))
                    {
                        return false;
                    }

                    seenTargets ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    if (!seenTargets.Add(targetName))
                    {
                        return false; // duplicate named argument
                    }

                    args.Add(new ParsedProcedureCallArgument(targetName, placeholder));
                }

                SkipWhitespace(s, ref i);
                if (i >= s.Length)
                {
                    return false;
                }

                if (s[i] == ',')
                {
                    i++; // consume ','
                    continue;
                }

                if (s[i] == ')')
                {
                    break;
                }

                return false;
            }
        }

        if (i >= s.Length || s[i] != ')')
        {
            return false;
        }

        i++; // consume ')'
        SkipWhitespace(s, ref i);

        // Allow at most one trailing semicolon with nothing after it.
        if (i < s.Length && s[i] == ';')
        {
            i++;
            SkipWhitespace(s, ref i);
        }

        if (i != s.Length)
        {
            return false; // trailing tokens or second statement
        }

        parsed = new ParsedWebSqlProcedureCall(procedureName, args, isNamed == true);
        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Maps bound WebSQL <paramref name="webSqlParameters"/> onto the parsed <paramref name="call"/> arguments.
    /// Every referenced placeholder must be present in <paramref name="webSqlParameters"/>, values must be scalars,
    /// and unreferenced extra parameters are rejected fail-closed.
    /// </summary>
    public static bool TryBindInputs(
        ParsedWebSqlProcedureCall call,
        IReadOnlyDictionary<string, object?>? webSqlParameters,
        ProcedureDefinition? visibleDefinition,
        out Dictionary<string, object?>? boundInputs,
        out string? errorCode,
        out string? errorMessage)
    {
        ArgumentNullException.ThrowIfNull(call);

        boundInputs = null;
        errorCode = null;
        errorMessage = null;

        var normalizedParams = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (webSqlParameters is not null)
        {
            foreach (var (rawKey, rawValue) in webSqlParameters)
            {
                string key = rawKey.TrimStart('@');
                if (string.IsNullOrWhiteSpace(key) || !normalizedParams.TryAdd(key, rawValue))
                {
                    errorCode = "PROCEDURE_ARGUMENT_INVALID";
                    errorMessage = InvalidArgumentMessage;
                    return false;
                }
            }
        }

        var usedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var mapped = new Dictionary<string, object?>(call.Arguments.Count, StringComparer.OrdinalIgnoreCase);

        for (int idx = 0; idx < call.Arguments.Count; idx++)
        {
            var arg = call.Arguments[idx];
            if (!normalizedParams.TryGetValue(arg.PlaceholderName, out var rawValue))
            {
                errorCode = "SQL_PARAMETER_MISSING";
                errorMessage = MissingParameterMessage;
                return false;
            }

            if (!TryNormalizeScalar(rawValue, out var normalizedValue))
            {
                errorCode = "PROCEDURE_ARGUMENT_INVALID";
                errorMessage = InvalidArgumentMessage;
                return false;
            }

            usedKeys.Add(arg.PlaceholderName);

            string targetName;
            if (call.IsNamed)
            {
                targetName = arg.NamedTarget!;
            }
            else if (visibleDefinition is not null)
            {
                if (idx >= visibleDefinition.Parameters.Count)
                {
                    errorCode = "PROCEDURE_ARGUMENT_INVALID";
                    errorMessage = InvalidArgumentMessage;
                    return false;
                }

                targetName = visibleDefinition.Parameters[idx].Name;
            }
            else
            {
                targetName = arg.PlaceholderName;
            }

            if (!mapped.TryAdd(targetName, normalizedValue))
            {
                errorCode = "PROCEDURE_ARGUMENT_INVALID";
                errorMessage = InvalidArgumentMessage;
                return false;
            }
        }

        // Reject unreferenced extra parameters fail-closed so callers cannot smuggle hidden keys.
        foreach (var suppliedKey in normalizedParams.Keys)
        {
            if (!usedKeys.Contains(suppliedKey))
            {
                errorCode = "PROCEDURE_ARGUMENT_INVALID";
                errorMessage = InvalidArgumentMessage;
                return false;
            }
        }

        boundInputs = mapped;
        return true;
    }

    private static bool TryNormalizeScalar(object? value, out object? normalized)
    {
        if (value is null)
        {
            normalized = null;
            return true;
        }

        if (value is JsonElement element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Null:
                case JsonValueKind.Undefined:
                    normalized = null;
                    return true;
                case JsonValueKind.String:
                case JsonValueKind.Number:
                case JsonValueKind.True:
                case JsonValueKind.False:
                    normalized = element;
                    return true;
                default:
                    normalized = null;
                    return false; // reject arrays/objects
            }
        }

        if (value is string or decimal or Guid or DateTime or DateTimeOffset or DateOnly or TimeOnly ||
            value.GetType().IsPrimitive)
        {
            normalized = value;
            return true;
        }

        normalized = null;
        return false;
    }

    private static bool TryReadProcedureName(ReadOnlySpan<char> s, ref int i, out string name)
    {
        name = string.Empty;
        if (i >= s.Length)
        {
            return false;
        }

        bool quoted = s[i] == '"';
        if (quoted)
        {
            i++;
        }

        if (!TryReadIdentifier(s, ref i, MaxProcedureNameLength, allowHyphen: true, out string ident))
        {
            return false;
        }

        if (quoted)
        {
            if (i >= s.Length || s[i] != '"')
            {
                return false;
            }

            i++;
        }

        // Procedure names must start with an ASCII letter (matching ProcedureDefinitionParser.EndpointNameRegex).
        if (!char.IsAsciiLetter(ident[0]))
        {
            return false;
        }

        name = ident;
        return true;
    }

    private static bool TryReadIdentifier(ReadOnlySpan<char> s, ref int i, int maxLength, bool allowHyphen, out string identifier)
    {
        identifier = string.Empty;
        if (i >= s.Length)
        {
            return false;
        }

        char first = s[i];
        if (!char.IsAsciiLetter(first) && first != '_')
        {
            return false;
        }

        int start = i;
        i++;
        while (i < s.Length)
        {
            char c = s[i];
            if (char.IsAsciiLetterOrDigit(c) || c == '_' || (allowHyphen && c == '-'))
            {
                i++;
                if (i - start > maxLength)
                {
                    return false;
                }
            }
            else
            {
                break;
            }
        }

        identifier = s[start..i].ToString();
        return true;
    }

    private static void SkipWhitespace(ReadOnlySpan<char> s, ref int i)
    {
        while (i < s.Length && char.IsWhiteSpace(s[i]))
        {
            i++;
        }
    }
}
