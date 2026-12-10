using System.Collections;
using System.Data.Common;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Autheris.Application.Common;

/// <summary>
/// Redacted driver details of a provider error for the server log: the driver message, the inner exception and the provider error list
/// (SQL Server <c>SqlException.Errors</c>: number, class, state, procedure, line; read by name so Application stays provider-neutral).
/// Every bound value is removed from the texts as a whole token, and so are quoted literals and the value parts of SQL Server
/// messages that echo data. Server names, per-error messages and SQL text are never included.
/// </summary>
public readonly record struct ProviderErrorDetails(string? Message, string? InnerError, string? Errors, string? ClientConnectionId)
{
    /// <summary>The replacement of a redacted value.</summary>
    public const string Redacted = "[value]";

    private const int MaxMessageLength = 512;
    private const int MaxErrors = 10;
    private const int MaxValues = 256;
    private const int MaxValueLength = 512;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    // quoted literals ('..', N'..', ".."), "duplicate key value is (..)", "value = x" / "value x" after a conversion text
    private static readonly Regex QuotedLiteral = new(@"N?'(?:[^']|'')*'?|""[^""]*""?", RegexOptions.CultureInvariant, RegexTimeout);
    private static readonly Regex DuplicateKeyValue = new(@"(duplicate key value is )\([^)]*\)?", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, RegexTimeout);
    private static readonly Regex AssignedValue = new(@"(\bvalue\s*=\s*)[^\s,.;)]+", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, RegexTimeout);

    /// <summary>
    /// The redacted details of the first provider failure in the chain of <paramref name="error"/>. <paramref name="boundValues"/> are the
    /// values bound to the statement (client values, list elements, policy values); each one is removed from every text.
    /// </summary>
    public static ProviderErrorDetails Describe(Exception error, IEnumerable<object?>? boundValues)
    {
        ArgumentNullException.ThrowIfNull(error);
        var values = TextsOf(boundValues);
        var provider = FindProviderFailure(error) ?? error;

        string? inner = provider.InnerException is { } innerException
            ? innerException.GetType().Name + ": " + Redact(innerException.Message, values)
            : null;

        return new ProviderErrorDetails(Redact(provider.Message, values), inner, DescribeErrors(provider), ClientConnectionIdOf(provider));
    }

    /// <summary>Removes the bound values, quoted literals and echoed data values from a driver text; control characters become spaces.</summary>
    internal static string? Redact(string? text, IReadOnlyList<string> values)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        var result = text.Length > 4 * MaxMessageLength ? text[..(4 * MaxMessageLength)] : text;
        try
        {
            foreach (var value in values)
            {
                result = Regex.Replace(result, @"(?<![\w])" + Regex.Escape(value) + @"(?![\w])", Redacted,
                    RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, RegexTimeout);
            }

            result = QuotedLiteral.Replace(result, "'" + Redacted + "'");
            result = DuplicateKeyValue.Replace(result, "$1(" + Redacted + ")");
            result = AssignedValue.Replace(result, "$1" + Redacted);
        }
        catch (RegexMatchTimeoutException)
        {
            // fail closed: a text that cannot be redacted in time is not logged
            return Redacted;
        }

        var builder = new StringBuilder(Math.Min(result.Length, MaxMessageLength));
        foreach (var c in result)
        {
            if (builder.Length >= MaxMessageLength)
            {
                break;
            }

            builder.Append(char.IsControl(c) ? ' ' : c);
        }

        return builder.ToString().Trim();
    }

    private static Exception? FindProviderFailure(Exception error)
    {
        var depth = 0;
        for (var current = error; current is not null && depth++ < 32; current = current.InnerException)
        {
            if (current is DbException or IProviderStatementFailure)
            {
                return current;
            }
        }

        return null;
    }

    /// <summary>The provider error list (number, class, state, procedure, line) of a SQL Server exception; null for other providers.</summary>
    private static string? DescribeErrors(Exception provider)
    {
        if (provider.GetType().GetProperty("Errors")?.GetValue(provider) is not IEnumerable errors)
        {
            return null;
        }

        var builder = new StringBuilder();
        var count = 0;
        foreach (var item in errors)
        {
            if (item is null)
            {
                continue;
            }

            if (count++ == MaxErrors)
            {
                builder.Append("; ...");
                break;
            }

            var type = item.GetType();
            if (builder.Length > 0)
            {
                builder.Append("; ");
            }

            builder.Append("number=").Append(Format(type.GetProperty("Number")?.GetValue(item)))
                .Append(" class=").Append(Format(type.GetProperty("Class")?.GetValue(item)))
                .Append(" state=").Append(Format(type.GetProperty("State")?.GetValue(item)))
                .Append(" procedure=").Append(ProcedureName(type.GetProperty("Procedure")?.GetValue(item) as string))
                .Append(" line=").Append(Format(type.GetProperty("LineNumber")?.GetValue(item)));
        }

        return count == 0 ? null : builder.ToString();
    }

    private static string Format(object? value) => value switch
    {
        int i => i.ToString(CultureInfo.InvariantCulture),
        byte b => b.ToString(CultureInfo.InvariantCulture),
        _ => "-"
    };

    // a procedure name is a server object name; anything that does not look like one is dropped
    private static string ProcedureName(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return "-";
        }

        if (name.Length > 128)
        {
            return "-";
        }

        foreach (var c in name)
        {
            if (!(char.IsLetterOrDigit(c) || c is '_' or '.' or '$' or '#' or '@' or '[' or ']'))
            {
                return "-";
            }
        }

        return name;
    }

    private static string? ClientConnectionIdOf(Exception provider) =>
        provider.GetType().GetProperty("ClientConnectionId")?.GetValue(provider) is Guid id && id != Guid.Empty
            ? id.ToString("D", CultureInfo.InvariantCulture)
            : null;

    private static List<string> TextsOf(IEnumerable<object?>? boundValues)
    {
        var texts = new List<string>();
        if (boundValues is null)
        {
            return texts;
        }

        foreach (var value in boundValues)
        {
            if (texts.Count >= MaxValues)
            {
                break;
            }

            AddText(texts, value);
        }

        // longer values first, so a value that contains a shorter one is removed as a whole
        texts.Sort(static (a, b) => b.Length.CompareTo(a.Length));
        return texts;
    }

    private static void AddText(List<string> texts, object? value)
    {
        string? text = value switch
        {
            null or DBNull => null,
            string s => s,
            bool b => b ? "true" : "false",
            DateTime d => d.ToString("s", CultureInfo.InvariantCulture),
            DateTimeOffset d => d.ToString("s", CultureInfo.InvariantCulture),
            IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
            _ => null
        };

        if (text is null)
        {
            return;
        }

        text = text.Trim();
        if (text.Length is > 0 and <= MaxValueLength * 4 && !texts.Contains(text, StringComparer.OrdinalIgnoreCase))
        {
            texts.Add(text);
        }
    }
}
