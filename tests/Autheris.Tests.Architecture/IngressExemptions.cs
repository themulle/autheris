namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

/// <summary>
/// The one reader of <c>Baselines/ingress-exemptions.txt</c>, shared by the architecture test and both integration tests (linked source file).
/// A line is <c>&lt;kind&gt; &lt;key&gt; | &lt;reason&gt;</c>; the key and the reason are separated by the first space-delimited bar, so a route key
/// may itself contain a bare <c>|</c> (a regex alternation). A trailing <c>*</c> is a prefix match for plain routes only: a route
/// with a regex constraint is always matched exactly.
/// </summary>
public static class IngressExemptions
{
    public const string FileName = "ingress-exemptions.txt";

    private const string Separator = " | ";
    private const string RegexConstraint = ":regex(";

    public readonly record struct Entry(string Kind, string Key, string Reason);

    /// <summary>Parses one baseline line (comments and blank lines yield null).</summary>
    public static Entry? ParseLine(string line)
    {
        var text = line.Trim();
        if (text.Length == 0 || text[0] == '#')
        {
            return null;
        }

        var bar = text.IndexOf(Separator, StringComparison.Ordinal);
        var head = (bar < 0 ? text : text[..bar]).Trim();
        var reason = bar < 0 ? string.Empty : text[(bar + Separator.Length)..].Trim();
        var space = head.IndexOf(' ', StringComparison.Ordinal);
        return space < 0
            ? new Entry(head, string.Empty, reason)
            : new Entry(head[..space], head[(space + 1)..].Trim(), reason);
    }

    public static IReadOnlyList<Entry> Read(string repositoryRoot)
    {
        var path = Path.Combine(repositoryRoot, "tests", "Autheris.Tests.Architecture", "Baselines", FileName);
        return File.ReadAllLines(path).Select(ParseLine).OfType<Entry>().ToList();
    }

    public static IReadOnlyList<Entry> Read() => Read(FindRepositoryRoot());

    public static IReadOnlyList<string> RouteKeys(IEnumerable<Entry> entries) =>
        entries.Where(e => e.Kind == "route").Select(e => e.Key).ToList();

    public static IReadOnlyList<string> RouteKeys() => RouteKeys(Read());

    /// <summary>Exact (case-insensitive) match; a trailing <c>*</c> is a prefix match unless the pattern carries a regex constraint.</summary>
    public static bool Matches(string pattern, string route) =>
        IsPrefixPattern(pattern)
            ? route.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase)
            : string.Equals(pattern, route, StringComparison.OrdinalIgnoreCase);

    public static bool IsPrefixPattern(string pattern) =>
        pattern.EndsWith('*') && !pattern.Contains(RegexConstraint, StringComparison.Ordinal);

    public static string FindRepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new DirectoryNotFoundException("Repository root (Autheris.sln) not found.");
    }
}
