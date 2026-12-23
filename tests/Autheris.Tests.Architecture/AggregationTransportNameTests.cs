using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

/// <summary>
/// An aggregation query carries a transport name that the channel table of the federated path judges. A name the table does not know
/// is treated as neither allow-listed nor exempt, so a product read through it is refused. Production code therefore names
/// <c>SqlTransports</c> constants, not literals.
/// </summary>
public sealed partial class AggregationTransportNameTests
{
    // Known literal still to be mapped onto a channel of the table.
    private static readonly string[] KnownLiterals = ["SemanticMetrics"];

    [GeneratedRegex("""\bTransport:\s*"(?<name>[^"]*)"\s*[,)]""")]
    private static partial Regex TransportLiteral();

    [Fact]
    public void ProductionCode_DoesNotPassUnknownTransportNameLiterals()
    {
        var offenders = RepositoryScan.ProductionFiles
            .SelectMany(file => TransportLiteral().Matches(file.Text).Select(m => (file.RelativePath, Name: m.Groups["name"].Value)))
            .Where(x => !KnownLiterals.Contains(x.Name, StringComparer.Ordinal))
            .Select(x => $"{x.RelativePath}: \"{x.Name}\"")
            .ToList();

        offenders.ShouldBeEmpty("Use a SqlTransports constant: " + string.Join("; ", offenders));
    }
}
