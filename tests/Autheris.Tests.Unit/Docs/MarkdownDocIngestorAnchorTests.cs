namespace Autheris.Tests.Unit.Docs;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Docs.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class MarkdownDocIngestorAnchorTests
{
    [Fact]
    public async Task SectionsWithTheSameHeading_GetDistinctSectionIds()
    {
        const string markdown = "# Errors\n\n## E100\n\n### Resolution\nRestart the node.\n\n## E200\n\n### Resolution\nCheck the certificate.\n";

        var chunks = await new MarkdownDocIngestor().IngestMarkdownContentAsync(markdown, "runbook", "app", DocCategory.Guide, "runbook.md");

        var resolutions = chunks.Where(c => c.Title == "Resolution").ToList();
        resolutions.Count.ShouldBe(2);
        resolutions.Select(c => c.AnchorId).Distinct().Count().ShouldBe(2);
        resolutions.Select(c => c.Id.ToString()).Distinct().Count().ShouldBe(2);
    }
}
