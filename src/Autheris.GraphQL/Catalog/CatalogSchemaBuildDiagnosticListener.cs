using HotChocolate.Execution;
using HotChocolate.Execution.Instrumentation;

namespace Autheris.GraphQL.Catalog;

/// <summary>
/// Issue #786: Hot Chocolate raises <c>ExecutorCreated</c> when a schema build ends, which is where the "build finished" line
/// with the duration is written. The module logs counts and durations only; no catalog names.
/// Issue #1872: the same event ends the module's in-flight build, so no second build is raised while one runs.
/// </summary>
public sealed class CatalogSchemaBuildDiagnosticListener : ExecutionDiagnosticEventListener
{
    private readonly CatalogGraphQlTypeModule _module;

    public CatalogSchemaBuildDiagnosticListener(CatalogGraphQlTypeModule module)
    {
        _module = module;
        module.AttachBuildCompletionReporting();
    }

    public override void ExecutorCreated(string name, IRequestExecutor executor) => _module.ReportExecutorCreated();
}
