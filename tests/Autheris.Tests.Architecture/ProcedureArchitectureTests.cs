namespace Autheris.Tests.Architecture;

using System;
using System.IO;
using System.Linq;
using Shouldly;
using Xunit;

/// <summary>WP-SIMPL-39: structural rules of the governed stored procedure feature.</summary>
public sealed class ProcedureArchitectureTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void NoOracleBranchInProcedureInvoker_AndDatabricksOnlyThroughTheCallBuilder()
    {
        // SEC-PROC-05: the invoker serves the closed dialect set only (SQL Server, PostgreSQL, Databricks); no branch may name Oracle.
        // #1886: a Databricks branch only routes to the CALL builder, which opens no transaction and composes no driver procedure call.
        string dir = Path.Combine(RepositoryScan.RepoRoot, "src", "Autheris.Application", "Procedures", "Services");
        foreach (string file in Directory.EnumerateFiles(dir, "ProcedureInvoker*.cs"))
        {
            string text = File.ReadAllText(file);
            text.ShouldNotContain("DatabaseDialect.Oracle", customMessage: Path.GetFileName(file));
            text.ShouldNotContain("TABLE(", customMessage: Path.GetFileName(file));
        }

        foreach (string name in new[] { "ProcedureInvoker.cs", "ProcedureInvoker.Write.cs" })
        {
            var lines = File.ReadAllLines(Path.Combine(dir, name));
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].Contains("dialect == DatabaseDialect.Databricks", StringComparison.Ordinal))
                {
                    string branch = string.Join("\n", lines.Skip(i).Take(5));
                    branch.ShouldContain("ConfigureDatabricksCall(", customMessage: name);
                }
            }
        }

        string databricks = File.ReadAllText(Path.Combine(dir, "ProcedureInvoker.Databricks.cs"));
        databricks.ShouldNotContain("BeginTransaction");
        databricks.ShouldNotContain("CommandType.StoredProcedure");
        databricks.ShouldNotContain("InitializeSessionAsync");
        databricks.ShouldContain("BuildDatabricksCallTarget(");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void OnlyProcedureCatalog_EnumeratesProcedureRegistry()
    {
        // SEC-PROC-09: a single visibility path; nothing outside Application/Procedures lists the registry.
        string src = Path.Combine(RepositoryScan.RepoRoot, "src");
        string procedures = Path.Combine(src, "Autheris.Application", "Procedures") + Path.DirectorySeparatorChar;

        var offenders = Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.StartsWith(procedures, StringComparison.Ordinal))
            .Where(f =>
            {
                string text = File.ReadAllText(f);
                return text.Contains("IProcedureRegistry", StringComparison.Ordinal) && text.Contains(".GetAll()", StringComparison.Ordinal);
            })
            .Select(f => Path.GetRelativePath(src, f))
            .ToList();

        offenders.ShouldBeEmpty();
    }
}
