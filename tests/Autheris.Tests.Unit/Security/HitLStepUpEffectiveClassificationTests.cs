namespace Autheris.Tests.Unit.Security;

using Autheris.Application.Policy.Classification;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Policy.Pdp;
using Shouldly;
using Xunit;

/// <summary>
/// The step-up check decides from the effective classifications of the table (global and local scope), reads them for a caller without a
/// decision, and fails closed when they cannot be read.
/// </summary>
[Trait("Category", "Security")]
public sealed class HitLStepUpEffectiveClassificationTests
{
    private static readonly TableIdentifier Patients = new("pg", "hr", "patients");

    private static TableMetadata PatientsTable() => new()
    {
        Identifier = Patients,
        Table = new Table { SourceName = "pg", SchemaName = "hr", TableName = "patients", IsActive = true },
        Columns =
        [
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "id", DataType = "int" },
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "diagnosis", DataType = "text" }
        ]
    };

    private static CountingClassificationRepository RepoWith(TableMetadata table, string column, string code)
    {
        var repository = new CountingClassificationRepository();
        repository.Store.ColumnClassifications.Add(new ColumnClassification
        {
            TableColumnId = table.Columns.Single(c => c.ColumnName == column).Id.ToString(),
            Scope = ClassificationScopes.Local,
            Code = code,
            Source = "test"
        });
        return repository;
    }

    [Fact]
    public async Task Local_special_category_classification_requires_the_step_up()
    {
        var table = PatientsTable();
        var enforcer = new HitLStepUpEnforcer(classificationReader: new EffectiveColumnClassificationReader(RepoWith(table, "diagnosis", ClassificationScopes.PiiSpecialCode)));

        (await enforcer.IsTableStepUpRestrictedAsync(Patients, null, table)).ShouldBeTrue();
    }

    [Fact]
    public async Task Local_ordinary_classification_does_not_require_the_step_up()
    {
        var table = PatientsTable();
        var enforcer = new HitLStepUpEnforcer(classificationReader: new EffectiveColumnClassificationReader(RepoWith(table, "diagnosis", ClassificationScopes.PiiCode)));

        (await enforcer.IsTableStepUpRestrictedAsync(Patients, null, table)).ShouldBeFalse();
    }

    [Fact]
    public async Task Unreadable_classifications_require_the_step_up()
    {
        var table = PatientsTable();
        var repository = RepoWith(table, "diagnosis", ClassificationScopes.PiiCode);
        repository.FailReads = true;
        var enforcer = new HitLStepUpEnforcer(classificationReader: new EffectiveColumnClassificationReader(repository));

        (await enforcer.IsTableStepUpRestrictedAsync(Patients, null, table)).ShouldBeTrue();
    }

    [Fact]
    public async Task Decision_carrying_the_effective_classifications_needs_no_second_read()
    {
        var table = PatientsTable();
        var repository = RepoWith(table, "diagnosis", ClassificationScopes.PiiSpecialCode);
        var effective = await EffectiveColumnClassifications.ResolvePolicyAsync(repository, table, null, TimeProvider.System, CancellationToken.None);
        repository.Reset();
        var decision = TableAccessDecision.Allowed(Patients, new Dictionary<string, ColumnAccessLevel>()) with { ColumnPolicy = effective };
        var enforcer = new HitLStepUpEnforcer(classificationReader: new EffectiveColumnClassificationReader(repository));

        (await enforcer.IsTableStepUpRestrictedAsync(Patients, decision, table)).ShouldBeTrue();
        repository.ClassificationBatchReads.ShouldBe(0);
    }
}
