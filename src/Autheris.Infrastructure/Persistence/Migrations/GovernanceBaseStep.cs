using System.Globalization;
using System.Text;

namespace Autheris.Infrastructure.Persistence.Migrations;

/// <summary>
/// Step 0001 <c>governance_base_v3</c>: the frozen governance schema base, loaded from the embedded SQL file of the engine
/// (<c>Base/governance-base-v3.&lt;engine&gt;.sql</c>, one section per table group, batches separated by <c>-- batch</c>). The checksum is a
/// content hash of the normalised text, so any edit of the base is a checksum mismatch. The base is non-idempotent and runs in one
/// transaction: it either leaves the full schema and its history row or nothing. Databases created by a retired base (<c>baseline_governance_schema</c>
/// or <c>governance_base_v2</c>) are recognised by <see cref="DetectLegacyBase"/> and rejected.
/// </summary>
internal static class GovernanceBaseStep
{
    internal const string Name = "governance_base_v3";

    internal const string LegacyBaseName = "baseline_governance_schema";

    /// <summary>The retired v2 base, superseded by <see cref="Name"/> together with its forward steps.</summary>
    internal const string RetiredV2BaseName = "governance_base_v2";

    /// <summary>The names of every retired base; a history row 1 with one of them marks a database of an earlier build.</summary>
    internal static readonly IReadOnlySet<string> RetiredBaseNames = new HashSet<string>(StringComparer.Ordinal) { LegacyBaseName, RetiredV2BaseName };

    private static readonly string[] LegacyStepFileNames =
    [
        "0002_key_and_index_column_direction",
        "0003_tenant_default_removal_and_request_tenant",
        "0004_physical_nonunique_indexes",
        "0005_catalog_min_group_size",
        "0006_remove_breakglass_assignments",
        "0007_orphan_tables",
        "0008_column_collation",
        "0009_write_grants",
        "0010_table_column_ordinal",
        "0011_role_grantee_and_profile_assignment_retirement",
        "0012_dbt_unique_id",
        "0013_scim_identity_correlation",
        "0014_catalog_discovery",
        "0015_consent_api",
        "0016_policy_epochs_change_version",
        "0017_usage_accounting",
        "0018_consent_row_scopes",
        "0019_pattern_grants",
        "0020_data_classifications",
        "0021_consent_classification_access",
        "0022_docs_store",
        "0023_drop_is_sensitive",
        "0024_drop_superseded_governance_columns",
        "0025_golden_queries",
        "0026_doc_links",
        "0027_drop_legacy_governance_columns",
        "0028_data_products",
        "0029_drop_role_grantee",
        "0030_table_object_kind",
        "0031_access_profile_items",
        "0032_functional_right_mapping_pending_approval",
        "0033_metric_view_kind_and_column_role",
        "0034_virtual_filter_key_set_max_keys",
        "0035_drop_consent_row_filter_key_set_columns",
        "0036_governance_domains_and_protection",
        "0037_drop_recertification",
        "0038_drop_table_sensitivity",
        "0039_data_product_container",
        "0040_discovery_artifact_provenance",
        "0041_permission_requests_and_grant_kinds",
        "0042_expiry_notice_stages",
        "0043_single_approval_cleanup",
        "0044_retire_classification_clear",
        "0045_drop_table_ownership",
        "0046_manifest_proposals",
        "0047_approval_step_identifiers",
        "0048_deputy_relations",
        "0049_table_write_policies",
        "0050_external_system_role",
        "0051_consents_request_generation",
        "0052_uc_provisioning",
        "0053_uc_drift_revert_intents",
        "0054_table_source_metadata",
        "0055_procedure_definitions",
        "0056_tables_object_kind_procedure",
        "0057_tables_object_kind_semantic_model",
        "0058_table_relations_source",
        "0059_data_product_source_meta",
        "0060_datasource_secrets"
    ];

    /// <summary>The forward steps of the retired v2 base, folded into <see cref="Name"/>.</summary>
    private static readonly string[] RetiredV2StepFileNames =
    [
        "0002_classification_source_provenance",
        "0003_access_profile_assignment_decisions"
    ];

    /// <summary>The identity checksums of the retired base on PostgreSQL and SQL Server.</summary>
    internal static readonly IReadOnlySet<string> LegacyBaseChecksums = new HashSet<string>(StringComparer.Ordinal)
    {
        MigrationStep.ComputeChecksum("postgresql:0001:baseline_governance_schema:v1"),
        MigrationStep.ComputeChecksum("sqlserver:0001:baseline_governance_schema:v1"),
    };

    /// <summary>Tables the retired base or its steps created that the current base no longer has (their presence marks a legacy database).</summary>
    internal static readonly IReadOnlySet<string> LegacyOnlyTables = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "ITSM_OUTBOX",
        "CONSUMER_APP_DAILY",
        "CONSUMER_APP_ACTOR_DAILY",
        "COLUMN_MASKING_RULES",
        "ROLES",
        "ROLE_MEMBERS",
        "ACCESS_POLICIES",
        "ACCESS_POLICY_GRANTEES",
        "ACCESS_POLICY_SELECTORS",
        "RECERT_CAMPAIGNS",
        "RECERT_ITEMS",
        "DATA_OWNERS",
        "TABLE_OWNERS",
        "DATA_OWNER_DELEGATIONS",
        "consent_classification_access",
        "data_source_owners",
    };

    /// <summary>The frozen (version, name) pairs of the retired steps 0002 to 0060 of the v1 base. Future step names must never collide with them.</summary>
    internal static readonly IReadOnlySet<(int Version, string Name)> LegacyStepNames = ParseStepNames(LegacyStepFileNames);

    /// <summary>The frozen (version, name) pairs of the retired forward steps of the v2 base. Future step names must never collide with them.</summary>
    internal static readonly IReadOnlySet<(int Version, string Name)> RetiredV2StepNames = ParseStepNames(RetiredV2StepFileNames);

    private static HashSet<(int Version, string Name)> ParseStepNames(IEnumerable<string> files) => files
        .Select(f => (Version: int.Parse(f.AsSpan(0, 4), CultureInfo.InvariantCulture), Name: f[5..]))
        .ToHashSet();

    internal static string ResourceName(string engine) => $"governance-base-v3.{engine}.sql";

    /// <summary>The normalised base SQL of an engine (BOM stripped, LF line endings). Fails closed when the resource is missing or empty.</summary>
    internal static string ReadSql(string engine)
    {
        ArgumentException.ThrowIfNullOrEmpty(engine);
        var name = ResourceName(engine);
        using var stream = typeof(GovernanceBaseStep).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"The governance base resource '{name}' is missing (fail closed).");
        using var reader = new StreamReader(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
        var sql = SqlMigrationStep.Normalize(reader.ReadToEnd());
        return string.IsNullOrWhiteSpace(sql)
            ? throw new InvalidOperationException($"The governance base resource '{name}' is empty (fail closed).")
            : sql;
    }

    /// <summary>Content checksum of a normalised base text.</summary>
    internal static string ComputeChecksum(string engine, string normalizedSql) => SqlMigrationStep.ComputeChecksum(engine, 1, Name, normalizedSql);

    /// <summary>The base batches of a normalised text (cut at <c>-- batch</c> markers).</summary>
    internal static string[] Batches(string normalizedSql) => SqlMigrationStep.SplitBatches(normalizedSql);

    /// <summary>The runtime step 0001: transactional, runs every batch on the step transaction.</summary>
    internal static MigrationStep Load(string engine)
    {
        var sql = ReadSql(engine);
        var batches = Batches(sql);
        return new MigrationStep(1, Name, ComputeChecksum(engine, sql), ctx => SqlMigrationStep.ExecuteBatchesAsync(ctx, batches), Transactional: true);
    }

    /// <summary>
    /// Pure legacy detection over the applied history. Returns the fail-closed exception (code <c>GOVERNANCE_SCHEMA_UNSUPPORTED_BASE</c>)
    /// when the database was created by a retired base, or null. A database is legacy when row 1 names a retired base (v1 or v2) or carries
    /// one of the v1 checksums, when any applied row is one of the retired steps of v1 or v2 (hybrid history), or when versions above 1 are
    /// applied while row 1 is not exactly this base. Any other row 1 deviation is left to the history check, which fails closed as well.
    /// </summary>
    internal static GovernanceSchemaDriftException? DetectLegacyBase(IReadOnlyCollection<(int Version, string Name, string Checksum)> applied, string expectedBaseChecksum, string expectedBaseName = Name)
    {
        ArgumentNullException.ThrowIfNull(applied);
        ArgumentException.ThrowIfNullOrEmpty(expectedBaseChecksum);
        if (applied.Count == 0)
        {
            return null;
        }

        var maxApplied = applied.Max(a => a.Version);
        var row1 = applied.Where(a => a.Version == 1).ToArray();
        var legacyRow1 = row1.Any(a => RetiredBaseNames.Contains(a.Name) || LegacyBaseChecksums.Contains(a.Checksum));
        var legacyStep = applied.Any(a => a.Version >= 2 && (LegacyStepNames.Contains((a.Version, a.Name)) || RetiredV2StepNames.Contains((a.Version, a.Name))));
        var exactRow1 = row1.Length == 1 && string.Equals(row1[0].Name, expectedBaseName, StringComparison.Ordinal) && string.Equals(row1[0].Checksum, expectedBaseChecksum, StringComparison.Ordinal);
        var higherWithoutBase = maxApplied >= 2 && !exactRow1;
        if (!legacyRow1 && !legacyStep && !higherWithoutBase)
        {
            return null;
        }

        return new GovernanceSchemaDriftException(
            GovernanceMigrationCodes.UnsupportedBase,
            string.Create(CultureInfo.InvariantCulture,
                $"The governance database was created by an earlier build (former base '{LegacyBaseName}' or '{RetiredV2BaseName}') or is not based on '{Name}'; the highest applied version is {maxApplied:D4} and this build requires base '{Name}'. Recreate the governance database with this build; nothing was executed."));
    }
}
