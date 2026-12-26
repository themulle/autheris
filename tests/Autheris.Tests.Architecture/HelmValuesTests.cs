using System.Diagnostics;
using System.Text.RegularExpressions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Architecture;

public sealed class HelmValuesTests
{
    private const int HelmTimeoutMilliseconds = 60_000;

    [Fact]
    [Trait("Category", "Security")]
    public void Image_tag_is_pinned_and_not_latest()
    {
        var valuesPath = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris", "values.yaml");
        var helpersPath = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris", "templates", "_helpers.tpl");

        File.Exists(valuesPath).ShouldBeTrue();
        File.Exists(helpersPath).ShouldBeTrue();

        var valuesContent = File.ReadAllText(valuesPath);
        var helpersContent = File.ReadAllText(helpersPath);

        // Extract image.tag from values.yaml
        var tagMatch = Regex.Match(valuesContent, @"tag:\s*""?([^""\r\n]*)""?");
        tagMatch.Success.ShouldBeTrue("image.tag must be present in values.yaml");

        var tagValue = tagMatch.Groups[1].Value.Trim();

        // Never allow "latest" as default image tag
        tagValue.ToLowerInvariant().ShouldNotBe("latest");

        // Must be empty (to fall back to AppVersion) or a sha256 digest
        var isTagValid = string.IsNullOrEmpty(tagValue) || tagValue.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase);
        isTagValid.ShouldBeTrue($"image.tag must be empty or a digest, but was '{tagValue}'");

        // Helper autheris.image must fall back to .Chart.AppVersion
        helpersContent.ShouldContain("default .Chart.AppVersion .Values.image.tag");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void App_credentials_separate_from_migration()
    {
        var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
        var valuesPath = Path.Combine(chartRoot, "values.yaml");
        var migrationJobPath = Path.Combine(chartRoot, "templates", "governance-migration-job.yaml");
        var deploymentPath = Path.Combine(chartRoot, "templates", "deployment.yaml");
        var helpersPath = Path.Combine(chartRoot, "templates", "_helpers.tpl");
        var pgRoleSqlPath = Path.Combine(RepositoryScan.RepoRoot, "deploy", "sql", "governance-app-role.postgresql.sql");
        var ssRoleSqlPath = Path.Combine(RepositoryScan.RepoRoot, "deploy", "sql", "governance-app-role.sqlserver.sql");

        var values = File.ReadAllText(valuesPath);
        var migrationJob = File.ReadAllText(migrationJobPath);
        var deployment = File.ReadAllText(deploymentPath);
        var helpers = File.ReadAllText(helpersPath);

        // 1. values.yaml defines distinct runtime and migration secret keys.
        var runtimeSecretKey = ExtractYamlScalar(values, "governanceDb", "connectionStringSecretKey");
        var migrationSecretKey = ExtractYamlScalar(values, "governanceMigrationJob", "migrationConnectionStringSecretKey");
        var migrationExistingSecretMatch = Regex.Match(
            ExtractSection(values, "governanceMigrationJob"),
            @"^\s*existingSecret\s*:",
            RegexOptions.Multiline);

        runtimeSecretKey.ShouldNotBeNullOrWhiteSpace();
        migrationSecretKey.ShouldNotBeNullOrWhiteSpace();
        migrationSecretKey.ShouldNotBe(runtimeSecretKey);
        migrationExistingSecretMatch.Success.ShouldBeTrue("governanceMigrationJob.existingSecret must be declared in values.yaml");

        // 2. Migration job requires separate credentials (trimmed fail guard) and injects MigrationConnectionString.
        migrationJob.ShouldContain("toString | trim");
        migrationJob.ShouldContain("fail \"governanceMigrationJob.migrationConnectionStringSecretKey must reference DDL migration credentials separate from gateway.governanceDb.connectionStringSecretKey\"");
        migrationJob.ShouldContain("Gateway__GovernanceDb__MigrationConnectionString");
        migrationJob.ShouldContain("name: {{ $migSecret }}");
        migrationJob.ShouldContain("key: {{ $migKey }}");

        // 3. Runtime app pod never receives MigrationConnectionString and runs in Migrations__Mode=Verify when migration job is enabled.
        deployment.ShouldNotContain("Gateway__GovernanceDb__MigrationConnectionString");
        helpers.ShouldNotContain("Gateway__GovernanceDb__MigrationConnectionString");
        deployment.ShouldNotContain("migrationConnectionStringSecretKey");
        helpers.ShouldNotContain("migrationConnectionStringSecretKey");
        deployment.ShouldContain("Gateway__GovernanceDb__Migrations__Mode");
        deployment.ShouldContain("value: \"Verify\"");

        // 4. Least-privilege SQL provisioning scripts exist and enforce INSERT+SELECT only on audit log tables.
        File.Exists(pgRoleSqlPath).ShouldBeTrue($"Missing PostgreSQL app-role SQL script: {pgRoleSqlPath}");
        File.Exists(ssRoleSqlPath).ShouldBeTrue($"Missing SQL Server app-role SQL script: {ssRoleSqlPath}");

        var pgSql = File.ReadAllText(pgRoleSqlPath);
        pgSql.ShouldContain("audit_log_entries");
        pgSql.ShouldContain("autheris_schema_migrations");
        pgSql.ShouldContain("REVOKE CREATE ON SCHEMA public FROM PUBLIC");
        pgSql.ShouldContain("GRANT SELECT, INSERT");
        pgSql.ShouldContain("pg_get_serial_sequence");
        pgSql.ShouldContain("rolbypassrls");
        pgSql.ShouldContain("pg_has_role(app_role, c.relowner, 'USAGE')");
        Regex.IsMatch(pgSql, @"GRANT[^;]*\b(UPDATE|DELETE|TRUNCATE|ALL)\b[^;]*audit_log_entries", RegexOptions.IgnoreCase)
            .ShouldBeFalse("PostgreSQL script must never grant UPDATE/DELETE/TRUNCATE/ALL on audit_log_entries");

        var ssSql = File.ReadAllText(ssRoleSqlPath);
        ssSql.ShouldContain("AUDIT_LOG_ENTRIES");
        ssSql.ShouldContain("AUDIT_LOG_TRUNCATE_GUARD");
        ssSql.ShouldContain("autheris_schema_migrations");
        ssSql.ShouldContain("GRANT SELECT, INSERT");
        ssSql.ShouldContain("GRANT VIEW DEFINITION");
        ssSql.ShouldContain("DENY UPDATE, DELETE, ALTER, TAKE OWNERSHIP, REFERENCES");
        ssSql.ShouldNotContain("DENY SELECT, INSERT, UPDATE, DELETE, ALTER, CONTROL");
        ssSql.ShouldNotContain("DENY UPDATE, DELETE, ALTER, CONTROL");
        ssSql.ShouldNotContain("DENY INSERT, UPDATE, DELETE, ALTER, CONTROL");
        ssSql.ShouldContain("N'$' + N'(AppUser)'");
        Regex.IsMatch(ssSql, @"GRANT[^;]*\b(UPDATE|DELETE|ALTER|CONTROL)\b[^;]*AUDIT_LOG_ENTRIES", RegexOptions.IgnoreCase)
            .ShouldBeFalse("SQL Server script must never grant UPDATE/DELETE/ALTER/CONTROL on AUDIT_LOG_ENTRIES");

        // 5. When helm CLI is installed, verify live template rendering & rejection of shared/whitespace credentials.
        var helm = TryFindHelmBinary();
        if (helm is not null)
        {
            var ok = RunHelm(helm, ["template", "autheris", chartRoot, "--set", "governanceMigrationJob.enabled=true"]);
            ok.ExitCode.ShouldBe(0, ok.Output);
            ok.Output.ShouldContain("Gateway__GovernanceDb__MigrationConnectionString");
            var deploymentManifest = ExtractManifestKind(ok.Output, "Deployment");
            deploymentManifest.ShouldNotBeNullOrWhiteSpace();
            deploymentManifest.ShouldContain("value: \"Verify\"");
            deploymentManifest.ShouldNotContain("Gateway__GovernanceDb__MigrationConnectionString");

            var sameKey = RunHelm(helm, ["template", "autheris", chartRoot, "--set", "governanceMigrationJob.enabled=true", "--set", "governanceMigrationJob.migrationConnectionStringSecretKey=connectionString"]);
            sameKey.ExitCode.ShouldNotBe(0);
            sameKey.Output.ShouldContain("must reference DDL migration credentials separate");

            var paddedSameKey = RunHelm(helm, ["template", "autheris", chartRoot, "--set", "governanceMigrationJob.enabled=true", "--set", "governanceMigrationJob.existingSecret= autheris-db-secrets ", "--set", "governanceMigrationJob.migrationConnectionStringSecretKey= connectionString "]);
            paddedSameKey.ExitCode.ShouldNotBe(0);
            paddedSameKey.Output.ShouldContain("must reference DDL migration credentials separate");

            var whitespaceKey = RunHelm(helm, ["template", "autheris", chartRoot, "--set", "governanceMigrationJob.enabled=true", "--set", "governanceMigrationJob.migrationConnectionStringSecretKey=   "]);
            whitespaceKey.ExitCode.ShouldNotBe(0);
            whitespaceKey.Output.ShouldContain("must reference DDL migration credentials separate");

            var emptyKey = RunHelm(helm, ["template", "autheris", chartRoot, "--set", "governanceMigrationJob.enabled=true", "--set", "governanceMigrationJob.migrationConnectionStringSecretKey="]);
            emptyKey.ExitCode.ShouldNotBe(0);
            emptyKey.Output.ShouldContain("must reference DDL migration credentials separate");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void HaGuard_FailsClosed_WhenRedisIncompleteWithMultipleReplicas()
    {
        var helpers = ChartText("templates/_helpers.tpl");
        var guard = ExtractDefine(helpers, "autheris.highAvailabilityGuards");

        // Active for replicas above one or autoscaling, evaluated without the enforceRequiredSettings gate.
        guard.ShouldContain("gt (int .Values.replicaCount) 1");
        guard.ShouldContain("$autoscaling.enabled");
        guard.ShouldNotContain("enforceRequiredSettings");
        ChartText("templates/deployment.yaml").ShouldContain("include \"autheris.highAvailabilityGuards\" .");

        // Redis completeness: enabled by string compare, string-typed and trimmed secret and key, a nil map tolerated.
        guard.ShouldContain("default dict");
        guard.ShouldContain("kindIs \"string\" $redis.existingSecret");
        guard.ShouldContain("kindIs \"string\" $redis.configurationSecretKey");
        guard.ShouldContain("trim $redis.existingSecret");
        guard.ShouldContain("trim $redis.configurationSecretKey");
        guard.ShouldContain("gateway.redis.enabled must be true");
        // Neither a claim nor affinity: fail, affinity compared as a string so "false" never counts.
        guard.ShouldContain("highAvailability.sharedScratch.existingClaim");
        ChartText("templates/_helpers.tpl").ShouldContain("eq (toString (default false $aff.enabled)) \"true\"");

        var helm = TryFindHelmBinary();
        if (helm is not null)
        {
            var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
            var noRedis = RunHelm(helm, ["template", "t", chartRoot, "--set", "gateway.redis.enabled=false"]);
            noRedis.ExitCode.ShouldNotBe(0);
            noRedis.Output.ShouldContain("gateway.redis.enabled must be true");
            var blankKey = RunHelm(helm, ["template", "t", chartRoot, "--set", "gateway.redis.configurationSecretKey=   "]);
            blankKey.ExitCode.ShouldNotBe(0);
            var noAffinity = RunHelm(helm, ["template", "t", chartRoot, "--set-string", "highAvailability.sessionAffinity.enabled=false"]);
            noAffinity.ExitCode.ShouldNotBe(0);
            noAffinity.Output.ShouldContain("highAvailability.sharedScratch.existingClaim");
            var single = RunHelm(helm, ["template", "t", chartRoot, "--set", "replicaCount=1", "--set", "autoscaling.enabled=false", "--set", "gateway.redis.enabled=false"]);
            single.ExitCode.ShouldBe(0, single.Output);
            RunHelm(helm, ["template", "t", chartRoot]).ExitCode.ShouldBe(0);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void HaGuard_MessagesNeverContainValues()
    {
        var guard = ExtractDefine(ChartText("templates/_helpers.tpl"), "autheris.highAvailabilityGuards");
        var failLines = guard.Split('\n').Where(l => Regex.IsMatch(l, @"\{\{-?\s*fail\b")).ToList();
        failLines.Count.ShouldBeGreaterThanOrEqualTo(6);
        foreach (var line in failLines)
        {
            line.ShouldNotContain("printf", customMessage: $"an HA guard message must not format values: {line.Trim()}");
            Regex.IsMatch(line, @"\$[A-Za-z]|\.Values").ShouldBeFalse($"an HA guard message must not print values: {line.Trim()}");
        }

        // Failure text for the extraEnv reserved checks stays value-free as well.
        var helpers = ChartText("templates/_helpers.tpl");
        helpers.ShouldContain("uses a reserved environment variable prefix; it cannot be set");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Production_guard_requires_an_anchor_store_and_never_accepts_the_signer_alone()
    {
        var helpers = ChartText("templates/_helpers.tpl");
        var guards = ExtractDefine(helpers, "autheris.requiredSettingsGuards");
        guards.ShouldContain("include \"autheris.auditAnchorClaim\" .", customMessage: "the guard must require an anchor claim");
        guards.ShouldContain("the anchor needs a persistent store");
        guards.ShouldNotContain("$hasSigner", customMessage: "a signer key only signs anchors; it must never satisfy the store requirement by itself");

        // A signer without an existing claim gets a chart-created claim (kept on uninstall) that the deployment mounts for the anchor file.
        ExtractDefine(helpers, "autheris.auditAnchorClaim").ShouldContain("-audit-anchor");
        var pvc = ChartText("templates/pvc-audit-anchor.yaml");
        pvc.ShouldContain("kind: PersistentVolumeClaim");
        pvc.ShouldContain("helm.sh/resource-policy: keep");
        ChartText("templates/deployment.yaml").ShouldContain("$pvcClaim := include \"autheris.auditAnchorClaim\" .");
        ExtractDefine(helpers, "autheris.appEnv").ShouldContain("if include \"autheris.auditAnchorClaim\" .");

        // The migration job runs the full host startup: it always gets a job-local store (WORM directory next to a signer, else a file).
        var jobEnv = ExtractDefine(helpers, "autheris.jobEnv");
        jobEnv.ShouldContain("- name: Gateway__Audit__ChainAnchorWormDirectory");
        jobEnv.ShouldContain("- name: Gateway__Audit__ChainAnchorPath");

        var helm = TryFindHelmBinary();
        if (helm is not null)
        {
            var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
            var signerOnly = RunHelm(helm, ["template", "t", chartRoot, "--set", "gateway.audit.anchor.signerKey.existingSecret=anchor-secret"]);
            signerOnly.ExitCode.ShouldBe(0, signerOnly.Output);
            signerOnly.Output.ShouldContain("claimName: t-autheris-audit-anchor");
            signerOnly.Output.ShouldContain("name: Gateway__Audit__ChainAnchorPath");
            RunHelm(helm, ["template", "t", chartRoot]).Output.ShouldNotContain("kind: PersistentVolumeClaim");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SharedScratch_RendersOnlyInGatewayDeployment_NeverInMigrationJob()
    {
        var deployment = ChartText("templates/deployment.yaml");
        deployment.ShouldContain("name: shared-scratch");
        deployment.ShouldContain("claimName: {{ $scratchClaim }}");
        deployment.ShouldNotContain("subPath");
        deployment.ShouldNotContain("readOnly: false");

        var job = ChartText("templates/governance-migration-job.yaml");
        job.ShouldNotContain("sharedScratch");
        job.ShouldNotContain("shared-scratch");
        job.ShouldNotContain("highAvailability");
        job.ShouldContain("autheris.jobEnv");

        var helpers = ChartText("templates/_helpers.tpl");
        ExtractDefine(helpers, "autheris.jobEnv").ShouldContain("value: \"/tmp/autheris-jobs\"");
        ExtractDefine(helpers, "autheris.jobEnv").ShouldNotContain("SharedScratchDirectory");
        ExtractDefine(helpers, "autheris.gatewayEnv").ShouldNotContain("AsyncJobs");

        // The container security context keeps fsGroup and runAsNonRoot; the chart adds no privileged or init-container escape hatch.
        var values = ChartText("values.yaml");
        values.ShouldContain("fsGroup: 10001");
        values.ShouldContain("runAsNonRoot: true");
        deployment.ShouldNotContain("initContainers");
        deployment.ShouldNotContain("fsGroupChangePolicy");

        var helm = TryFindHelmBinary();
        if (helm is not null)
        {
            var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
            var rendered = RunHelm(helm, ["template", "t", chartRoot, "--set", "governanceMigrationJob.enabled=true", "--set", "highAvailability.sharedScratch.existingClaim=scratch-rwx"]);
            rendered.ExitCode.ShouldBe(0, rendered.Output);
            var dep = ExtractManifestKind(rendered.Output, "Deployment");
            dep.ShouldContain("claimName: scratch-rwx");
            dep.ShouldContain("Gateway__AsyncJobs__SharedScratchDirectory");
            var jobManifest = ExtractManifestKind(rendered.Output, "Job");
            jobManifest.ShouldNotBeNullOrWhiteSpace();
            jobManifest.ShouldNotContain("scratch-rwx");
            jobManifest.ShouldNotContain("SharedScratchDirectory");
            jobManifest.ShouldContain("/tmp/autheris-jobs");
            foreach (var bad in new[] { "/tmp", "/a/../b", "/app", "/app/data", "/" })
            {
                var r = RunHelm(helm, ["template", "t", chartRoot, "--set", "highAvailability.sharedScratch.existingClaim=scratch-rwx", "--set", $"highAvailability.sharedScratch.mountPath={bad}"]);
                r.ExitCode.ShouldNotBe(0, bad);
                r.Output.ShouldNotContain("scratch-rwx");
            }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SharedScratchFlag_NeverRenderedWithoutClaim()
    {
        var helpers = ChartText("templates/_helpers.tpl");
        var occurrences = Regex.Count(AllTemplates() + ChartText("values.yaml") + ChartText("values.production.yaml"), "SharedScratchDirectory");
        occurrences.ShouldBe(1, "SharedScratchDirectory may be rendered from exactly one place: the claim branch of appEnv");

        var appEnv = ExtractDefine(helpers, "autheris.appEnv");
        var flagIndex = appEnv.IndexOf("SharedScratchDirectory", StringComparison.Ordinal);
        var claimIf = appEnv.IndexOf("{{- if $scratchClaim }}", StringComparison.Ordinal);
        var elseIndex = appEnv.IndexOf("{{- else }}", claimIf, StringComparison.Ordinal);
        claimIf.ShouldBeGreaterThanOrEqualTo(0);
        flagIndex.ShouldBeGreaterThan(claimIf);
        flagIndex.ShouldBeLessThan(elseIndex, "the shared flag must sit inside the claim branch, not the fallback");

        var helm = TryFindHelmBinary();
        if (helm is not null)
        {
            var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
            var rendered = RunHelm(helm, ["template", "t", chartRoot]);
            rendered.ExitCode.ShouldBe(0, rendered.Output);
            rendered.Output.ShouldNotContain("SharedScratchDirectory");
            rendered.Output.ShouldContain("/tmp/autheris-jobs");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Identity_realms_pass_every_option_on_or_refuse_it()
    {
        // The chart knows exactly the options of a realm: a new option without a key here would be unreachable for chart users.
        var define = ExtractDefine(ChartText("templates/_helpers.tpl"), "autheris.realmConfigEntries");
        foreach (var type in new[]
        {
            typeof(Domain.Options.Security.IdentityRealmConfigOptions), typeof(Domain.Options.Security.RealmAdmissionOptions),
            typeof(Domain.Options.Security.SubjectRoleMapping), typeof(Domain.Options.Security.StaticJwksSource),
            typeof(Domain.Options.Security.ScimOptions), typeof(Domain.Options.Security.ScimMassChangeProtectionOptions),
            typeof(Domain.Options.Security.ScimRealmSecretOptions)
        })
        {
            foreach (var property in type.GetProperties(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance))
            {
                var key = char.ToLowerInvariant(property.Name[0]) + property.Name[1..];
                (define.Contains($"\"{key}\"", StringComparison.Ordinal) || define.Contains($"\"{key}Key\"", StringComparison.Ordinal))
                    .ShouldBeTrue($"{type.Name}.{property.Name} has no key in the chart");
            }
        }

        var helm = TryFindHelmBinary();
        if (helm is null)
        {
            return;
        }

        var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
        const string realm = "gateway.authentication.realms.workforce";
        var rendered = RunHelm(helm, ["template", "t", chartRoot, "--set", $"{realm}.kind=EntraWorkforce", "--set", $"{realm}.allowedClientIds[0]=portal",
            "--set", $"{realm}.admission.claimName=tid", "--set", $"{realm}.admission.allowedValues[0]=t1", "--set", $"{realm}.scim.existingSecret=scim-secret",
            "--set", $"{realm}.scim.requireCorrelation=false"]);
        rendered.ExitCode.ShouldBe(0, rendered.Output);
        rendered.Output.ShouldContain("Authentication__Realms__Realms__workforce__AllowedClientIds__0: \"portal\"");
        rendered.Output.ShouldContain("Authentication__Realms__Realms__workforce__Admission__AllowedValues__0: \"t1\"");
        rendered.Output.ShouldContain("Authentication__Realms__Realms__workforce__Scim__RequireCorrelation: \"false\"");
        rendered.Output.ShouldContain("name: Authentication__Realms__Realms__workforce__Scim__PrimarySecret");

        // Empty and null values count as not set.
        foreach (var setting in new[] { "admission=null", "admission.claimName=", "issuers=null", "allowedGatewayRoles=null", "allowedClientIds=null", "allowedClientIds={}", "allowedClientIds=", "scim=null", "jwks=null" })
        {
            var accepted = RunHelm(helm, ["template", "t", chartRoot, "--set", $"{realm}.kind=EntraWorkforce", "--set", $"{realm}.{setting}"]);
            accepted.ExitCode.ShouldBe(0, setting + ": " + accepted.Output);
            accepted.Output.ShouldNotContain("Realms__workforce__Admission");
        }

        var notes = ChartText("templates/NOTES.txt");
        notes.ShouldContain("allowedClientIds is empty. The realm accepts the tokens of every client");
        notes.ShouldContain("admission is empty. The realm admits every principal");

        // --set removes a null key, a values file keeps it.
        var values = Path.Combine(Path.GetTempPath(), $"autheris-realms-{Guid.NewGuid():N}.yaml");
        try
        {
            File.WriteAllText(values, "gateway: {authentication: {realms: {workforce: {kind: EntraWorkforce, admission: null, issuers: null, allowedGatewayRoles: null, allowedClientIds: [], scim: null}}}}");
            var accepted = RunHelm(helm, ["template", "t", chartRoot, "-f", values]);
            accepted.ExitCode.ShouldBe(0, accepted.Output);
        }
        finally
        {
            File.Delete(values);
        }

        foreach (var (setting, message) in new[]
        {
            ("admission.claim=tid", "admission.claim is not a known setting"),
            ("admission.allowedValues[0]=t1", "admission needs claimName and allowedValues"),
            ("admission.claimName=tid", "admission needs claimName and allowedValues"),
            ("allowedClients[0]=portal", "allowedClients is not a known setting"),
            ("allowedClientIds=portal", "allowedClientIds must be a list"),
            ("scim.primarySecret=value", "scim.primarySecret is not a known setting")
        })
        {
            var refused = RunHelm(helm, ["template", "t", chartRoot, "--set", $"{realm}.kind=EntraWorkforce", "--set", $"{realm}.{setting}"]);
            refused.ExitCode.ShouldNotBe(0, setting);
            refused.Output.ShouldContain(message);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void StickyCookie_IsSecureHttpOnlySameSite_WithFixedGenericName()
    {
        var helpers = ChartText("templates/_helpers.tpl");
        ExtractDefine(helpers, "autheris.affinityCookieName").ShouldContain("autheris_affinity");

        var service = ChartText("templates/service.yaml");
        service.ShouldContain("traefik.ingress.kubernetes.io/service.sticky.cookie.secure: \"true\"");
        service.ShouldContain("traefik.ingress.kubernetes.io/service.sticky.cookie.httponly: \"true\"");
        service.ShouldContain("traefik.ingress.kubernetes.io/service.sticky.cookie.samesite");
        service.ShouldContain("autheris.affinityCookieName");
        service.ShouldNotContain(".Release");

        var ingress = ChartText("templates/ingress-traefik.yaml");
        ingress.ShouldContain("nginx.ingress.kubernetes.io/affinity\" \"cookie\"");
        ingress.ShouldContain("session-cookie-secure\" \"true\"");
        ingress.ShouldContain("session-cookie-samesite");
        ingress.ShouldContain("autheris.affinityCookieName");
        ExtractDefine(helpers, "autheris.affinityCookieName").ShouldNotContain(".Release");

        // The overrides cannot disable Secure or HttpOnly while affinity is on.
        ExtractDefine(helpers, "autheris.highAvailabilityGuards").ShouldContain("cookie.secure and .httpOnly must stay true");
        ChartText("values.yaml").ShouldContain("sameSite: lax");
        ChartText("templates/service-admin-blocked.yaml").ShouldNotContain("sticky");

        var helm = TryFindHelmBinary();
        if (helm is not null)
        {
            var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
            var traefik = RunHelm(helm, ["template", "t", chartRoot]);
            traefik.ExitCode.ShouldBe(0, traefik.Output);
            traefik.Output.ShouldContain("service.sticky.cookie.name: \"autheris_affinity\"");
            traefik.Output.ShouldContain("service.sticky.cookie.secure: \"true\"");
            traefik.Output.ShouldContain("service.sticky.cookie.httponly: \"true\"");
            var nginx = RunHelm(helm, ["template", "t", chartRoot, "--set", "ingress.className=nginx"]);
            nginx.ExitCode.ShouldBe(0, nginx.Output);
            nginx.Output.ShouldContain("nginx.ingress.kubernetes.io/affinity: cookie");
            nginx.Output.ShouldContain("session-cookie-secure: \"true\"");
            RunHelm(helm, ["template", "t", chartRoot, "--set", "highAvailability.sessionAffinity.cookie.secure=false"]).ExitCode.ShouldNotBe(0);
            RunHelm(helm, ["template", "t", chartRoot, "--set", "highAvailability.sessionAffinity.cookie.httpOnly=false"]).ExitCode.ShouldNotBe(0);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ServiceAffinity_ClientIpHasBoundedTimeout()
    {
        var service = ChartText("templates/service.yaml");
        service.ShouldContain("sessionAffinity: ClientIP");
        service.ShouldContain("timeoutSeconds:");
        service.ShouldContain("\"min\" 1 \"max\" 86400");

        var values = ChartText("values.yaml");
        var section = ExtractSection(values, "sessionAffinity");
        var match = Regex.Match(section, @"clientIPTimeoutSeconds:\s*(?<s>\d+)");
        match.Success.ShouldBeTrue();
        int.Parse(match.Groups["s"].Value).ShouldBeInRange(1, 10800);

        // The admin-blocked Service never carries affinity.
        var blocked = ChartText("templates/service-admin-blocked.yaml");
        blocked.ShouldNotContain("sessionAffinity");
        blocked.ShouldNotContain("highAvailability");

        var helm = TryFindHelmBinary();
        if (helm is not null)
        {
            var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
            var ok = RunHelm(helm, ["template", "t", chartRoot]);
            ok.ExitCode.ShouldBe(0, ok.Output);
            ok.Output.ShouldContain("sessionAffinity: ClientIP");
            ok.Output.ShouldContain("timeoutSeconds: 10800");
            RunHelm(helm, ["template", "t", chartRoot, "--set", "highAvailability.sessionAffinity.clientIPTimeoutSeconds=86401"]).ExitCode.ShouldNotBe(0);
            RunHelm(helm, ["template", "t", chartRoot, "--set", "highAvailability.sessionAffinity.clientIPTimeoutSeconds=0"]).ExitCode.ShouldNotBe(0);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ExtraEnv_ReservedPrefixes_IncludeAsyncJobsAndRedis()
    {
        var helpers = ChartText("templates/_helpers.tpl");
        var line = helpers.Split('\n').Single(l => l.Contains("$reservedPrefixes := list", StringComparison.Ordinal));
        line.ShouldContain("\"gateway__asyncjobs__\"");
        line.ShouldContain("\"gateway__caching__redis__\"");
        // The reserved comparison is made on the lower-cased name.
        helpers.ShouldContain("| toString | trim | lower");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ProductionValues_RenderWithHaGuardActive()
    {
        var production = ChartText("values.production.yaml");
        Regex.IsMatch(production, @"(?m)^replicaCount:\s*[2-9]").ShouldBeTrue();
        var redis = ExtractSection(ExtractSection(production, "gateway"), "redis");
        redis.ShouldContain("enabled: true");
        redis.ShouldContain("existingSecret: \"autheris-redis-secrets\"");
        redis.ShouldContain("configurationSecretKey: \"configuration\"");
        var affinity = ExtractSection(ExtractSection(production, "highAvailability"), "sessionAffinity");
        affinity.ShouldContain("enabled: true");

        // The kind boot job runs one replica without HPA: the guard stays inactive and its overlay is unchanged.
        var boot = RepositoryScan.ReadText("deploy/scripts/helm-boot-test.sh");
        boot.ShouldContain("replicaCount: 1");
        Regex.IsMatch(boot, @"autoscaling:\s*\r?\n\s+enabled: false").ShouldBeTrue();

        var verify = RepositoryScan.ReadText("deploy/scripts/verify-hardening.sh");
        verify.ShouldContain("expect_failure_no_leak");
        verify.ShouldContain("HA with shared scratch claim and affinity off");

        var helm = TryFindHelmBinary();
        if (helm is not null)
        {
            var chartRoot = Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris");
            var rendered = RunHelm(helm, ["template", "t", chartRoot, "-f", Path.Combine(chartRoot, "values.production.yaml"), "--set", "image.digest=sha256:0"]);
            // Other production settings are still missing, but never the HA guard.
            rendered.Output.ShouldNotContain("gateway.redis.enabled must be true");
            rendered.Output.ShouldNotContain("sharedScratch.existingClaim");
        }
    }

    private static string ExtractDefine(string helpers, string name)
    {
        var start = helpers.IndexOf($"define \"{name}\"", StringComparison.Ordinal);
        start.ShouldBeGreaterThanOrEqualTo(0, $"template define '{name}' not found");
        var nextComment = helpers.IndexOf("\n{{/*", start, StringComparison.Ordinal);
        var nextDefine = helpers.IndexOf("{{- define", start + 1, StringComparison.Ordinal);
        var end = new[] { nextComment, nextDefine, helpers.Length }.Where(i => i > start).Min();
        return helpers[start..end];
    }

    private static string ChartText(string relativePath) =>
        File.ReadAllText(Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris", relativePath.Replace('/', Path.DirectorySeparatorChar)));

    private static string AllTemplates() =>
        string.Join("\n", Directory.GetFiles(Path.Combine(RepositoryScan.RepoRoot, "deploy", "helm", "autheris", "templates"))
            .OrderBy(f => f, StringComparer.Ordinal)
            .Select(File.ReadAllText));

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("AUTHERIS_HMAC_SECRET")]
    [InlineData("Gateway__RestApi__BulkStream__SigningKey")]
    [InlineData("Gateway__Governance__GrantRecords__SigningKey")]
    [InlineData("AUTHERIS_AUDIT_ANCHOR_SIGNER_KEY")]
    [InlineData("Gateway__GovernanceDb__ConnectionString")]
    [InlineData("Gateway__Authentication__ForwardAuth__SharedSecret")]
    public void Chart_secret_env_vars_use_secretKeyRef_not_literals(string envName)
    {
        var helpers = ChartText("templates/_helpers.tpl");
        var match = Regex.Match(helpers, $@"- name: {Regex.Escape(envName)}\r?\n(?<body>(?:[ \t]+[^\r\n]*\r?\n)+)");
        match.Success.ShouldBeTrue($"{envName} is not rendered by the chart helpers");
        var body = match.Groups["body"].Value;
        body.ShouldContain("valueFrom:");
        body.ShouldContain("secretKeyRef:");
        Regex.IsMatch(body, @"^\s+value:", RegexOptions.Multiline).ShouldBeFalse($"{envName} must not carry a literal value");

        // The values files never carry key material: secrets are referenced by Secret name only.
        foreach (var file in new[] { "values.yaml", "values.production.yaml" })
        {
            Regex.IsMatch(ChartText(file), @"BEGIN [A-Z ]*PRIVATE KEY").ShouldBeFalse($"{file} must not contain a PEM private key");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Chart_configmap_contains_no_key_material_names()
    {
        var helpers = ChartText("templates/_helpers.tpl");
        var start = helpers.IndexOf("define \"autheris.configData\"", StringComparison.Ordinal);
        var end = helpers.IndexOf("define \"autheris.gatewayEnv\"", StringComparison.Ordinal);
        start.ShouldBeGreaterThanOrEqualTo(0);
        end.ShouldBeGreaterThan(start);
        var configData = helpers[start..end];

        Regex.IsMatch(configData, @"SigningKey|HmacSecret|SignerKey|ConnectionString|Password|ForwardAuth__SharedSecret:")
            .ShouldBeFalse("the ConfigMap data must not carry key material or connection strings (they are injected through secretKeyRef)");
        ChartText("templates/configmap.yaml").ShouldNotContain("existingSecret");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Every_existingSecret_value_is_referenced_by_a_template()
    {
        var values = ChartText("values.yaml").Split('\n');
        var templates = AllTemplates();
        var stack = new List<(int Indent, string Key)>();
        var checkedCount = 0;

        foreach (var raw in values)
        {
            var line = raw.TrimEnd('\r');
            var m = Regex.Match(line, @"^(?<indent> *)(?<key>[A-Za-z0-9_]+):");
            if (!m.Success)
            {
                continue;
            }

            var indent = m.Groups["indent"].Length;
            var key = m.Groups["key"].Value;
            stack.RemoveAll(e => e.Indent >= indent);
            if (key.EndsWith("existingSecret", StringComparison.OrdinalIgnoreCase))
            {
                var parent = stack.Count > 0 ? stack[^1].Key : string.Empty;
                templates.ShouldContain("." + key, customMessage: $"values key '{parent}.{key}' is not referenced by any template");
                parent.ShouldNotBeEmpty();
                templates.ShouldContain("." + parent, customMessage: $"values section '{parent}' (holding '{key}') is not referenced by any template");
                checkedCount++;
            }

            stack.Add((indent, key));
        }

        checkedCount.ShouldBeGreaterThanOrEqualTo(8, "the scan must find the existingSecret values of the chart");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Helm_render_guards_do_not_print_values()
    {
        var failLines = AllTemplates().Split('\n').Where(l => Regex.IsMatch(l, @"\{\{-?\s*fail\b")).ToList();
        failLines.ShouldNotBeEmpty();
        foreach (var line in failLines)
        {
            Regex.IsMatch(line, @"\.Values|toYaml|toJson|\$entry|\$hmac|\$bulk|\$grant|\$signer|\$keytab|\$pvc|\$mount|\$file|\$security")
                .ShouldBeFalse($"a render guard must not print values: {line.Trim()}");
        }

        // The required-settings guards exist and name the values path to set.
        var helpers = ChartText("templates/_helpers.tpl");
        foreach (var path in new[]
        {
            "gateway.security.hmacSecretExistingSecret",
            "gateway.security.bulkStreamSigningKey.existingSecret",
            "gateway.security.grantRecordsSigningKey.existingSecret",
            "gateway.audit.anchor.signerKey",
            "gateway.authentication.kerberos.keytab.existingSecret",
            "reserved environment variable",
            "must not be inside /app/data or /tmp",
        })
        {
            helpers.ShouldContain(path);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Keytab_mount_is_readonly_with_mode_0400()
    {
        var deployment = ChartText("templates/deployment.yaml");
        Regex.IsMatch(deployment, @"- name: krb5-keytab\r?\n\s+mountPath:[^\r\n]*\r?\n\s+readOnly: true")
            .ShouldBeTrue("the keytab must be mounted read-only");
        deployment.ShouldContain("defaultMode: 0400");
        Regex.IsMatch(deployment, @"secretName:[^\r\n]*\r?\n\s+defaultMode: 0400\r?\n\s+items:")
            .ShouldBeTrue("the keytab volume must be limited to the configured key with mode 0400");
        ChartText("templates/_helpers.tpl").ShouldContain("KRB5_KTNAME");

        // The migration job mounts the keytab under the same rules and never mounts the anchor volume claim.
        var job = ChartText("templates/governance-migration-job.yaml");
        Regex.IsMatch(job, @"- name: krb5-keytab\r?\n\s+mountPath:[^\r\n]*\r?\n\s+readOnly: true").ShouldBeTrue("the job keytab must be mounted read-only");
        job.ShouldContain("defaultMode: 0400");
        job.ShouldNotContain("persistentVolumeClaim");

        // The container hardening is not weakened by the writable data volume.
        var values = ChartText("values.yaml");
        values.ShouldContain("readOnlyRootFilesystem: true");
        values.ShouldContain("allowPrivilegeEscalation: false");
        values.ShouldContain("runAsNonRoot: true");
        Regex.IsMatch(values, @"capabilities:\s*\r?\n\s+drop:\s*\r?\n\s+- ALL").ShouldBeTrue();
        deployment.ShouldNotContain("readOnlyRootFilesystem: false");
        Regex.IsMatch(deployment, @"- name: data\r?\n\s+\{\{- if \.Values\.dataVolume\.sizeLimit \}\}\r?\n\s+emptyDir:\r?\n\s+sizeLimit:")
            .ShouldBeTrue("the /app/data volume must be an emptyDir with a size limit");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Ci_helm_boot_job_is_least_privilege_and_pinned()
    {
        var ci = RepositoryScan.ReadText(".github/workflows/ci.yml");
        var jobMatch = Regex.Match(ci, @"(?ms)^  helm-boot:[ \t]*\r?\n(?<body>.*?)(?=^  [A-Za-z0-9_-]+:[ \t]*\r?$|\z)");
        jobMatch.Success.ShouldBeTrue("ci.yml must define the helm-boot job");
        var job = jobMatch.Groups["body"].Value;

        ci.ShouldNotContain("pull_request_target");
        Regex.IsMatch(ci, @"^permissions: \{\}", RegexOptions.Multiline).ShouldBeTrue("top-level permissions must stay empty");
        Regex.IsMatch(job, @"^    permissions:[ \t]*\r?\n      contents: read[ \t]*\r?\n(?!      )", RegexOptions.Multiline)
            .ShouldBeTrue("the job must grant contents: read only");
        var timeout = Regex.Match(job, @"^    timeout-minutes:\s*(?<m>\d+)", RegexOptions.Multiline);
        timeout.Success.ShouldBeTrue();
        int.Parse(timeout.Groups["m"].Value).ShouldBeLessThanOrEqualTo(20);
        job.ShouldNotContain("secrets.");
        job.ShouldContain("needs: changes");
        job.ShouldContain("deploy/scripts/helm-boot-test.sh");

        var uses = Regex.Matches(job, @"^\s+(?:- )?uses:\s*(?<ref>\S+)(?<rest>.*)$", RegexOptions.Multiline);
        uses.Count.ShouldBeGreaterThan(0);
        foreach (Match u in uses)
        {
            Regex.IsMatch(u.Groups["ref"].Value, @"@[0-9a-f]{40}$").ShouldBeTrue($"action must be pinned by full commit SHA: {u.Value.Trim()}");
            Regex.IsMatch(u.Groups["rest"].Value, @"#\s*v\d").ShouldBeTrue($"action pin needs a version comment: {u.Value.Trim()}");
        }

        var script = RepositoryScan.ReadText("deploy/scripts/helm-boot-test.sh");
        Regex.IsMatch(script, @"KIND_NODE_IMAGE='kindest/node:v[0-9.]+@sha256:[0-9a-f]{64}'").ShouldBeTrue("kind node image must be pinned by digest");
        Regex.IsMatch(script, @"PG_IMAGE='[^']+@sha256:[0-9a-f]{64}'").ShouldBeTrue("PostgreSQL image must be pinned by digest");
        Regex.IsMatch(script, @"KIND_SHA256='[0-9a-f]{64}'").ShouldBeTrue("kind binary checksum must be pinned");
        script.ShouldContain("sha256sum -c");
        script.ShouldContain("openssl rand");
        script.ShouldContain("openssl req");
        script.ShouldContain("enforceRequiredSettings: true");
        script.ShouldNotContain("enforceRequiredSettings: false");
        script.ShouldContain("rollout restart");
        script.ShouldNotContain("set -x");
        script.ShouldNotContain("get secret");
        script.ShouldNotContain("helm get values");
        script.ShouldNotContain("-o yaml");
    }

    private static string ExtractSection(string yaml, string sectionKey)
    {
        var match = Regex.Match(
            yaml,
            $@"^(?<indent>[ \t]*){Regex.Escape(sectionKey)}:\s*\r?\n(?<body>(?:\k<indent>[ \t]+[^\r\n]*\r?\n|\s*\r?\n)*)",
            RegexOptions.Multiline);
        match.Success.ShouldBeTrue($"YAML section '{sectionKey}' not found in values.yaml");
        return match.Groups["body"].Value;
    }

    private static string ExtractYamlScalar(string yaml, string sectionKey, string propertyKey)
    {
        var section = ExtractSection(yaml, sectionKey);
        var match = Regex.Match(
            section,
            $@"^[ \t]*{Regex.Escape(propertyKey)}:\s*""?(?<val>[^""#\r\n]*)""?",
            RegexOptions.Multiline);
        match.Success.ShouldBeTrue($"YAML property '{sectionKey}.{propertyKey}' not found in values.yaml");
        return match.Groups["val"].Value.Trim();
    }

    private static string? TryFindHelmBinary()
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv))
        {
            return null;
        }

        var binaryName = OperatingSystem.IsWindows() ? "helm.exe" : "helm";
        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(dir, binaryName);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private static (int ExitCode, string Output) RunHelm(string helmPath, IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo(helmPath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using var process = Process.Start(psi)!;
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        // CI runners under load have needed more than 10 s for a cold `helm template`; 60 s still catches a hung process.
        if (!process.WaitForExit(HelmTimeoutMilliseconds))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"helm {string.Join(' ', args)} timed out after {HelmTimeoutMilliseconds / 1000}s");
        }

        Task.WaitAll(stdoutTask, stderrTask);
        return (process.ExitCode, stdoutTask.Result + "\n" + stderrTask.Result);
    }

    private static string ExtractManifestKind(string renderedYaml, string kind)
    {
        foreach (var doc in Regex.Split(renderedYaml, @"(?m)^---\s*$"))
        {
            if (Regex.IsMatch(doc, $@"(?m)^kind:\s*{Regex.Escape(kind)}\s*$"))
            {
                return doc;
            }
        }

        return string.Empty;
    }
}
