namespace Autheris.Api.Endpoints;

using Autheris.Api.Errors;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Paging;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;

public static partial class VirtualFilterEndpoints
{
    internal const string ListRouteId = "governance.virtual-filters.list";

    internal static async Task<IResult> ListAsync(HttpContext context, VirtualFilterAdministrationService service)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        if (!CanRead(security))
        {
            return Forbidden();
        }

        if (!InMemoryListPaging.TryRead(context, ListRouteId, out var paging, out var pagingProblem))
        {
            return pagingProblem!;
        }

        var snapshot = await service.GetSnapshotAsync(context.RequestAborted).ConfigureAwait(false);
        bool all = security.IsClusterAdmin;

        // Authorization first: only the rows of the caller's tenants are ever counted, ordered or sliced.
        var filters = snapshot.Filters.Where(f => all || f.TenantId == security.TenantId).ToList();
        var profiles = snapshot.Profiles.Where(p => all || p.TenantId == security.TenantId).ToList();
        if (InMemoryListPaging.CheckCeiling(context, Math.Max(filters.Count, profiles.Count)) is { } tooLarge)
        {
            return tooLarge;
        }

        var page = paging!.Slice(filters, static f => f.TenantId.Value + "\u001f" + f.Name, FilterView, withTotal: true);
        var firstPage = paging.Position is null;
        return Results.Ok(new VirtualFilterListPage(
            page.Items, page.NextCursor, page.TotalCount, snapshot.Generation, firstPage ? [.. profiles.Select(ProfileView)] : null));
    }

    internal static async Task<IResult> GetProfileAsync(string name, HttpContext context, VirtualFilterAdministrationService service)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        if (!CanRead(security))
        {
            return Forbidden();
        }

        var tenant = EndpointSecurity.GetRequestTenant(context);
        var snapshot = await service.GetSnapshotAsync(context.RequestAborted).ConfigureAwait(false);
        var profile = snapshot.Profiles.FirstOrDefault(p => p.TenantId == tenant && string.Equals(p.Name, name, StringComparison.Ordinal));
        if (profile is null)
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The requested resource was not found.");
        }

        context.Response.Headers.ETag = IfMatchPrecondition.ToETag(profile.ComputeDefinitionHash());
        return Results.Ok(ProfileView(profile));
    }

    internal static Task<IResult> PutFilterAsync(string name, HttpContext context, VirtualFilterAdministrationService service) =>
        ExecuteAsync(context, requiredRole: null, async (security, actor) =>
        {
            if (!DryRunQuery.TryRead(context, out var dryRun, out var dryRunError))
            {
                return dryRunError!;
            }

            var body = await ReadAsync<FilterBody>(context).ConfigureAwait(false);
            var requiredRole = body.Sql != null ? GatewayRole.GovernanceAdmin : GatewayRole.FilterAdmin;
            if (!security.HasRole(requiredRole))
            {
                return await AuditDeniedAsync(context, security, requiredRole).ConfigureAwait(false);
            }

            var tenant = EndpointSecurity.GetRequestTenant(context);

            if (!IfMatchPrecondition.TryRead(context, required: false, out var expected, out var preconditionError))
            {
                return preconditionError!;
            }

            DryRunQuery.MarkAudit(context, dryRun);
            var saved = await service.SaveFilterAsync(body.ToModel(name, tenant), actor, expected, dryRun, context.RequestAborted).ConfigureAwait(false);
            context.Response.Headers.ETag = IfMatchPrecondition.ToETag(saved.ComputeDefinitionHash());
            return Results.Ok(FilterView(saved));
        });

    internal static Task<IResult> DeleteFilterAsync(string name, HttpContext context, VirtualFilterAdministrationService service) =>
        ExecuteAsync(context, GatewayRole.FilterAdmin, async (security, actor) =>
        {
            await service.DeleteFilterAsync(security.TenantId, name, actor, context.RequestAborted).ConfigureAwait(false);
            return Results.NoContent();
        });

    internal static Task<IResult> PutProfileAsync(string name, HttpContext context, VirtualFilterAdministrationService service) =>
        ExecuteAsync(context, GatewayRole.GovernanceAdmin, async (security, actor) =>
        {
            if (!DryRunQuery.TryRead(context, out var dryRun, out var dryRunError))
            {
                return dryRunError!;
            }

            var body = await ReadAsync<ProfileBody>(context).ConfigureAwait(false);
            var tenant = EndpointSecurity.GetRequestTenant(context);

            // Declarative grant (D5): Data Governance of the target tenant only, checked here and again in the service.
            if (!IsDataGovernance(context, security, tenant))
            {
                return await AuditDeniedAsync(context, security, GatewayRole.GovernanceAdmin).ConfigureAwait(false);
            }

            if (!IfMatchPrecondition.TryRead(context, required: false, out var expected, out var preconditionError))
            {
                return preconditionError!;
            }

            var model = body.ToModel(name, tenant);
            DryRunQuery.MarkAudit(context, dryRun);
            var saved = await service.SaveProfileAsync(model, actor with { IsDataGovernance = true }, body.ExplicitKeyBudgets(model), expected, dryRun, context.RequestAborted).ConfigureAwait(false);
            context.Response.Headers.ETag = IfMatchPrecondition.ToETag(saved.ComputeDefinitionHash());
            return Results.Ok(ProfileView(saved));
        });

    internal static Task<IResult> DeleteProfileAsync(string name, HttpContext context, VirtualFilterAdministrationService service) =>
        ExecuteAsync(context, GatewayRole.GovernanceAdmin, async (security, actor) =>
        {
            if (!IsDataGovernance(context, security, security.TenantId))
            {
                return await AuditDeniedAsync(context, security, GatewayRole.GovernanceAdmin).ConfigureAwait(false);
            }

            await service.DeleteProfileAsync(security.TenantId, name, actor with { IsDataGovernance = true }, context.RequestAborted).ConfigureAwait(false);
            return Results.NoContent();
        });

    private static object FilterView(VirtualFilter f) => new
    {
        id = f.Id,
        tenant = f.TenantId.Value,
        name = f.Name,
        source = f.Source,
        sql = f.Sql,
        target_columns = f.TargetKeyColumns,
        key_columns = f.KeyColumns,
        from = f.Structured == null ? null : new { table = $"{f.Structured.From.Schema}.{f.Structured.From.TableName}", alias = f.Structured.FromAlias },
        joins = f.Structured?.Joins.Select(j => new { table = $"{j.Table.Schema}.{j.Table.TableName}", alias = j.Alias, left = j.LeftColumn, right = j.RightColumn }),
        where = f.Structured?.Where.Select(w => new { column = w.Column, op = ConditionOperatorName(w.Operator), value = w.Value }),
        valid_from = f.ValidFromColumn,
        valid_to = f.ValidToColumn,
        supersedes = f.Supersedes,
        parameters = f.Parameters.Select(p => new { name = p.Name, type = p.Type.ToWire(), is_list = p.IsList, max_values = p.MaxValues }),
        evaluation_mode = f.EvaluationMode.ToWire(),
        key_set_max_age_seconds = f.KeySetMaxAge?.TotalSeconds,
        key_set_max_keys = f.KeySetMaxKeys,
        managed_by = f.ManagedBy,
        definition_hash = f.ComputeDefinitionHash(),
        status = f.Status.ToString(),
        created_by = f.CreatedBy?.Value,
        approved_by = f.ApprovedBy?.Value,
        approved_at = f.ApprovedAt,
        updated_by = f.UpdatedBy,
        updated_at = f.UpdatedAt
    };

    private static object ProfileView(VirtualFilterAccessProfile p) => new
    {
        id = p.Id,
        tenant = p.TenantId.Value,
        name = p.Name,
        grantee = new { type = p.GranteeType.ToString().ToLowerInvariant(), sid = p.GranteeSid?.Value },
        scope = p.Scope,
        uncovered = p.Uncovered is { } uncovered ? VirtualFilterBindingValidator.FormatEnum(uncovered) : null,
        bindings = p.Bindings.Select(b => new
        {
            filter = b.FilterName,
            target = b.TargetPattern,
            object_kinds = b.ObjectKinds.ToString(),
            time_column = b.TimeColumn,
            map = b.ColumnMap,
            strategy = VirtualFilterBindingValidator.FormatEnum(b.Strategy),
            pushdown_format = b.PushdownFormat is { } format ? VirtualFilterBindingValidator.FormatEnum(format) : null,
            max_pushdown_keys = b.MaxPushdownKeys
        }),
        managed_by = p.ManagedBy,
        definition_hash = p.ComputeDefinitionHash(),
        status = p.Status.ToString(),
        created_by = p.CreatedBy?.Value,
        approved_by = p.ApprovedBy?.Value,
        approved_at = p.ApprovedAt,
        updated_by = p.UpdatedBy,
        updated_at = p.UpdatedAt
    };

    private static string ConditionOperatorName(FilterConditionOperator op) => op switch
    {
        FilterConditionOperator.Eq => "eq",
        FilterConditionOperator.NotEq => "neq",
        FilterConditionOperator.IsNull => "is_null",
        _ => "is_not_null"
    };

    // ------------------------------------------------------------------ request bodies (shape of the Talos files)

    internal sealed class TableRef
    {
        [JsonPropertyName("table")] public string Table { get; set; } = string.Empty;
        [JsonPropertyName("alias")] public string Alias { get; set; } = string.Empty;
    }

    internal sealed class JoinBody
    {
        [JsonPropertyName("table")] public string Table { get; set; } = string.Empty;
        [JsonPropertyName("alias")] public string Alias { get; set; } = string.Empty;
        [JsonPropertyName("left")] public string Left { get; set; } = string.Empty;
        [JsonPropertyName("right")] public string Right { get; set; } = string.Empty;
    }

    internal sealed class ConditionBody
    {
        [JsonPropertyName("column")] public string Column { get; set; } = string.Empty;
        [JsonPropertyName("op")] public string Op { get; set; } = string.Empty;
        [JsonPropertyName("value")] public string? Value { get; set; }
    }

    internal sealed class ParameterBody
    {
        [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
        [JsonPropertyName("type")] public string Type { get; set; } = "String";
        [JsonPropertyName("is_list")] public bool IsList { get; set; }
        [JsonPropertyName("max_values")] public int MaxValues { get; set; } = 100;

        public RowPolicyParameter ToModel() =>
            EnumWireFormat.TryParse<RowPolicyParameterType>(Type, out var parsed)
                ? new RowPolicyParameter(Name, parsed, IsList, MaxValues)
                : throw new ArgumentException("Unknown parameter type.");
    }

    internal sealed class FilterBody
    {
        [JsonPropertyName("source")] public string Source { get; set; } = string.Empty;
        [JsonPropertyName("key_columns")] public List<string>? KeyColumns { get; set; }
        [JsonPropertyName("from")] public TableRef? From { get; set; }
        [JsonPropertyName("joins")] public List<JoinBody>? Joins { get; set; }
        [JsonPropertyName("where")] public List<ConditionBody>? Where { get; set; }
        [JsonPropertyName("valid_from")] public string? ValidFrom { get; set; }
        [JsonPropertyName("valid_to")] public string? ValidTo { get; set; }
        [JsonPropertyName("supersedes")] public List<string>? Supersedes { get; set; }
        [JsonPropertyName("sql")] public string? Sql { get; set; }
        [JsonPropertyName("parameters")] public List<ParameterBody>? Parameters { get; set; }
        [JsonPropertyName("evaluation_mode")] public string? EvaluationMode { get; set; }
        [JsonPropertyName("key_set_max_age_seconds")] public double? KeySetMaxAgeSeconds { get; set; }
        [JsonPropertyName("key_set_max_keys")] public int? KeySetMaxKeys { get; set; }

        public VirtualFilter ToModel(string name, TenantId tenant)
        {
            var parameters = (Parameters ?? []).Select(p => p.ToModel()).ToList();
            var mode = string.IsNullOrWhiteSpace(EvaluationMode) ? RowPolicyEvaluationMode.Live
                : EnumWireFormat.TryParse<RowPolicyEvaluationMode>(EvaluationMode, out var pm) ? pm : throw new ArgumentException("Unknown evaluation_mode.");
            if (Sql == null && From == null) throw new ArgumentException("A virtual filter needs 'from' or 'sql'.");
            return new VirtualFilter
            {
                TenantId = tenant, Name = name, Source = Source, KeyColumns = KeyColumns ?? [],
                ValidFromColumn = ValidFrom, ValidToColumn = ValidTo, Supersedes = Supersedes ?? [],
                Parameters = parameters, EvaluationMode = mode,
                KeySetMaxAge = KeySetMaxAgeSeconds is { } sec ? TimeSpan.FromSeconds(sec) : null,
                KeySetMaxKeys = KeySetMaxKeys,
                Sql = Sql,
                Structured = Sql != null ? (From == null ? null : new StructuredFilterDefinition()) : new StructuredFilterDefinition
                {
                    From = Table(Source, From!.Table), FromAlias = From.Alias,
                    Joins = (Joins ?? []).Select(j => new FilterJoin(Table(Source, j.Table), j.Alias, j.Left, j.Right)).ToList(),
                    Where = (Where ?? []).Select(w => new FilterCondition(w.Column, ParseOperator(w.Op), w.Value)).ToList()
                }
            };
        }

        private static TableIdentifier Table(string source, string schemaAndTable)
        {
            var parts = schemaAndTable.Split('.');
            if (parts.Length != 2)
            {
                throw new ArgumentException($"'{schemaAndTable}' must be schema.table (the data source comes from 'source').");
            }

            return new TableIdentifier(source, parts[0], parts[1]);
        }

        private static FilterConditionOperator ParseOperator(string op) => op.ToLowerInvariant() switch
        {
            "eq" => FilterConditionOperator.Eq,
            "neq" => FilterConditionOperator.NotEq,
            "is_null" => FilterConditionOperator.IsNull,
            "is_not_null" => FilterConditionOperator.IsNotNull,
            _ => throw new ArgumentException($"Unknown condition operator '{op}' (eq, neq, is_null, is_not_null).")
        };
    }

    internal sealed class GranteeBody
    {
        [JsonPropertyName("type")] public string Type { get; set; } = "user";
        [JsonPropertyName("sid")] public string? Sid { get; set; }
    }

    internal sealed class BindingBody
    {
        [JsonPropertyName("filter")] public string Filter { get; set; } = string.Empty;
        [JsonPropertyName("target")] public string? Target { get; set; }
        [JsonPropertyName("object_kinds")] public List<string>? ObjectKinds { get; set; }
        [JsonPropertyName("time_column")] public string? TimeColumn { get; set; }
        [JsonPropertyName("map")] public Dictionary<string, string>? Map { get; set; }
        [JsonPropertyName("strategy")] public string? Strategy { get; set; }
        [JsonPropertyName("pushdown_format")] public string? PushdownFormat { get; set; }
        [JsonPropertyName("max_pushdown_keys")] public int? MaxPushdownKeys { get; set; }

        public FilterBinding ToModel()
        {
            var kinds = FilterObjectKinds.None;
            foreach (var kind in ObjectKinds ?? ["relation", "procedure_result"])
            {
                kinds |= kind.ToLowerInvariant() switch
                {
                    "relation" => FilterObjectKinds.Relation,
                    "procedure_result" => FilterObjectKinds.ProcedureResult,
                    _ => throw new ArgumentException($"Unknown object kind '{kind}' (relation, procedure_result).")
                };
            }

            var binding = new FilterBinding
            {
                FilterName = Filter,
                TargetPattern = Target,
                ObjectKinds = kinds,
                TimeColumn = TimeColumn,
                ColumnMap = Map,
                Strategy = Strategy == null
                    ? VirtualFilterExecutionStrategy.Adaptive
                    : VirtualFilterBindingValidator.ParseEnum<VirtualFilterExecutionStrategy>(Strategy, "strategy"),
                PushdownFormat = PushdownFormat == null
                    ? null
                    : VirtualFilterBindingValidator.ParseEnum<PushdownParameterFormat>(PushdownFormat, "pushdown_format"),
            };

            // An omitted field keeps the model's own default; only an explicit value is a request.
            return MaxPushdownKeys is { } keys ? binding with { MaxPushdownKeys = keys } : binding;
        }
    }

    internal sealed class ProfileBody
    {
        [JsonPropertyName("grantee")] public GranteeBody? Grantee { get; set; }
        [JsonPropertyName("scope")] public string Scope { get; set; } = string.Empty;
        [JsonPropertyName("uncovered")] public string? Uncovered { get; set; }
        [JsonPropertyName("bindings")] public List<BindingBody>? Bindings { get; set; }

        /// <summary>The bindings of <paramref name="model"/> (built by <see cref="ToModel"/>) whose body stated <c>max_pushdown_keys</c>.</summary>
        public HashSet<FilterBinding> ExplicitKeyBudgets(VirtualFilterAccessProfile model)
        {
            var set = new HashSet<FilterBinding>(ReferenceEqualityComparer.Instance);
            foreach (var (body, binding) in (Bindings ?? []).Zip(model.Bindings))
            {
                if (body.MaxPushdownKeys.HasValue)
                {
                    set.Add(binding);
                }
            }

            return set;
        }

        public VirtualFilterAccessProfile ToModel(string name, TenantId tenant)
        {
            var grantee = Grantee ?? throw new ArgumentException("A profile needs a grantee.");
            var type = grantee.Type.ToLowerInvariant() switch
            {
                "user" => GranteeType.User,
                "group" => GranteeType.Group,
                "service_principal" => GranteeType.ServicePrincipal,
                "role" => throw new ArgumentException(GranteeTypeParsing.RoleRefusedMessage),
                _ => throw new ArgumentException("The grantee type is not supported.")
            };

            return new VirtualFilterAccessProfile
            {
                TenantId = tenant,
                Name = name,
                GranteeType = type,
                GranteeSid = string.IsNullOrWhiteSpace(grantee.Sid) ? (Sid?)null : new Sid(grantee.Sid),
                Scope = Scope,
                Uncovered = Uncovered == null ? null : VirtualFilterBindingValidator.ParseEnum<UncoveredPolicy>(Uncovered, "uncovered", ignoreCase: true),
                Bindings = (Bindings ?? []).Select(b => b.ToModel()).ToList()
            };
        }
    }
}
