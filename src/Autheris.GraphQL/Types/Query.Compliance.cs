using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Compliance;
using Autheris.Domain.Common;
using HotChocolate;
using Microsoft.AspNetCore.Http;

namespace Autheris.GraphQL.Types;

public sealed partial class Query
{
    public async Task<GdprDisclosureReport> GetGdprDataDisclosureReportAsync(
        string? domain = null,
        string? schema = null,
        string? tableName = null,
        string? subjectSid = null,
        int timeWindowDays = 365,
        [Service] IGdprDisclosureReportService gdprService = null!,
        [Service] IHttpContextAccessor httpContextAccessor = null!,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        CancellationToken ct = default)
    {
        var callerContext = GetCallerSecurityContext(httpContextAccessor, "Authentication is required for table access reports.", resolverContext);

        TableIdentifier? tableId = null;
        if (!string.IsNullOrWhiteSpace(domain) && !string.IsNullOrWhiteSpace(schema) && !string.IsNullOrWhiteSpace(tableName))
        {
            if (!TableIdentifier.TryCreate(domain, schema, tableName, out var parsedTableId))
            {
                throw InvalidTableArgument();
            }

            tableId = parsedTableId;
        }

        Sid? sid = !string.IsNullOrWhiteSpace(subjectSid) ? new Sid(subjectSid) : (Sid?)null;

        bool isGatewayAdmin = Autheris.Domain.Security.GatewayAdminPolicy.IsGatewayAdmin(
            Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor));
        bool canAccessForeignReports = isGatewayAdmin || callerContext.IsGovernanceAdmin;

        // Effective SID: If subjectSid is omitted, default to callerContext.UserSid unless caller is a privacy officer
        var effectiveSid = sid ?? (canAccessForeignReports ? (Sid?)null : callerContext.UserSid);

        if (effectiveSid.HasValue && !effectiveSid.Value.Equals(callerContext.UserSid) && !canAccessForeignReports)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("FORBIDDEN")
                .SetMessage("Table access reports for other identities require GovernanceAdmin rights.")
                .Build());
        }

        try
        {
            return await gdprService.GetGdprDataDisclosureReportAsync(tableId, effectiveSid, timeWindowDays, callerContext, ct);
        }
        catch (GdprSubjectScopeUnresolvedException ex)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode(GdprSubjectScopeUnresolvedException.ErrorCode)
                .SetMessage(ex.Message)
                .Build());
        }
        catch (Autheris.Domain.Exceptions.TableNotFoundException)
        {
            // one answer for an unknown table and a table the caller may not see
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("NOT_FOUND")
                .SetMessage("The table was not found.")
                .Build());
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("FORBIDDEN")
                .SetMessage(ex.Message)
                .Build());
        }
    }

    public async Task<string> ExportGdprDataDisclosureReportPdfBase64Async(
        string? domain = null,
        string? schema = null,
        string? tableName = null,
        string? subjectSid = null,
        int timeWindowDays = 365,
        [Service] IGdprDisclosureReportService gdprService = null!,
        [Service] IGdprAuditReportExporter pdfExporter = null!,
        [Service] IHttpContextAccessor httpContextAccessor = null!,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        CancellationToken ct = default)
    {
        var report = await GetGdprDataDisclosureReportAsync(domain, schema, tableName, subjectSid, timeWindowDays, gdprService, httpContextAccessor, resolverContext, ct);
        var exportResult = pdfExporter.ExportReportToPdf(report);
        return Convert.ToBase64String(exportResult.DocumentBytes);
    }
}
