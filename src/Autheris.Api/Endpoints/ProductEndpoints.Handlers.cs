namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
using Autheris.Application.Common;
using Autheris.Application.Common.Paging;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;

public static partial class ProductEndpoints
{
    internal const string ListRouteId = "products.list";

    internal static Task<IResult> ListAsync(HttpContext context, DataProductService service) =>
        RunAsync(context, async caller =>
        {
            if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Standard, out var page, out var pageProblem))
            {
                return pageProblem!;
            }

            if (!context.TryCreateBinding(ListRouteId, out var binding, out var bindingProblem))
            {
                return bindingProblem!;
            }

            if (!context.TryUnwrapCursor(page.Cursor, binding, out var after, out var cursorProblem))
            {
                return cursorProblem!;
            }

            var result = await service.ListAsync(caller, after, page.Limit, context.RequestAborted).ConfigureAwait(false);
            return Results.Ok(new Page<object>([.. result.Items.Select(View)], context.WrapNextCursor(result.NextAfter, binding)));
        });

    internal static Task<IResult> GetAsync(string productId, HttpContext context, DataProductService service) =>
        WithProductAsync(productId, context, (schema, name) => RunAsync(context, async caller =>
            Written(context, await service.GetAsync(caller, schema, name, context.RequestAborted).ConfigureAwait(false))));

    /// <summary>
    /// Answers the product with its entity tag (the row version an <c>If-Match</c> names). A dry run of a product that is not stored yet carries
    /// version 0 and answers no tag: a tag is only ever one a stored row carries.
    /// </summary>
    private static IResult Written(HttpContext context, DataProduct product)
    {
        if (product.Version > 0)
        {
            context.Response.Headers.ETag = IfMatchPrecondition.ToETag(DataProductService.EntityTag(product));
        }

        return Results.Ok(View(product));
    }

    /// <summary>
    /// Reads <c>dryRun</c> strictly and the required precondition (<c>If-Match</c> or <c>If-None-Match: *</c>); a malformed or missing one is
    /// answered by the service after its authorization (412, or 428 when none was sent). <paramref name="createWithoutPrecondition"/> lets a
    /// request without a precondition create a product that does not exist yet. A dry run is marked in the access audit.
    /// </summary>
    private static bool TryReadWriteConditions(
        HttpContext context, out bool dryRun, out IReadOnlyList<string>? ifMatch, out IResult? error, bool createWithoutPrecondition = false)
    {
        ifMatch = null;
        if (!DryRunQuery.TryRead(context, out dryRun, out error))
        {
            return false;
        }

        DryRunQuery.MarkAudit(context, dryRun);
        ifMatch = IfMatchPrecondition.ReadDeferred(context, createWithoutPrecondition ? EntityTagMatch.CreateOnly : null);
        return true;
    }

    internal static Task<IResult> PutAsync(string productId, HttpContext context, DataProductService service) =>
        WithProductAsync(productId, context, (schema, name) => RunAsync(context, async caller =>
        {
            if (!TryReadWriteConditions(context, out var dryRun, out var ifMatch, out var conditionError, createWithoutPrecondition: true))
            {
                return conditionError!;
            }

            var body = await ReadAsync<PutBody>(context).ConfigureAwait(false);
            ProtectionClass? defaultClass = null;
            if (!string.IsNullOrWhiteSpace(body.DefaultClass))
            {
                if (!ProtectionClassExtensions.TryParse(body.DefaultClass, out var parsedClass))
                {
                    return ApiProblems.Unprocessable(ProductErrorCodes.DefinitionInvalid, "The protection class is invalid.", context);
                }

                defaultClass = parsedClass;
            }

            CatalogVisibilityMode? visibility = null;
            if (!string.IsNullOrWhiteSpace(body.Visibility))
            {
                if (!CatalogVisibilityModeExtensions.TryParse(body.Visibility, out var parsedVisibility))
                {
                    return ApiProblems.Unprocessable(ProductErrorCodes.DefinitionInvalid, "The visibility mode is invalid.", context);
                }

                visibility = parsedVisibility;
            }

            var ownerGroup = string.IsNullOrWhiteSpace(body.OwnerGroupSid) ? (Sid?)null : new Sid(body.OwnerGroupSid.Trim());
            var saved = await service.PutAsync(
                new ProductPutRequest(
                    caller, schema, name, body.Kind, body.Definition ?? string.Empty, ownerGroup, body.Load?.ToModel(),
                    body.Limits is null ? null : new ProductLimits(body.Limits.MaxRows, body.Limits.MaxBytes, body.Limits.MaxRuntimeSeconds),
                    body.Description,
                    DryRun: dryRun,
                    DefaultClass: defaultClass,
                    Visibility: visibility,
                    IfMatch: ifMatch),
                context.RequestAborted).ConfigureAwait(false);
            return Written(context, saved);
        }));

    internal static Task<IResult> SetOwnerGroupAsync(string productId, HttpContext context, DataProductService service) =>
        WithProductAsync(productId, context, (schema, name) => RunAsync(context, async caller =>
        {
            if (!TryReadWriteConditions(context, out var dryRun, out var ifMatch, out var conditionError))
            {
                return conditionError!;
            }

            var body = await ReadAsync<OwnerGroupBody>(context).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(body.OwnerGroupSid))
            {
                throw new ArgumentException("The owner group SID is required.");
            }

            return Written(context, await service.SetOwnerGroupAsync(
                caller, schema, name, new Sid(body.OwnerGroupSid.Trim()), ifMatch, dryRun, context.RequestAborted).ConfigureAwait(false));
        }));

    internal static Task<IResult> RetireAsync(string productId, HttpContext context, DataProductService service) =>
        WithProductAsync(productId, context, (schema, name) => RunAsync(context, async caller =>
            Results.Ok(View(await service.RetireAsync(caller, schema, name, context.RequestAborted).ConfigureAwait(false)))));

    internal static Task<IResult> SettingsAsync(string productId, HttpContext context, DataProductService service) =>
        WithProductAsync(productId, context, (schema, name) => RunAsync(context, async caller =>
        {
            if (!TryReadWriteConditions(context, out var dryRun, out var ifMatch, out var conditionError))
            {
                return conditionError!;
            }

            var body = await ReadAsync<SettingsBody>(context).ConfigureAwait(false);
            return Written(context, await service.UpdateSettingsAsync(
                caller, schema, name, body.Description, body.Load?.ToModel(), ifMatch, dryRun, context.RequestAborted).ConfigureAwait(false));
        }));

    internal static Task<IResult> ClassifyAsync(string productId, string column, HttpContext context, DataProductService service) =>
        WithProductAsync(productId, context, (schema, name) => RunAsync(context, async caller =>
        {
            var body = await ReadAsync<ClassifyBody>(context).ConfigureAwait(false);
            return Results.Ok(View(await service.ClassifyColumnAsync(caller, schema, name, column, body.Class, body.Reason, context.RequestAborted).ConfigureAwait(false)));
        }));
}
