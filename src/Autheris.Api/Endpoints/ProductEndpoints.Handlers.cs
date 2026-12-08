namespace Autheris.Api.Endpoints;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;

public static partial class ProductEndpoints
{
    /// <summary>
    /// Pages the products the caller may view. <c>next_after</c> is an opaque cursor for the scan position: a page may hold fewer than
    /// <c>limit</c> items, or none, while <c>next_after</c> is set, and the listing is complete only when it is null. A cursor that was
    /// not issued to this caller answers 400 INVALID_CURSOR.
    /// </summary>
    internal static Task<IResult> ListAsync(HttpContext context, DataProductService service) =>
        RunAsync(context, async caller =>
        {
            int limit = int.TryParse(context.Request.Query["limit"], out var parsed) ? parsed : 50;
            var page = await service.ListAsync(caller, context.Request.Query["after"], limit, context.RequestAborted).ConfigureAwait(false);
            return Results.Ok(new { items = page.Items.Select(View), next_after = page.NextAfter });
        });

    internal static Task<IResult> GetAsync(string schema, string name, HttpContext context, DataProductService service) =>
        RunAsync(context, async caller => Results.Ok(View(await service.GetAsync(caller, schema, name, context.RequestAborted).ConfigureAwait(false))));

    internal static Task<IResult> PutAsync(string schema, string name, HttpContext context, DataProductService service) =>
        RunAsync(context, async caller =>
        {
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
                    DefaultClass: defaultClass,
                    Visibility: visibility),
                context.RequestAborted).ConfigureAwait(false);
            return Results.Ok(View(saved));
        });

    internal static Task<IResult> SetOwnerGroupAsync(string schema, string name, HttpContext context, DataProductService service) =>
        RunAsync(context, async caller =>
        {
            var body = await ReadAsync<OwnerGroupBody>(context).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(body.OwnerGroupSid))
            {
                throw new ArgumentException("The owner group SID is required.");
            }

            return Results.Ok(View(await service.SetOwnerGroupAsync(caller, schema, name, new Sid(body.OwnerGroupSid.Trim()), context.RequestAborted).ConfigureAwait(false)));
        });

    internal static Task<IResult> RetireAsync(string schema, string name, HttpContext context, DataProductService service) =>
        RunAsync(context, async caller => Results.Ok(View(await service.RetireAsync(caller, schema, name, context.RequestAborted).ConfigureAwait(false))));

    internal static Task<IResult> SettingsAsync(string schema, string name, HttpContext context, DataProductService service) =>
        RunAsync(context, async caller =>
        {
            var body = await ReadAsync<SettingsBody>(context).ConfigureAwait(false);
            return Results.Ok(View(await service.UpdateSettingsAsync(caller, schema, name, body.Description, body.Load?.ToModel(), context.RequestAborted).ConfigureAwait(false)));
        });

    internal static Task<IResult> ClassifyAsync(string schema, string name, string column, HttpContext context, DataProductService service) =>
        RunAsync(context, async caller =>
        {
            var body = await ReadAsync<ClassifyBody>(context).ConfigureAwait(false);
            return Results.Ok(View(await service.ClassifyColumnAsync(caller, schema, name, column, body.Class, body.Reason, context.RequestAborted).ConfigureAwait(false)));
        });
}
