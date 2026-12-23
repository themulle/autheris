namespace Autheris.GraphQL.Interceptors;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Security;
using HotChocolate.Execution;
using HotChocolate.Language;
using Microsoft.Extensions.DependencyInjection;
using RequestDelegate = HotChocolate.Execution.RequestDelegate;

/// <summary>
/// Binds the step-up approval of one GraphQL request to the whole operation (normalised document, operation name and variable values)
/// before the first resolver runs. Every root field and every nested read of the request then shares one binding, so an approval given
/// for one selection cannot cover another selection of the same table, and several roots of one approved operation need no second ticket.
/// </summary>
public sealed class StepUpOperationBindingMiddleware
{
    private readonly RequestDelegate _next;

    public StepUpOperationBindingMiddleware(RequestDelegate next)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
    }

    public ValueTask InvokeAsync(RequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var document = context.OperationDocumentInfo?.Document;
        if (document is not null &&
            !ReadOnlyOperationMiddleware.IsSubscription(document, context.Request.OperationName) &&
            context.RequestServices.GetService<IHitLStepUpTicketContext>() is { } ticketContext)
        {
            // A request whose payload cannot be built is not bound as a whole: every read is then bound to its own payload, never wider.
            string? payload = null;
            try
            {
                payload = BuildPayload(document, context.Request.OperationName, context);
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or NotSupportedException)
            {
            }

            if (payload is not null)
            {
                ticketContext.BindOperationIfUnbound(HitLStepUpOperationPayload.GraphQlSurface, payload);
            }
        }

        return _next(context);
    }

    internal static string BuildPayload(DocumentNode document, string? operationName, RequestContext context)
    {
        var sets = new List<IReadOnlyList<KeyValuePair<string, string>>>();
        if (!context.VariableValues.IsDefaultOrEmpty)
        {
            foreach (var coll in context.VariableValues)
            {
                var set = new List<KeyValuePair<string, string>>();
                foreach (var item in coll)
                {
                    set.Add(new KeyValuePair<string, string>(item.Name, Literal(item.Value)));
                }

                sets.Add(set);
            }
        }

        return HitLStepUpOperationPayload.ForGraphQl(document.ToString(indented: false), operationName, sets);
    }

    private static string Literal(object? value) =>
        value switch
        {
            null => "null",
            IValueNode node => node.ToString(indented: false),
            _ => System.Text.Json.JsonSerializer.Serialize(value)
        };
}
