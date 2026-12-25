namespace Autheris.Api.Middleware;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Observability.IncrementalDelivery;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using RequestContext = HotChocolate.Execution.RequestContext;
using RequestDelegate = HotChocolate.Execution.RequestDelegate;

/// <summary>
/// F-PERF-12: the time and chunk limits of incremental delivery. They apply to the deferred payloads of a query or mutation (<c>@defer</c>,
/// <c>@stream</c>) on every transport. A subscription is long-lived by design and a plain result has no deferred part: neither is limited here.
/// </summary>
public sealed class IncrementalDeliveryLimitMiddleware(RequestDelegate next)
{
    public async ValueTask InvokeAsync(RequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.RequestServices.GetService<IIncrementalDeliveryManager>() is not { IsEnabled: true } manager)
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        // The deferred work runs with the token of the request: cancelling this source ends it when a limit is reached.
        var client = context.RequestAborted;
        var work = CancellationTokenSource.CreateLinkedTokenSource(client);
        context.RequestAborted = work.Token;
        var streams = false;
        try
        {
            await next(context).ConfigureAwait(false);
            if (context.Result is IResponseStream stream)
            {
                if (stream.Kind == ExecutionResultKind.DeferredResult)
                {
                    var logger = context.RequestServices.GetService<ILogger<IncrementalDeliveryLimitMiddleware>>();
                    var limited = new ResponseStream(() => LimitAsync(stream, manager, work, logger, client), ExecutionResultKind.DeferredResult) { ContextData = stream.ContextData };
                    limited.RegisterForCleanup((IAsyncDisposable)stream);
                    context.Result = limited;
                }

                context.Result.RegisterForCleanup((IDisposable)work);
                streams = true;
            }
        }
        finally
        {
            if (!streams)
            {
                context.RequestAborted = client;
                work.Dispose();
            }
        }
    }

    private static async IAsyncEnumerable<OperationResult> LimitAsync(
        IResponseStream stream, IIncrementalDeliveryManager manager, CancellationTokenSource work, ILogger? logger, [EnumeratorCancellation] CancellationToken client)
    {
        using var time = manager.CreateStreamTimeoutCts(work.Token);
        using var reader = client.Register(work.Cancel);
        using var expiry = time.Token.Register(work.Cancel);
        var delivered = 0;
        var complete = false;
        await using var results = stream.ReadResultsAsync().GetAsyncEnumerator(work.Token);
        while (true)
        {
            var limitReached = !complete && manager.MaxChunks > 0 && delivered >= manager.MaxChunks;
            if (!limitReached)
            {
                var hasResult = false;
                try
                {
                    hasResult = await results.MoveNextAsync().ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (work.IsCancellationRequested && !client.IsCancellationRequested)
                {
                }

                limitReached = !complete && work.IsCancellationRequested && !client.IsCancellationRequested;
                if (!hasResult && !limitReached)
                {
                    yield break;
                }
            }

            if (limitReached)
            {
                await work.CancelAsync().ConfigureAwait(false);
                logger?.LogWarning("F-PERF-12 Incremental delivery ended: the time or chunk limit was reached.");
                yield return LimitResult();
                yield break;
            }

            delivered++;
            complete = results.Current.HasNext == false;
            yield return results.Current;
        }
    }

    /// <summary>The last payload: it tells the client that the rest is missing.</summary>
    private static OperationResult LimitResult() =>
        new(ImmutableList.Create<IError>(ErrorBuilder.New()
            .SetMessage("The time or chunk limit of incremental delivery was reached.")
            .SetCode(ApiErrorCodes.IncrementalStreamLimitExceeded)
            .Build()))
        {
            HasNext = false
        };
}
