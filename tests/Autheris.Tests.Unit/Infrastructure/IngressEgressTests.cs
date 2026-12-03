namespace Autheris.Tests.Unit.Infrastructure;

using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Autheris.Api.Middleware;
using Autheris.Application.Audit;
using Autheris.Application.Extensibility;
using Autheris.Application.Extensibility.Interceptors;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

// SEC-007: Ingress and egress interceptor regression suite.
public class IngressEgressTests
{
    [Fact]
    public async Task AuditLineageEgressInterceptor_ComputesSha256LineageHashAndGovernanceHeaders()
    {
        var options = Options.Create(new GatewayOptions());
        var interceptor = new AuditLineageEgressInterceptor(options);

        var responsePayload = "{\"data\":{\"user\":{\"name\":\"Alice\"}}}";
        var responseBytes = Encoding.UTF8.GetBytes(responsePayload);

        var ingressContext = new IngressContext();

        var unverifiedContext = new EgressContext
        {
            IngressContext = ingressContext,
            StatusCode = 200,
            ResponseBytes = responseBytes,
            ResponseBodyText = responsePayload
        };

        var unverifiedResult = await interceptor.OnEgressAsync(unverifiedContext);

        unverifiedResult.AdditionalHeaders.ShouldContainKey("X-Trace-Id");
        var actualTraceId = unverifiedResult.AdditionalHeaders["X-Trace-Id"];
        actualTraceId.Length.ShouldBe(32);

        var prefix = Encoding.UTF8.GetBytes($"{actualTraceId}:");
        var boundBytes = new byte[prefix.Length + responseBytes.Length];
        Buffer.BlockCopy(prefix, 0, boundBytes, 0, prefix.Length);
        Buffer.BlockCopy(responseBytes, 0, boundBytes, prefix.Length, responseBytes.Length);
        var expectedHash = Convert.ToHexStringLower(SHA256.HashData(boundBytes));

        unverifiedResult.AdditionalHeaders.ShouldContainKey("X-Audit-Lineage-Hash");
        unverifiedResult.AdditionalHeaders["X-Audit-Lineage-Hash"].ShouldBe(expectedHash);
        unverifiedContext.AuditLineageHash.ShouldBe(expectedHash);
        unverifiedResult.AdditionalHeaders["X-Governance-Status"].ShouldBe("NotEvaluated");
        unverifiedResult.AdditionalHeaders.ShouldNotContainKey("X-Governance-Mode");

        var evaluatedContext = new EgressContext
        {
            IngressContext = ingressContext,
            StatusCode = 200,
            ResponseBytes = responseBytes,
            ResponseBodyText = responsePayload,
            GovernanceStatus = "Evaluated"
        };

        var evaluatedResult = await interceptor.OnEgressAsync(evaluatedContext);
        evaluatedResult.AdditionalHeaders["X-Governance-Status"].ShouldBe("Evaluated");
        evaluatedResult.AdditionalHeaders["X-Governance-Mode"].ShouldBe("Standard-Zero-Trust");
    }

    [Fact]
    public async Task AuditLineageEgressInterceptor_UsesKeyedHmacWhenConfigured_AndAvoidsBodyAllocation()
    {
        var options = Options.Create(new GatewayOptions());
        var key = RandomNumberGenerator.GetBytes(32);
        var keyProvider = Substitute.For<IAuditPurgeKeyProvider>();
        keyProvider.GetAuditHmacKey().Returns(key);

        var interceptor = new AuditLineageEgressInterceptor(options, keyProvider);
        var largeBody = new byte[1024 * 1024];
        RandomNumberGenerator.Fill(largeBody);

        // Warmup call to ensure JIT/static initialization is excluded from allocation measurement.
        await interceptor.OnEgressAsync(new EgressContext
        {
            IngressContext = new IngressContext(),
            StatusCode = 200,
            ResponseBytes = largeBody,
            GovernanceStatus = "Evaluated"
        });

        var context = new EgressContext
        {
            IngressContext = new IngressContext(),
            StatusCode = 200,
            ResponseBytes = largeBody,
            GovernanceStatus = "Evaluated"
        };

        long before = GC.GetAllocatedBytesForCurrentThread();
        var result = await interceptor.OnEgressAsync(context);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        allocated.ShouldBeLessThan(16 * 1024);

        var traceId = result.AdditionalHeaders["X-Trace-Id"];
        var prefix = Encoding.UTF8.GetBytes($"{traceId}:");
        var combined = new byte[prefix.Length + largeBody.Length];
        Buffer.BlockCopy(prefix, 0, combined, 0, prefix.Length);
        Buffer.BlockCopy(largeBody, 0, combined, prefix.Length, largeBody.Length);
        var expectedHmac = Convert.ToHexStringLower(HMACSHA256.HashData(key, combined));
        var unkeyedSha = Convert.ToHexStringLower(SHA256.HashData(combined));

        result.AdditionalHeaders["X-Audit-Lineage-Hash"].ShouldBe(expectedHmac);
        result.AdditionalHeaders["X-Audit-Lineage-Hash"].ShouldNotBe(unkeyedSha);
        context.AuditLineageHash.ShouldBe(expectedHmac);
    }

    [Fact]
    public async Task GatewayExtensibilityMiddleware_RecordsTruthfulGovernanceStatusAndAuditLineageMetadata()
    {
        var options = Options.Create(new GatewayOptions());
        var key = RandomNumberGenerator.GetBytes(32);
        var keyProvider = Substitute.For<IAuditPurgeKeyProvider>();
        keyProvider.GetAuditHmacKey().Returns(key);
        var pipeline = new ExtensibilityPipeline(
            [],
            [new AuditLineageEgressInterceptor(options, keyProvider)],
            NullLogger<ExtensibilityPipeline>.Instance);

        var middleware = new GatewayExtensibilityMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = 200;
                await ctx.Response.WriteAsync("{\"ok\":true}");
            },
            pipeline,
            options,
            NullLogger<GatewayExtensibilityMiddleware>.Instance);

        // 1. Authenticated governance-evaluated request: persists lineage hash into AuditContext and emits Evaluated.
        var evalHttp = new DefaultHttpContext();
        evalHttp.Request.Path = "/api/v1/tables";
        evalHttp.Request.Method = "GET";
        evalHttp.Response.Body = new MemoryStream();
        var evalAudit = new AuditContext { TenantId = new TenantId("tenant-a") };
        evalHttp.Features.Set(evalAudit);
        evalHttp.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-100-1"),
            ResolvedTenant = new TenantId("tenant-a"),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
            IsAuthenticated = true
        };

        await middleware.InvokeAsync(evalHttp);

        evalHttp.Response.Headers["X-Governance-Status"].ToString().ShouldBe("Evaluated");
        evalHttp.Response.Headers["X-Governance-Mode"].ToString().ShouldBe("Standard-Zero-Trust");
        evalAudit.AdditionalDetails["governance_status"].ShouldBe("Evaluated");
        evalAudit.AdditionalDetails["audit_lineage_hash"].ShouldBe(evalHttp.Response.Headers["X-Audit-Lineage-Hash"].ToString());

        // 2. Denied request: emits Denied.
        var denyHttp = new DefaultHttpContext();
        denyHttp.Request.Path = "/api/v1/tables";
        denyHttp.Response.Body = new MemoryStream();
        var denyAudit = new AuditContext();
        denyAudit.Deny("POLICY_DENIED");
        denyHttp.Features.Set(denyAudit);
        var denyMiddleware = new GatewayExtensibilityMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = 403;
                await ctx.Response.WriteAsync("{\"error\":\"forbidden\"}");
            },
            pipeline,
            options,
            NullLogger<GatewayExtensibilityMiddleware>.Instance);

        await denyMiddleware.InvokeAsync(denyHttp);

        denyHttp.Response.Headers["X-Governance-Status"].ToString().ShouldBe("Denied");
        denyAudit.AdditionalDetails["governance_status"].ShouldBe("Denied");

        // 3. Audit-exempt endpoint: emits Exempt and omits Standard-Zero-Trust mode.
        var exemptHttp = new DefaultHttpContext();
        exemptHttp.Request.Path = "/api/health";
        exemptHttp.Response.Body = new MemoryStream();
        exemptHttp.SetEndpoint(new Endpoint(_ => Task.CompletedTask, new EndpointMetadataCollection(new AuditExemption("health")), "health"));

        await middleware.InvokeAsync(exemptHttp);

        exemptHttp.Response.Headers["X-Governance-Status"].ToString().ShouldBe("Exempt");
        exemptHttp.Response.Headers.ContainsKey("X-Governance-Mode").ShouldBeFalse();

        // 4. Unauthenticated / unhandled request with no AuditContext: emits NotEvaluated.
        var bareHttp = new DefaultHttpContext();
        bareHttp.Request.Path = "/api/v1/ping";
        bareHttp.Response.Body = new MemoryStream();

        await middleware.InvokeAsync(bareHttp);

        bareHttp.Response.Headers["X-Governance-Status"].ToString().ShouldBe("NotEvaluated");
        bareHttp.Response.Headers.ContainsKey("X-Governance-Mode").ShouldBeFalse();
    }

    [Fact]
    public async Task ExtensibilityPipeline_ExecutesOrderedInterceptorsAndStopsOnDenial()
    {
        var interceptor1 = new OrderedTestInterceptor(10, IngressResult.Continue());
        var interceptor2 = new OrderedTestInterceptor(20, IngressResult.Deny("Blocked by order 20"));
        var interceptor3 = new OrderedTestInterceptor(30, IngressResult.Continue());

        var pipeline = new ExtensibilityPipeline(
            [interceptor1, interceptor2, interceptor3],
            [],
            NullLogger<ExtensibilityPipeline>.Instance);

        var context = new IngressContext();
        var result = await pipeline.ProcessIngressAsync(context);

        result.Decision.ShouldBe(IngressDecision.Deny);
        result.Reason.ShouldBe("Blocked by order 20");
        interceptor1.Executed.ShouldBeTrue();
        interceptor2.Executed.ShouldBeTrue();
        interceptor3.Executed.ShouldBeFalse(); // Stopped early!
    }

    private sealed class OrderedTestInterceptor(int order, IngressResult result) : IIngressInterceptor
    {
        public int Order => order;
        public bool Executed { get; private set; }

        public ValueTask<IngressResult> OnIngressAsync(IngressContext context, CancellationToken cancellationToken = default)
        {
            Executed = true;
            return ValueTask.FromResult(result);
        }
    }
}
