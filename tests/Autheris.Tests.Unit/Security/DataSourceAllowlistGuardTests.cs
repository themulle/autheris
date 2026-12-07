namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>The tenant allowlist only narrows the global enablement; it can never enable a source.</summary>
[Trait("Category", "Security")]
public sealed class DataSourceAllowlistGuardTests
{
    [Fact]
    public void TenantListEntry_NotGloballyEnabled_StillDenied()
    {
        var options = new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                DefaultDataSourceName = "default",
                TenantDataSourceAllowlist = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["tenant_a"] = ["hidden"],
                    ["*"] = ["hidden"]
                }
            }
        };

        DataSourceAllowlistGuard.IsAllowed(options, new TenantId("tenant_a"), "hidden").ShouldBeFalse();
        DataSourceAllowlistGuard.IsAllowed(options, new TenantId("tenant_b"), "hidden").ShouldBeFalse();
    }
}
