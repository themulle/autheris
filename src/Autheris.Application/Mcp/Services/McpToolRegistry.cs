namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Tools;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Thread-safe in-memory registry of MCP tools exposed to AI agents.
/// Pre-populates default tools from GatewayOptions.Mcp.AllowedOperations or built-in standard queries.
/// </summary>
public sealed class McpToolRegistry : IMcpToolRegistry
{
    private readonly ConcurrentDictionary<string, McpToolDefinition> _tools = new(StringComparer.OrdinalIgnoreCase);

    private readonly IReadPathSwitches? _switches;
    private readonly ILogger<McpToolRegistry>? _logger;

    /// <param name="demoData">Without a switch (direct construction) the demo tools are registered, as before.</param>
    /// <param name="switches">without switches (direct construction) every tool is registered, as before.</param>
    public McpToolRegistry(
        IOptions<GatewayOptions>? options = null,
        IDemoDataSwitch? demoData = null,
        IReadPathSwitches? switches = null,
        ILogger<McpToolRegistry>? logger = null)
    {
        // C-115-3: the switches must be assigned before the default tools are registered, or the filter would not apply to them.
        _switches = switches;
        _logger = logger;
        var mcpOpts = options?.Value.Mcp;
        InitializeDefaultTools(mcpOpts?.AllowedOperations, demoData?.Enabled ?? true);
    }

    /// <summary>
    /// Registers a tool. A tool registered after the built-in initialisation (GraphQL discovery, <c>Mcp:AllowedOperations</c>) is
    /// dynamic and belongs to the <c>Query</c> group by origin, whatever its name; a dynamic tool whose name collides with a
    /// built-in tool is refused instead of overwriting it (115 C-115-3).
    /// </summary>
    public void RegisterTool(McpToolDefinition tool)
    {
        ArgumentNullException.ThrowIfNull(tool);

        if (McpToolGroups.IsKnownBuiltIn(tool.Name))
        {
            _switches?.RecordDropped(tool.Name);
            _logger?.LogWarning("Refused the registration of a dynamic MCP tool that collides with a built-in tool name.");
            return;
        }

        if (_switches is not null && !_switches.IsToolEnabled(tool.Name))
        {
            _switches.RecordDropped(tool.Name);
            _logger?.LogDebug("A dynamic MCP tool was not registered because its group or name is switched off by configuration.");
            return;
        }

        _tools[tool.Name] = tool;
    }

    /// <summary>Registers a built-in tool (group taken from the name table); a switched-off tool is skipped.</summary>
    private void RegisterBuiltIn(McpToolDefinition tool)
    {
        if (_switches is not null && !_switches.IsToolEnabled(tool.Name))
        {
            return;
        }

        _tools[tool.Name] = tool;
    }

    public IReadOnlyList<McpToolDefinition> GetAvailableTools()
    {
        return _tools.Values.ToList();
    }

    public McpToolDefinition? FindTool(string toolName)
    {
        if (string.IsNullOrWhiteSpace(toolName)) return null;
        return _tools.TryGetValue(toolName, out var tool) ? tool : null;
    }

    private void InitializeDefaultTools(IReadOnlyList<string>? allowedOperations, bool includeDemoTools)
    {
        // 1./2. Demo tools (Query Customers, Query Invoices) on the demo catalog: only with demo data enabled
        if (includeDemoTools)
        {
        RegisterBuiltIn(new McpToolDefinition(
            Name: "query_customers",
            Description: "Queries customer records with automatic PII masking and tenant isolation.",
            InputJsonSchema: """
            {
              "type": "object",
              "properties": {
                "customerId": { "type": "string", "description": "Optional customer identifier filter." },
                "limit": { "type": "integer", "description": "Maximum number of rows to return (default 50)." }
              }
            }
            """,
            TargetGraphQLOperation: "query GetCustomers($customerId: String, $limit: Int) { customers(customerId: $customerId, limit: $limit) { id name email iban createdDate } }",
            TargetTable: new TableIdentifier("finance", "dbo", "customers")
        ));

        // 2. Built-in tool: Query Invoices
        RegisterBuiltIn(new McpToolDefinition(
            Name: "query_invoices",
            Description: "Queries enterprise financial invoices and billing lines with ABAC authorization.",
            InputJsonSchema: """
            {
              "type": "object",
              "properties": {
                "invoiceId": { "type": "string", "description": "Optional specific invoice ID." },
                "currency": { "type": "string", "description": "Filter by currency code (e.g. EUR, USD)." }
              }
            }
            """,
            TargetGraphQLOperation: "query GetInvoices($invoiceId: String, $currency: String) { invoices(invoiceId: $invoiceId, currency: $currency) { invoiceId amount currency status } }",
            TargetTable: new TableIdentifier("finance", "dbo", "invoices")
        ));
        }

        // 3. Built-in tool: Query Data Catalog Metadata
        RegisterBuiltIn(new McpToolDefinition(
            Name: "query_data_catalog",
            Description: "Inspects enterprise data catalog assets, classifications, and data stewards.",
            InputJsonSchema: """
            {
              "type": "object",
              "properties": {
                "tableName": { "type": "string", "description": "Table or asset name to inspect." }
              }
            }
            """,
            TargetGraphQLOperation: "query GetCatalogMetadata($tableName: String) { catalogAssets(tableName: $tableName) { tableName sensitivity classification owner tags } }",
            TargetTable: new TableIdentifier("governance", "catalog", "assets")
        ));

        // 4. Built-in tool: simulate_query (F-AI-04 Pre-Flight AST Simulator & Token Guard)
        var simulateQuery = new McpToolDefinition(
            Name: "simulate_query",
            Description: "Simulates an enterprise GraphQL query AST to calculate estimated rows, DB scan bytes, and token volume before execution.",
            InputJsonSchema: """
            {
              "type": "object",
              "required": ["query"],
              "properties": {
                "query": { "type": "string", "description": "The GraphQL query string to simulate, written in the gateway's GraphQL schema like query_graphql." }
              }
            }
            """,
            TargetGraphQLOperation: "simulate_query"
        );
        RegisterBuiltIn(_switches is not null ? McpToolDescriptions.Apply(simulateQuery, _switches) : simulateQuery);

        // 5. Built-in tool: get_golden_queries (F-AI-03 Dynamic Few-Shot Golden Query Injection)
        RegisterBuiltIn(new McpToolDefinition(
            Name: "get_golden_queries",
            Description: "Retrieves curated golden queries and verified few-shot query patterns to prevent LLM hallucinations on complex schemas.",
            InputJsonSchema: """
            {
              "type": "object",
              "properties": {
                "domain": { "type": "string", "description": "Optional business domain filter (e.g. 'finance', 'crm')." },
                "tableName": { "type": "string", "description": "Optional table name filter (e.g. 'customers', 'invoices')." }
              }
            }
            """,
            TargetGraphQLOperation: "get_golden_queries"
        ));

        // 6. Built-in dataset tools: catalog discovery and governed sample rows
        foreach (var datasetTool in McpDatasetTools.Definitions(_switches))
        {
            RegisterBuiltIn(datasetTool);
        }

        // 7. Built-in admin tools: access planning, apply, datasource registration, etc.
        foreach (var adminTool in McpAdminTools.Definitions())
        {
            RegisterBuiltIn(adminTool);
        }

        // 8. Built-in doc tools: offline documentation and runbook MCP gateway (F-AI-15, F-AI-16)
        foreach (var docTool in McpDocTools.Definitions())
        {
            RegisterBuiltIn(docTool);
        }

        // 9. Built-in semantic layer tools: list_metrics, describe_metric, query_metrics (F-DBT-07 / #38)
        foreach (var semanticTool in McpSemanticTools.Definitions())
        {
            RegisterBuiltIn(_switches is not null ? McpToolDescriptions.Apply(semanticTool, _switches) : semanticTool);
        }

        // Register any explicitly declared operations
        if (allowedOperations != null)
        {
            foreach (var op in allowedOperations)
            {
                var cleanName = op.ToLowerInvariant().Replace(' ', '_');
                if (!_tools.ContainsKey(cleanName))
                {
                    RegisterTool(new McpToolDefinition(
                        Name: cleanName,
                        Description: $"Executes the curated enterprise GraphQL operation '{op}'.",
                        InputJsonSchema: """{"type":"object","properties":{}}""",
                        TargetGraphQLOperation: op
                    ));
                }
            }
        }
    }
}
