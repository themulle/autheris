namespace Autheris.Modules.DataProducts.Odcs;

using System.Collections.Frozen;
using System.Collections.Generic;

// Field and value tables copied from the official ODCS JSON schemas (Fixtures/odcs/schema/*.json, Apache-2.0, see Fixtures/odcs/LICENSE).
// OdcsSchemaAlignmentTests compares them with the vendored schemas, so a schema change shows up as a failing test.
internal static class OdcsSchemaTables
{
    public static readonly string[] ServerTypesV31 = ["api", "athena", "azure", "bigquery", "clickhouse", "databricks", "denodo", "dremio", "duckdb", "glue", "cloudsql", "db2", "hive", "impala", "informix", "kafka", "kinesis", "local", "mysql", "oracle", "postgresql", "postgres", "presto", "pubsub", "redshift", "s3", "sftp", "snowflake", "sqlserver", "synapse", "trino", "vertica", "zen", "custom"];

    public static readonly string[] LogicalTypesV31 = ["string", "date", "timestamp", "time", "number", "integer", "object", "array", "boolean"];

    public static readonly FrozenDictionary<string, string[]> ServerFieldsV31 = new Dictionary<string, string[]>
    {
        ["api"] = ["location"],
        ["athena"] = ["catalog", "regionName", "schema", "stagingDir"],
        ["azure"] = ["delimiter", "format", "location"],
        ["bigquery"] = ["dataset", "project"],
        ["clickhouse"] = ["database", "host", "port"],
        ["databricks"] = ["catalog", "host", "schema"],
        ["denodo"] = ["database", "host", "port"],
        ["dremio"] = ["host", "port", "schema"],
        ["duckdb"] = ["database", "schema"],
        ["glue"] = ["account", "database", "format", "location"],
        ["cloudsql"] = ["database", "host", "port", "schema"],
        ["db2"] = ["database", "host", "port", "schema"],
        ["hive"] = ["database", "host", "port"],
        ["impala"] = ["database", "host", "port"],
        ["informix"] = ["database", "host", "port"],
        ["zen"] = ["database", "host", "port"],
        ["custom"] = ["account", "catalog", "database", "dataset", "delimiter", "endpointUrl", "format", "host", "location", "path", "port", "project", "region", "regionName", "schema", "serviceName", "stagingDir", "stream", "warehouse"],
        ["kafka"] = ["format", "host"],
        ["kinesis"] = ["format", "region"],
        ["local"] = ["format", "path"],
        ["mysql"] = ["database", "host", "port"],
        ["oracle"] = ["host", "port", "serviceName"],
        ["postgresql"] = ["database", "host", "port", "schema"],
        ["postgres"] = ["database", "host", "port", "schema"],
        ["presto"] = ["catalog", "host", "schema"],
        ["pubsub"] = ["project"],
        ["redshift"] = ["account", "database", "host", "region", "schema"],
        ["s3"] = ["delimiter", "endpointUrl", "format", "location"],
        ["sftp"] = ["delimiter", "format", "location"],
        ["snowflake"] = ["account", "database", "host", "port", "schema", "warehouse"],
        ["sqlserver"] = ["database", "host", "port", "schema"],
        ["synapse"] = ["database", "host", "port"],
        ["trino"] = ["catalog", "host", "port", "schema"],
        ["vertica"] = ["database", "host", "port", "schema"],
    }.ToFrozenDictionary();

    public static readonly FrozenDictionary<string, string[]> LogicalTypeOptionsV31 = new Dictionary<string, string[]>
    {
        ["string"] = ["format", "maxLength", "minLength", "pattern"],
        ["date"] = ["exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum"],
        ["timestamp"] = ["defaultTimezone", "exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum", "timezone"],
        ["time"] = ["defaultTimezone", "exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum", "timezone"],
        ["integer"] = ["exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum", "multipleOf"],
        ["number"] = ["exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum", "multipleOf"],
        ["object"] = ["maxProperties", "minProperties", "required"],
        ["array"] = ["maxItems", "minItems", "uniqueItems"],
    }.ToFrozenDictionary();

    public static readonly string[] ServerTypesV32 = ["api", "athena", "azure", "bigquery", "btrieve", "clickhouse", "databricks", "denodo", "dremio", "duckdb", "exasol", "fastobjects", "glue", "hana", "cloudsql", "db2", "hive", "iceberg", "impala", "informix", "ingres", "kafka", "kinesis", "local", "mysql", "oracle", "poet", "postgresql", "postgres", "presto", "pubsub", "redshift", "s3", "sftp", "snowflake", "sqlserver", "synapse", "teradata", "trino", "vectorwise", "versant", "vertica", "zen", "custom"];

    public static readonly string[] LogicalTypesV32 = ["string", "date", "timestamp", "time", "number", "integer", "object", "array", "boolean", "map", "vector"];

    public static readonly string[] QualityDimensions = ["accuracy", "completeness", "conformity", "consistency", "coverage", "timeliness", "uniqueness"];
    public static readonly string[] QualityOperators = ["mustBe", "mustBeBetween", "mustBeGreaterOrEqualTo", "mustBeGreaterThan", "mustBeLessOrEqualTo", "mustBeLessThan", "mustNotBe", "mustNotBeBetween"];

    public static readonly FrozenDictionary<string, string[]> ServerFieldsV32 = new Dictionary<string, string[]>
    {
        ["api"] = ["location"],
        ["athena"] = ["catalog", "regionName", "schema", "stagingDir", "workgroup"],
        ["azure"] = ["delimiter", "encoding", "format", "location"],
        ["bigquery"] = ["dataset", "project"],
        ["btrieve"] = ["database", "host", "port"],
        ["clickhouse"] = ["database", "host", "port"],
        ["databricks"] = ["catalog", "host", "schema"],
        ["denodo"] = ["database", "host", "port"],
        ["dremio"] = ["host", "port", "schema"],
        ["duckdb"] = ["database", "schema"],
        ["exasol"] = ["host", "port", "schema"],
        ["fastobjects"] = ["database", "host", "port"],
        ["glue"] = ["account", "database", "encoding", "format", "location"],
        ["cloudsql"] = ["database", "host", "port", "schema"],
        ["db2"] = ["database", "host", "port", "schema"],
        ["hive"] = ["database", "host", "port"],
        ["impala"] = ["database", "host", "port"],
        ["informix"] = ["database", "host", "port"],
        ["ingres"] = ["database", "host", "port"],
        ["zen"] = ["database", "host", "port"],
        ["custom"] = ["account", "catalog", "database", "dataset", "delimiter", "encoding", "endpointUrl", "format", "host", "location", "path", "port", "project", "region", "regionName", "schema", "serviceName", "stagingDir", "stream", "warehouse"],
        ["kafka"] = ["encoding", "format", "host"],
        ["kinesis"] = ["encoding", "format", "region"],
        ["local"] = ["encoding", "format", "path"],
        ["mysql"] = ["database", "host", "port"],
        ["oracle"] = ["host", "port", "serviceName"],
        ["poet"] = ["database", "host", "port"],
        ["hana"] = ["database", "host", "port", "schema"],
        ["iceberg"] = ["catalog", "catalogUrl", "namespace", "warehouse"],
        ["postgresql"] = ["database", "host", "port", "schema"],
        ["postgres"] = ["database", "host", "port", "schema"],
        ["presto"] = ["catalog", "host", "schema"],
        ["pubsub"] = ["project"],
        ["redshift"] = ["account", "database", "host", "region", "schema"],
        ["s3"] = ["delimiter", "encoding", "endpointUrl", "format", "location"],
        ["sftp"] = ["delimiter", "encoding", "format", "location"],
        ["snowflake"] = ["account", "database", "host", "port", "schema", "warehouse"],
        ["sqlserver"] = ["database", "host", "port", "schema"],
        ["synapse"] = ["database", "host", "port"],
        ["teradata"] = ["database", "host", "port"],
        ["trino"] = ["catalog", "host", "port", "schema"],
        ["vectorwise"] = ["database", "host", "port"],
        ["versant"] = ["database", "host", "port"],
        ["vertica"] = ["database", "host", "port", "schema"],
    }.ToFrozenDictionary();

    public static readonly FrozenDictionary<string, string[]> LogicalTypeOptionsV32 = new Dictionary<string, string[]>
    {
        ["string"] = ["format", "maxLength", "minLength", "pattern"],
        ["date"] = ["exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum"],
        ["timestamp"] = ["defaultTimezone", "exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum", "timezone"],
        ["time"] = ["defaultTimezone", "exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum", "timezone"],
        ["integer"] = ["exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum", "multipleOf"],
        ["number"] = ["exclusiveMaximum", "exclusiveMinimum", "format", "maximum", "minimum", "multipleOf"],
        ["object"] = ["maxProperties", "minProperties", "required"],
        ["array"] = ["maxItems", "minItems", "uniqueItems"],
        ["vector"] = ["dimensions", "distanceMetric", "elementType", "embeddingModel", "embeddingModelVersion", "normalized"],
    }.ToFrozenDictionary();

}
