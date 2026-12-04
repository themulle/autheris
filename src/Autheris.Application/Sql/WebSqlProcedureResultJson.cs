namespace Autheris.Application.Sql;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Model;

/// <summary>
/// Shared WebSQL response envelope formatter for governed <c>CALL &lt;procedure&gt;(...)</c> execution,
/// used identically by HTTP <c>POST /api/v1/sql</c> and MCP <c>query_sql</c>.
/// </summary>
public static class WebSqlProcedureResultJson
{
    /// <summary>Serializes a governed procedure result into the canonical WebSQL JSON envelope.</summary>
    public static string SerializeEnvelope(
        GovernedProcedureResult result,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        int rowCount,
        bool truncated,
        GovernedSqlPageResponse? page,
        string? pagingUnavailable,
        IReadOnlyList<SqlDatasetFact>? datasetFacts = null,
        ProcedureDefinition? definition = null)
    {
        var buffer = new ArrayBufferWriter<byte>(1024);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            WriteEnvelope(
                writer,
                result,
                rows,
                rowCount,
                truncated,
                page,
                pagingUnavailable,
                datasetFacts,
                definition,
                formatArrays: false);
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    /// <summary>Writes a governed procedure result into the canonical WebSQL JSON envelope.</summary>
    public static void WriteEnvelope(
        Utf8JsonWriter writer,
        GovernedProcedureResult result,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        int rowCount,
        bool truncated,
        GovernedSqlPageResponse? page,
        string? pagingUnavailable,
        IReadOnlyList<SqlDatasetFact>? datasetFacts,
        ProcedureDefinition? definition,
        bool formatArrays = false)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(rows);

        writer.WriteStartObject();

        writer.WriteStartArray("columns");
        for (int i = 0; i < result.Columns.Count; i++)
        {
            string colName = result.Columns[i];
            bool masked = result.MaskedColumns is { } maskedSet &&
                          (maskedSet.Contains(colName) || maskedSet.Contains(colName, StringComparer.OrdinalIgnoreCase));
            SqlResultColumn columnDesc;
            if (result.ColumnDescriptions is { } descriptions && i < descriptions.Count)
            {
                columnDesc = descriptions[i];
            }
            else
            {
                string? sqlType = null;
                definition?.DeclaredOutputTypes.TryGetValue(colName, out sqlType);
                columnDesc = new SqlResultColumn(colName, ClrType: null, DataTypeName: sqlType);
            }

            if (columnDesc.ClrType == null &&
                string.IsNullOrWhiteSpace(columnDesc.DataTypeName) &&
                definition?.DeclaredOutputTypes.TryGetValue(colName, out var fallbackSqlType) == true)
            {
                columnDesc = columnDesc with { DataTypeName = fallbackSqlType };
            }

            if (masked && columnDesc.ClrType == null)
            {
                Type? maskedClrType = FirstProcedureColumnValueType(rows, colName);
                if (maskedClrType != null)
                {
                    columnDesc = new SqlResultColumn(colName, maskedClrType, AllowDbNull: true);
                }
            }

            WebSqlResultJson.WriteColumn(writer, colName, columnDesc, masked);
        }

        writer.WriteEndArray();

        writer.WriteStartArray("rows");
        foreach (var row in rows)
        {
            if (formatArrays)
            {
                writer.WriteStartArray();
                for (int i = 0; i < result.Columns.Count; i++)
                {
                    row.TryGetValue(result.Columns[i], out var val);
                    WebSqlValueWriter.Write(writer, val);
                }

                writer.WriteEndArray();
            }
            else
            {
                writer.WriteStartObject();
                for (int i = 0; i < result.Columns.Count; i++)
                {
                    string colName = result.Columns[i];
                    writer.WritePropertyName(colName);
                    row.TryGetValue(colName, out var val);
                    WebSqlValueWriter.Write(writer, val);
                }

                writer.WriteEndObject();
            }
        }

        writer.WriteEndArray();

        WebSqlResultJson.WritePaging(writer, rowCount, truncated, page: page, next: null, pagingUnavailable: pagingUnavailable);

        if (datasetFacts is not null)
        {
            WebSqlResultJson.WriteDatasetFacts(writer, datasetFacts, truncated);
        }

        writer.WriteEndObject();
    }

    internal static Type? FirstProcedureColumnValueType(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows, string colName)
    {
        foreach (var row in rows)
        {
            if (row.TryGetValue(colName, out var val) && val is not null and not DBNull)
            {
                return val.GetType();
            }
        }

        return null;
    }
}
