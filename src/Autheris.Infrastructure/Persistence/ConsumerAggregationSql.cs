namespace Autheris.Infrastructure.Persistence;

using System;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Issue #286, dialect specific upsert statements for <c>CONSUMER_APP_QUERYNAME_DAILY</c>.
/// Every value reaches the statement as a bound parameter, and every key
/// takes part in the conflict target / MERGE match.
/// </summary>
internal sealed class ConsumerAggregationSql
{
    private static readonly ConsumerAggregationSql PostgreSqlSql = BuildOnConflict(qualify: true);
    private static readonly ConsumerAggregationSql SqlServerSql = BuildMerge();

    private ConsumerAggregationSql(string queryNameUpsert)
    {
        QueryNameUpsert = queryNameUpsert;
    }

    public string QueryNameUpsert { get; }

    public static ConsumerAggregationSql For(IGovernanceSqlDialect dialect)
    {
        ArgumentNullException.ThrowIfNull(dialect);
        return dialect.Select(PostgreSqlSql, SqlServerSql);
    }

    // PostgreSQL reports an unqualified column in DO UPDATE SET as ambiguous.
    private static ConsumerAggregationSql BuildOnConflict(bool qualify)
    {
        string query = qualify ? "CONSUMER_APP_QUERYNAME_DAILY." : string.Empty;

        string queryUpsert = $@"
            INSERT INTO CONSUMER_APP_QUERYNAME_DAILY (table_id, day, application, query_name, calls)
            VALUES (@table_id, @day, @application, @query_name, @calls)
            ON CONFLICT(table_id, day, application, query_name) DO UPDATE SET
                calls = {query}calls + excluded.calls;
        ";

        return new ConsumerAggregationSql(queryUpsert);
    }

    // HOLDLOCK serialises concurrent upserts of the same key (no PK violation, no lost update).
    private static ConsumerAggregationSql BuildMerge()
    {
        const string queryUpsert = @"
            MERGE dbo.CONSUMER_APP_QUERYNAME_DAILY WITH (HOLDLOCK) AS t
            USING (SELECT @table_id AS table_id, @day AS day, @application AS application,
                          @query_name AS query_name, @calls AS calls) AS s
            ON t.table_id = s.table_id AND t.day = s.day
               AND t.application = s.application AND t.query_name = s.query_name
            WHEN MATCHED THEN UPDATE SET t.calls = t.calls + s.calls
            WHEN NOT MATCHED THEN INSERT (table_id, day, application, query_name, calls)
            VALUES (s.table_id, s.day, s.application, s.query_name, s.calls);
        ";

        return new ConsumerAggregationSql(queryUpsert);
    }
}
