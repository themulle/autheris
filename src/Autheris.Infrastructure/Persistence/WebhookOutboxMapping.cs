namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>Dialect-neutral helpers shared by the three <c>IWebhookOutbox</c> repository partials.</summary>
internal static class WebhookOutboxMapping
{
    /// <summary>Column order read by <see cref="ReadMessage"/> (RETURNING / OUTPUT / SELECT lists must follow it).</summary>
    public const string Columns =
        "id, source, subscription_id, event_id, event_type, event_source, event_time_ms, payload_json, attempt, max_attempts, state, next_attempt_ms, lease_until_ms, lease_owner, last_status_code, last_error_code, created_ms";

    /// <summary>PostgreSQL <c>RETURNING</c> list (alias <c>o</c>).</summary>
    public static readonly string ReturningAliasO = Prefixed("o.");

    /// <summary>SQL Server <c>OUTPUT</c> list.</summary>
    public static readonly string OutputInserted = Prefixed("inserted.");

    private static string Prefixed(string prefix) =>
        string.Join(", ", Columns.Split(", ", StringSplitOptions.None).Select(c => prefix + c));

    public static long Ms(DateTimeOffset value) => value.ToUnixTimeMilliseconds();

    public static DateTimeOffset FromMs(long value) => DateTimeOffset.FromUnixTimeMilliseconds(value);

    public static int ClampLimit(int limit) => Math.Clamp(limit, 1, 1000);

    public static WebhookOutboxMessage ReadMessage(DbDataReader r)
    {
        return new WebhookOutboxMessage(
            Id: r.GetString(0),
            Source: (WebhookSubscriptionSource)Int(r, 1),
            SubscriptionId: r.GetString(2),
            EventId: r.GetString(3),
            EventType: r.GetString(4),
            EventSource: r.GetString(5),
            EventTime: FromMs(Long(r, 6)),
            PayloadJson: r.GetString(7),
            Attempt: Int(r, 8),
            MaxAttempts: Int(r, 9),
            State: (WebhookOutboxState)Int(r, 10),
            NextAttemptAt: FromMs(Long(r, 11)),
            LeaseUntil: r.IsDBNull(12) ? null : FromMs(Long(r, 12)),
            LeaseOwner: Str(r, 13),
            LastStatusCode: r.IsDBNull(14) ? null : Int(r, 14),
            LastErrorCode: Str(r, 15),
            CreatedAt: FromMs(Long(r, 16)));
    }

    public static WebhookDeadLetter ReadDeadLetter(DbDataReader r) => new(
        Id: r.GetString(0),
        SubscriptionId: r.GetString(1),
        EventId: r.GetString(2),
        EventType: r.GetString(3),
        Attempt: Int(r, 4),
        LastStatusCode: r.IsDBNull(5) ? null : Int(r, 5),
        LastErrorCode: Str(r, 6),
        CreatedAt: FromMs(Long(r, 7)));

    public const string DeadLetterColumns = "id, subscription_id, event_id, event_type, attempt, last_status_code, last_error_code, created_ms";

    /// <summary>RETURNING / OUTPUT order is not guaranteed in any dialect.</summary>
    public static IReadOnlyList<WebhookOutboxMessage> SortByNextAttempt(List<WebhookOutboxMessage> rows)
    {
        rows.Sort(static (a, b) => a.NextAttemptAt.CompareTo(b.NextAttemptAt));
        return rows;
    }

    private static int Int(DbDataReader r, int i) => Convert.ToInt32(r.GetValue(i), CultureInfo.InvariantCulture);

    private static long Long(DbDataReader r, int i) => Convert.ToInt64(r.GetValue(i), CultureInfo.InvariantCulture);

    private static string? Str(DbDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
}
