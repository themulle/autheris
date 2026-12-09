namespace Autheris.Api.Endpoints;

/// <summary>Wire values of string-typed <c>status</c> fields in HTTP responses (UPPER_SNAKE). Used for output only; code that branches on a status keeps the typed enum.</summary>
public static class ApiStatusValues
{
    public const string Saved = "SAVED";
    public const string Current = "CURRENT";
    public const string Updating = "UPDATING";
    public const string Live = "LIVE";
    public const string Ready = "READY";
    public const string Warming = "WARMING";
    public const string Unhealthy = "UNHEALTHY";
    public const string Processed = "PROCESSED";
    public const string Accepted = "ACCEPTED";
    public const string Ignored = "IGNORED";
    public const string Active = "ACTIVE";
    public const string Deleted = "DELETED";
    public const string Revoked = "REVOKED";
    public const string Withdrawn = "WITHDRAWN";
}
