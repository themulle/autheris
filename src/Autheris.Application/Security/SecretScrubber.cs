namespace Autheris.Application.Security;

using System;
using System.Text.RegularExpressions;

/// <summary>
/// Redacts common credential, token, connection-string, and secret key/value shapes from diagnostic text.
/// </summary>
public static partial class SecretScrubber
{
    private const string RedactedMarker = "***REDACTED***";
    private const int RegexTimeoutMilliseconds = 200;

    [GeneratedRegex(
        @"(?<![A-Za-z0-9_])(Bearer[ \t]+)[A-Za-z0-9\-\._~\+\/]+=*",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex BearerRegex();

    [GeneratedRegex(
        @"((?<![A-Za-z0-9_])Authorization(?>[ \t]*)(?:[""'](?>[ \t]*))?[:=](?>[ \t]*)(?:[""'](?>[ \t]*))?Basic[ \t]+)[A-Za-z0-9\-\._~\+\/]+=*",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex AuthorizationBasicRegex();

    [GeneratedRegex(
        @"((?<![A-Za-z0-9_])(?i:Basic)[ \t]+)(?=(?>[A-Za-z0-9+/]{4,})=*(?![A-Za-z0-9+/=]))(?=[A-Za-z0-9+/=]*?(?:[0-9+/=]|[a-z][A-Z]|[A-Z][A-Z][a-z]))(?>[A-Za-z0-9+/]+)=*",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex BasicTokenRegex();

    [GeneratedRegex(
        @"((?:api[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|token|secret|password|passwd|pwd|passphrase)(?>[ \t]*)(?:[""'](?>[ \t]*))?[:=](?>[ \t]*))(?:""(?>(?:\\.|[^""\\\r\n])*)""|'(?>(?:\\.|[^'\\\r\n])*)'|[""']?[^\s""';,&}\]]+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(
        @"(;(?>[ \t]*)(?:password|pwd)(?>[ \t]*)=(?>[ \t]*))[^;\r\n]+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex ConnectionStringPasswordLeadingSemicolonRegex();

    [GeneratedRegex(
        @"((?<![A-Za-z0-9_])(?:password|pwd)(?>[ \t]*)=(?>[ \t]*))[^;\r\n]+(?=;)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex ConnectionStringPasswordTrailingSemicolonRegex();

    [GeneratedRegex(
        @"([a-zA-Z][a-zA-Z0-9+\-.]*://)(?>[^\s/""'<>@]+@)+",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex UrlCredentialsRegex();

    [GeneratedRegex(
        @"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex JwtRegex();

    [GeneratedRegex(
        @"\b(AKIA[0-9A-Z]{16})\b",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: RegexTimeoutMilliseconds)]
    private static partial Regex AwsKeyRegex();

    public static string Redact(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        try
        {
            var result = BearerRegex().Replace(input, "$1" + RedactedMarker);
            result = AuthorizationBasicRegex().Replace(result, "$1" + RedactedMarker);
            result = BasicTokenRegex().Replace(result, "$1" + RedactedMarker);
            result = KeyValueSecretRegex().Replace(result, "$1" + RedactedMarker);
            result = ConnectionStringPasswordLeadingSemicolonRegex().Replace(result, "$1" + RedactedMarker);
            result = ConnectionStringPasswordTrailingSemicolonRegex().Replace(result, "$1" + RedactedMarker);
            result = UrlCredentialsRegex().Replace(result, "$1" + RedactedMarker + "@");
            result = JwtRegex().Replace(result, RedactedMarker);
            result = AwsKeyRegex().Replace(result, RedactedMarker);
            return result;
        }
        catch (RegexMatchTimeoutException)
        {
            // Fail closed rather than leaking raw secret material or crashing diagnostic pipelines.
            return RedactedMarker;
        }
    }

    public static string Scrub(string? input) => Redact(input);
}
