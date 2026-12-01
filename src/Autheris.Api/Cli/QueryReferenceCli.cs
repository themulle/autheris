namespace Autheris.Api.Cli;

using System;
using System.IO;
using System.Reflection;
using System.Text;
using Autheris.Application.Mcp.Services;

/// <summary>
/// Early-exit CLI utility exporting standalone, versioned query-language reference artifacts
/// (<c>websql-reference.md</c> and <c>graphql-reference.md</c>) without booting the web host.
/// </summary>
public static class QueryReferenceCli
{
    public const string WebSqlFileName = "websql-reference.md";
    public const string GraphQlFileName = "graphql-reference.md";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static int Run(string[] args)
    {
        if (args.Length >= 2 && args[1] is "--help" or "-h")
        {
            PrintUsage();
            return 0;
        }

        string? outDir = null;
        string? version = null;
        var hasExplicitVersion = false;

        for (int i = 1; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg == "--out")
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    Console.Error.WriteLine("Missing directory path after --out.");
                    PrintUsage();
                    return 1;
                }

                outDir = args[++i];
            }
            else if (arg == "--version")
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    Console.Error.WriteLine("Missing value after --version.");
                    PrintUsage();
                    return 1;
                }

                version = args[++i].Trim();
                hasExplicitVersion = true;
            }
            else
            {
                Console.Error.WriteLine($"Unknown argument '{arg}'.");
                PrintUsage();
                return 1;
            }
        }

        if (string.IsNullOrWhiteSpace(outDir))
        {
            Console.Error.WriteLine("--out <dir> is required.");
            PrintUsage();
            return 1;
        }

        var effectiveVersion = hasExplicitVersion ? version : ResolveDefaultVersion();
        Directory.CreateDirectory(outDir);

        WriteLfUtf8(Path.Combine(outDir, WebSqlFileName), McpQueryGuideBuilder.BuildWebSqlReference(effectiveVersion));
        WriteLfUtf8(Path.Combine(outDir, GraphQlFileName), McpQueryGuideBuilder.BuildGraphQlReference(effectiveVersion));

        return 0;
    }

    private static string? ResolveDefaultVersion()
    {
        var raw = typeof(QueryReferenceCli).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var plus = raw.IndexOf('+', StringComparison.Ordinal);
        var cleaned = (plus >= 0 ? raw[..plus] : raw).Trim();
        return string.IsNullOrEmpty(cleaned) || string.Equals(cleaned, "0.0.0-dev", StringComparison.OrdinalIgnoreCase)
            ? null
            : cleaned;
    }

    private static void WriteLfUtf8(string path, string content)
    {
        var lf = content.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        File.WriteAllText(path, lf, Utf8NoBom);
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Autheris Query Language Reference Exporter");
        Console.WriteLine("Usage: Autheris.Api export-query-reference --out <dir> [--version <ver>]");
    }
}
