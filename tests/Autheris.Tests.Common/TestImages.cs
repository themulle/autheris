namespace Autheris.Tests.Common;

using System;

/// <summary>
/// Single source of truth for every container image the tests start (WP-OI-CI-4). All images are pinned by multi-arch index
/// digest. <c>tests/test-images.txt</c> mirrors these values (one per line) so CI can pre-pull them; an architecture test keeps both in sync.
/// </summary>
public static class TestImages
{
    public const string PostgreSql = "postgres:16-alpine@sha256:f377d590e5474681d4d7838635031a2b50647923b7abfa803ce9b5ff35d5c663";

    public const string SqlServer = "mcr.microsoft.com/mssql/server:2022-CU14-ubuntu-22.04@sha256:c1aa8afe9b06eab64c9774a4802dcd032205d1be785b1fd51e1c0151e7586b74";

    /// <summary>
    /// SQL Server 2019 (CU32), selected only through <c>AUTHERIS_TEST_SQLSERVER_IMAGE</c> by the dedicated CI job that runs the SQL Server
    /// compiler execution tests. Listed in <c>tests/test-images-on-demand.txt</c> (not pre-pulled by every integration shard).
    /// </summary>
    public const string SqlServer2019 = "mcr.microsoft.com/mssql/server:2019-CU32-ubuntu-20.04@sha256:7a879e9af3557e81a3b3ad14acd071e3638788387f394d27a9d3404b28e954ce";

    /// <summary>Name of the environment variable that overrides the shared SQL Server container image with a pinned alternative.</summary>
    public const string SqlServerImageEnvironmentVariable = "AUTHERIS_TEST_SQLSERVER_IMAGE";

    /// <summary>
    /// The SQL Server image for this run: <see cref="SqlServer"/>, or the value of <see cref="SqlServerImageEnvironmentVariable"/> when it equals a
    /// pinned SQL Server constant. Any other value throws, so an arbitrary image can never be started.
    /// </summary>
    public static string ResolveSqlServer()
    {
        var requested = Environment.GetEnvironmentVariable(SqlServerImageEnvironmentVariable);
        if (string.IsNullOrWhiteSpace(requested))
        {
            return SqlServer;
        }

        requested = requested.Trim();
        if (requested == SqlServer || requested == SqlServer2019)
        {
            return requested;
        }

        throw new InvalidOperationException($"{SqlServerImageEnvironmentVariable} must equal a pinned SQL Server image from TestImages; got '{requested}'.");
    }

    public const string Oracle = "gvenzl/oracle-free:23-slim-faststart@sha256:d86d09794ae138a8951e97d7ee010778dcd43088e8d0f83a51002abab8c6d7fd";

    public const string Spark = "apache/spark:4.0.0-python3@sha256:9e2f63442ba1a672ea70d780d56da28f42ce515d0be18840569a3054cc6d2314";

    public const string Ryuk = "testcontainers/ryuk:0.14.0@sha256:7c1a8a9a47c780ed0f983770a662f80deb115d95cce3e2daa3d12115b8cd28f0";

    /// <summary>Runs the Trino CLI and the Trino JDBC driver against the gateway; the server image of Trino is ten times larger.</summary>
    public const string JavaDevelopmentKit = "eclipse-temurin:25-jdk-alpine@sha256:22edbb1021420ae6e248519d1af07577742314d67d4c60fcbb2e285b7e47fa78";

    /// <summary>Runs <c>trino-python-client</c> with its SQLAlchemy dialect against the gateway.</summary>
    public const string Python = "python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f";

    public const string Redis = "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe";
}
