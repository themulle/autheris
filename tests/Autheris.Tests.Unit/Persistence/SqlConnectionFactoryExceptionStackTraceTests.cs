namespace Autheris.Tests.Unit.Persistence;

using System;
using System.Data;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Options.DataSources;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

public sealed class SqlConnectionFactoryExceptionStackTraceTests
{
    [Fact]
    public async Task OpenConnectionAsync_preserves_original_stack_trace_when_classified_exception_is_same_instance()
    {
        var factory = new SqlConnectionFactory(environment: null, secrets: null)
        {
            SqlServerDriverConnectionFactory = static _ => new ThrowingOpenConnection()
        };

        var options = new DataSourceConnectionOptions
        {
            Provider = "SqlServer",
            ConnectionString = "Server=erp;Database=LN;Encrypt=True"
        };

        var ex = await Should.ThrowAsync<InvalidOperationException>(() => factory.CreateOpenConnectionAsync(options, CancellationToken.None));
        ex.Message.ShouldBe("original-open-failure");
        ex.StackTrace.ShouldNotBeNull();
        ex.StackTrace.ShouldContain(nameof(ThrowOriginalOpenFailure));
    }

    private static void ThrowOriginalOpenFailure() => throw new InvalidOperationException("original-open-failure");

    private sealed class ThrowingOpenConnection : DbConnection
    {
        private string _connectionString = string.Empty;
        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string ConnectionString { get => _connectionString; set => _connectionString = value ?? string.Empty; }
        public override string Database => "Test";
        public override string DataSource => "localhost";
        public override string ServerVersion => "16.0";
        public override ConnectionState State => ConnectionState.Closed;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() => ThrowOriginalOpenFailure();
        public override Task OpenAsync(CancellationToken cancellationToken)
        {
            ThrowOriginalOpenFailure();
            return Task.CompletedTask;
        }
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => throw new NotSupportedException();
        protected override DbCommand CreateDbCommand() => throw new NotSupportedException();
    }
}
