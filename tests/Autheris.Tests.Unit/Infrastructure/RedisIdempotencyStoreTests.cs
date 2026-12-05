namespace Autheris.Tests.Unit.Infrastructure;

using System;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Idempotency;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using StackExchange.Redis;
using Xunit;

public sealed class RedisIdempotencyStoreTests
{
    private const string SensitiveRawKey = "tenant-alpha:S-1-5-21-ALICE:orders:client-secret-idem-key-123";

    private sealed record Payload(string Value);

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, string Message, Exception? Exception)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, formatter(state, exception), exception));
        }
    }

    public class ThrowingDispatchProxy : DispatchProxy
    {
        private Func<MethodInfo, object?[]?, object?> _handler = default!;

        public static T Create<T>(Func<MethodInfo, object?[]?, object?> handler) where T : class
        {
            var proxy = DispatchProxy.Create<T, ThrowingDispatchProxy>();
            ((ThrowingDispatchProxy)(object)proxy)._handler = handler;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            _handler(targetMethod!, args);
    }

    private static IConnectionMultiplexer CreateThrowingMultiplexer(Exception exception)
    {
        var db = ThrowingDispatchProxy.Create<IDatabase>((method, _) =>
        {
            if (method.ReturnType == typeof(Task<bool>))
            {
                return Task.FromException<bool>(exception);
            }

            if (method.ReturnType == typeof(Task<RedisValue>))
            {
                return Task.FromException<RedisValue>(exception);
            }

            if (typeof(Task).IsAssignableFrom(method.ReturnType))
            {
                return Task.FromException(exception);
            }

            throw exception;
        });

        return ThrowingDispatchProxy.Create<IConnectionMultiplexer>((method, _) =>
            method.Name == nameof(IConnectionMultiplexer.GetDatabase)
                ? db
                : throw new NotSupportedException(method.Name));
    }

    private static string ExpectedHashPrefix(string key) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)))[..16];

    [Fact]
    public async Task SetAsync_WhenRedisThrows_PropagatesExceptionAndLogsOnlyHashedKeyPrefix()
    {
        var failure = new RedisConnectionException(
            ConnectionFailureType.UnableToConnect,
            CommandFlags.None,
            "Redis unavailable",
            innerException: null,
            CommandStatus.Unknown);
        var mux = CreateThrowingMultiplexer(failure);
        var logger = new CapturingLogger<RedisIdempotencyStore>();
        var store = new RedisIdempotencyStore(mux, Options.Create(new GatewayOptions()), logger);

        var thrown = await Should.ThrowAsync<RedisConnectionException>(() =>
            store.SetAsync(SensitiveRawKey, new Payload("ok"), TimeSpan.FromMinutes(5)));

        thrown.ShouldBeSameAs(failure);
        var log = logger.Entries.ShouldHaveSingleItem();
        log.Level.ShouldBe(LogLevel.Error);
        log.Message.ShouldContain(ExpectedHashPrefix(SensitiveRawKey));
        log.Message.ShouldNotContain(SensitiveRawKey);
        log.Message.ShouldNotContain("client-secret-idem-key-123");
        log.Message.ShouldNotContain("S-1-5-21-ALICE");
    }

    [Fact]
    public async Task RemoveAsync_WhenRedisThrows_PropagatesExceptionAndLogsOnlyHashedKeyPrefix()
    {
        var failure = new RedisTimeoutException(CommandFlags.None, "Redis timeout", CommandStatus.WaitingToBeSent);
        var mux = CreateThrowingMultiplexer(failure);
        var logger = new CapturingLogger<RedisIdempotencyStore>();
        var store = new RedisIdempotencyStore(mux, Options.Create(new GatewayOptions()), logger);

        var thrown = await Should.ThrowAsync<RedisTimeoutException>(() =>
            store.RemoveAsync(SensitiveRawKey));

        thrown.ShouldBeSameAs(failure);
        var log = logger.Entries.ShouldHaveSingleItem();
        log.Level.ShouldBe(LogLevel.Error);
        log.Message.ShouldContain(ExpectedHashPrefix(SensitiveRawKey));
        log.Message.ShouldNotContain(SensitiveRawKey);
        log.Message.ShouldNotContain("client-secret-idem-key-123");
    }

    [Fact]
    public async Task GetAsync_And_SetIfNotExistsAsync_WhenRedisThrows_ReturnFailClosedAndLogOnlyHashedKeyPrefix()
    {
        var failure = new InvalidOperationException("Simulated Redis error");
        var mux = CreateThrowingMultiplexer(failure);
        var logger = new CapturingLogger<RedisIdempotencyStore>();
        var store = new RedisIdempotencyStore(mux, Options.Create(new GatewayOptions()), logger);

        (await store.GetAsync<Payload>(SensitiveRawKey)).ShouldBeNull();
        (await store.SetIfNotExistsAsync(SensitiveRawKey, new Payload("ok"), TimeSpan.FromMinutes(5))).ShouldBeFalse();

        logger.Entries.Count.ShouldBe(2);
        var expectedHash = ExpectedHashPrefix(SensitiveRawKey);
        foreach (var entry in logger.Entries)
        {
            entry.Level.ShouldBe(LogLevel.Error);
            entry.Message.ShouldContain(expectedHash);
            entry.Message.ShouldNotContain(SensitiveRawKey);
            entry.Message.ShouldNotContain("S-1-5-21-ALICE");
        }
    }
}
