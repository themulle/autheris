namespace Autheris.Tests.Unit.Hosting;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Modules.Trust;
using Autheris.Modules.Dbt;
using Autheris.Tests.Integration.Modules;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

public sealed class ModuleTestServiceBridgeTests
{
    private static Assembly LoadIsolatedModuleAssembly()
    {
        var location = typeof(IDbtExposurePublisher).Assembly.Location;
        var dllBytes = File.ReadAllBytes(location);
        var fileName = Path.GetFileName(location);
        var manifest = new ModuleManifest(
            Schema: 1,
            Id: "dbt",
            Version: "1.0.0",
            HostVersion: ModuleLoader.ResolveHostVersion(),
            AbstractionsVersion: "1.0.0",
            EntryAssembly: fileName,
            EntryType: typeof(DbtModule).FullName!,
            Files: [new ModuleManifestFile(fileName, IntegrityHashHelper.ComputeSha256HexLower(dllBytes))],
            KeyId: "test",
            Signature: string.Empty);

        var verifiedImage = new VerifiedModuleImage(
            "dbt",
            Path.GetDirectoryName(location)!,
            manifest,
            new Dictionary<string, byte[]>(StringComparer.Ordinal) { [fileName] = dllBytes });

        var alc = new ModuleAssemblyLoadContext(verifiedImage);
        return alc.LoadEntryAssembly();
    }

    [Fact]
    public async Task ReplaceModuleService_BridgesCallsAcrossMultipleIsolatedModuleLoadContexts()
    {
        var fake = new RecordingExposurePublisher();

        // First isolated ALC
        var asm1 = LoadIsolatedModuleAssembly();
        var publisherType1 = asm1.GetType(typeof(IDbtExposurePublisher).FullName!, throwOnError: true)!;
        publisherType1.ShouldNotBe(typeof(IDbtExposurePublisher));

        var services1 = new ServiceCollection();
        services1.AddSingleton(publisherType1, new object());
        services1.ReplaceModuleService<IDbtExposurePublisher>(fake);
        using var provider1 = services1.BuildServiceProvider();
        var bridged1 = provider1.GetRequiredService(publisherType1);

        // Second isolated ALC in the same process (simulates multiple integration test hosts)
        var asm2 = LoadIsolatedModuleAssembly();
        var publisherType2 = asm2.GetType(typeof(IDbtExposurePublisher).FullName!, throwOnError: true)!;
        publisherType2.ShouldNotBe(typeof(IDbtExposurePublisher));
        publisherType2.ShouldNotBe(publisherType1);

        var services2 = new ServiceCollection();
        services2.AddSingleton(publisherType2, new object());
        services2.ReplaceModuleService<IDbtExposurePublisher>(fake);
        using var provider2 = services2.BuildServiceProvider();
        var bridged2 = provider2.GetRequiredService(publisherType2);

        // Invoke the bridged method on both instances; each call must reach the single host-side fake.
        var generate1 = publisherType1.GetMethod(nameof(IDbtExposurePublisher.GenerateExposuresYamlAsync))!;
        var task1 = (Task)generate1.Invoke(bridged1, [CancellationToken.None])!;
        await task1;
        task1.GetType().GetProperty("Result")!.GetValue(task1).ShouldBe("exposures: 1");

        var generate2 = publisherType2.GetMethod(nameof(IDbtExposurePublisher.GenerateExposuresYamlAsync))!;
        var task2 = (Task)generate2.Invoke(bridged2, [CancellationToken.None])!;
        await task2;
        task2.GetType().GetProperty("Result")!.GetValue(task2).ShouldBe("exposures: 2");

        fake.Calls.ShouldBe(2);
    }

    [Fact]
    public async Task ReplaceModuleService_BridgesNSubstituteMockAndEmptyResultsAcrossLoadContext()
    {
        var proposal = new DbtMetadataProposal(
            Guid.NewGuid(),
            new TableIdentifier("crm", "public", "orders"),
            "email",
            "MASK_EMAIL",
            "HIGH",
            null,
            "pii",
            DbtProposalStatus.PendingReview,
            DateTimeOffset.UnixEpoch);

        var mock = NSubstitute.Substitute.For<IDbtMetadataIngestionService>();
        NSubstitute.SubstituteExtensions.Returns(
            mock.GetPendingProposalsAsync(null, NSubstitute.Arg.Any<CancellationToken>()),
            Task.FromResult<IReadOnlyList<DbtMetadataProposal>>([proposal]));
        NSubstitute.SubstituteExtensions.Returns(
            mock.GetPendingProposalsAsync(NSubstitute.Arg.Is<TableIdentifier?>(t => t != null), NSubstitute.Arg.Any<CancellationToken>()),
            Task.FromResult<IReadOnlyList<DbtMetadataProposal>>([]));

        var asm = LoadIsolatedModuleAssembly();
        var serviceType = asm.GetType(typeof(IDbtMetadataIngestionService).FullName!, throwOnError: true)!;
        var services = new ServiceCollection();
        services.AddSingleton(serviceType, new object());
        services.ReplaceModuleService(mock);

        using var provider = services.BuildServiceProvider();
        var bridged = provider.GetRequiredService(serviceType);

        var method = serviceType.GetMethod(
            nameof(IDbtMetadataIngestionService.GetPendingProposalsAsync),
            [typeof(TableIdentifier?), typeof(CancellationToken)])!;

        var allTask = (Task)method.Invoke(bridged, [null, CancellationToken.None])!;
        await allTask;
        var all = (allTask.GetType().GetProperty("Result")!.GetValue(allTask) as System.Collections.IEnumerable)!
            .Cast<object>()
            .ToList();
        all.Count.ShouldBe(1);

        var emptyTask = (Task)method.Invoke(bridged, [new TableIdentifier("crm", "public", "other"), CancellationToken.None])!;
        await emptyTask;
        (emptyTask.GetType().GetProperty("Result")!.GetValue(emptyTask) as System.Collections.IEnumerable)!
            .Cast<object>()
            .ShouldBeEmpty();
    }

    private sealed class RecordingExposurePublisher : IDbtExposurePublisher
    {
        public int Calls { get; private set; }

        public Task<string> GenerateExposuresYamlAsync(CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult($"exposures: {Calls}");
        }
    }
}
