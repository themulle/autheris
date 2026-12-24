namespace Autheris.Tests.Unit.Jobs;

using System;
using System.IO;
using Autheris.Application.Runtime.Jobs.Services;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class AsyncJobResultFilePermissionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "jobperm_" + Guid.NewGuid().ToString("N"));

    public AsyncJobResultFilePermissionTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void ResultFile_IsReadableByTheOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var path = Path.Combine(_dir, "result.csv");
        using (AsyncJobResultStreamWriter.CreateOwnerOnlyFile(path))
        {
        }

        File.GetUnixFileMode(path).ShouldBe(UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}
