#pragma warning disable CA2201 // The exception types of a failing parser are the test data.

namespace Autheris.Tests.Unit.Common;

using Autheris.Application.Common.Yaml;
using Shouldly;
using Xunit;
using YamlDotNet.Core;

/// <summary>No exception type of the parser (or of a failure inside it) escapes the strict reader with document text.</summary>
[Trait("Category", "Security")]
public sealed class StrictYamlReaderGuardTests
{
    private const string Marker = "SECRETMARKER";

    public static TheoryData<Exception> Failures() => new()
    {
        new NotSupportedException(Marker),
        new InvalidCastException(Marker),
        new KeyNotFoundException(Marker),
        new IndexOutOfRangeException(Marker),
        new NullReferenceException(Marker),
        new InsufficientExecutionStackException(Marker),
        new InvalidOperationException(Marker),
        new FormatException(Marker),
        new ArgumentException(Marker),
        new OverflowException(Marker),
        new Exception(Marker),
    };

    private static YamlNode Throw(Exception exception) => throw exception;

    [Theory]
    [MemberData(nameof(Failures))]
    public void Any_other_failure_becomes_a_syntax_error_without_text(Exception failure)
    {
        var thrown = Should.Throw<StrictYamlException>(() => StrictYamlReader.Guarded(() => Throw(failure)));

        thrown.Error.ShouldBe(StrictYamlError.Syntax);
        thrown.Message.ShouldNotContain(Marker);
        thrown.InnerException.ShouldBeNull();
    }

    [Fact]
    public void A_yaml_error_becomes_a_syntax_error_with_its_position_and_no_text()
    {
        var failure = new YamlException(new Mark(10, 3, 5), new Mark(11, 3, 6), Marker);

        var thrown = Should.Throw<StrictYamlException>(() => StrictYamlReader.Guarded(() => Throw(failure)));

        thrown.Error.ShouldBe(StrictYamlError.Syntax);
        thrown.Line.ShouldBe(3);
        thrown.Message.ShouldNotContain(Marker);
    }

    [Fact]
    public void A_strict_error_passes_unchanged()
    {
        var failure = new StrictYamlException(StrictYamlError.Tag, 4, 2);

        Should.Throw<StrictYamlException>(() => StrictYamlReader.Guarded(() => Throw(failure))).ShouldBeSameAs(failure);
    }

    [Fact]
    public void Running_out_of_memory_is_not_hidden()
    {
        Should.Throw<OutOfMemoryException>(() => StrictYamlReader.Guarded(() => Throw(new OutOfMemoryException())));
    }

    [Fact]
    public void A_document_that_breaks_the_parser_reports_a_syntax_error()
    {
        var thrown = Should.Throw<StrictYamlException>(() => StrictYamlReader.Read($"a: [{Marker}\n", new StrictYamlLimits()));

        thrown.Message.ShouldNotContain(Marker);
    }
}
