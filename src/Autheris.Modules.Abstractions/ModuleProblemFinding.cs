namespace Autheris.Modules.Abstractions;

/// <summary>
/// One entry of the <c>errors</c> problem extension: a finding in the document the caller submitted. <see cref="Code"/> is a fixed code,
/// <see cref="Path"/> the location in the caller's document (for example <c>metrics[3]</c>), <see cref="Message"/> fixed text per code
/// and <see cref="Name"/> the caller's own name of that element, set only when it passed the module's name pattern. Never carries values,
/// templates or exception text.
/// </summary>
public sealed record ModuleProblemFinding(string Code, string Path, string Message, string? Name = null)
{
    /// <summary>Upper bound of the <c>errors</c> entries a problem body carries.</summary>
    public const int MaxFindings = 100;
}
