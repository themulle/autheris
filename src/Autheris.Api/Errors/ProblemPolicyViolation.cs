namespace Autheris.Api.Errors;

/// <summary>One entry of the <c>violations</c> problem extension: a refused policy of the caller's own manifest (index, catalog table, code).</summary>
public sealed record ProblemPolicyViolation(int PolicyIndex, string Target, string Code);
