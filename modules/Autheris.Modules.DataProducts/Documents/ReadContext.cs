namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Yaml;

/// <summary>State of one document read: options, the declared version and the findings collected so far.</summary>
internal sealed class ReadContext
{
    private readonly HashSet<DocumentFindingCode> _onceCodes = [];
    private readonly HashSet<(DocumentFindingCode, string)> _seen = [];
    private readonly HashSet<string> _informational;
    private readonly string[] _informationalPrefixes;

    public ReadContext(DocumentReadOptions options)
    {
        _informational = new HashSet<string>(options.InformationalCustomProperties, StringComparer.Ordinal);
        _informationalPrefixes = [.. options.InformationalCustomProperties.Where(k => k.Length > 1 && k.EndsWith('*')).Select(k => k[..^1])];
        MaxTables = options.MaxTables;
    }

    /// <summary>True when the document declares the newest version of its standard, so fields added by that version are allowed.</summary>
    public bool IsLatest { get; set; }

    /// <summary>True when the <c>id</c> of a custom property exists only in the newest version of the standard (ODPS).</summary>
    public bool CustomPropertyIdSinceLatest { get; init; }

    public int MaxTables { get; }

    public List<DocumentFinding> Findings { get; } = [];

    public bool IsInformationalKey(string key) => _informational.Contains(key)
        || Array.Exists(_informationalPrefixes, p => key.Length > p.Length && key.StartsWith(p, StringComparison.Ordinal));

    /// <summary>Records a finding once per code and path.</summary>
    public void Note(DocumentFindingCode code, string path)
    {
        if (_seen.Add((code, path)))
        {
            Findings.Add(new DocumentFinding(code, path));
        }
    }

    /// <summary>Records a finding once per document for its code.</summary>
    public void NoteOnce(DocumentFindingCode code, string path)
    {
        if (_onceCodes.Add(code))
        {
            Findings.Add(new DocumentFinding(code, path));
        }
    }

    public static DocumentRejectedException Reject(DocumentRejection code, string path, YamlNode? at = null, IReadOnlyList<string>? allowed = null) =>
        new(code, path, null, at?.Line ?? 0, at?.Column ?? 0) { AllowedValues = allowed ?? [] };
}
