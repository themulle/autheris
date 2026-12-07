namespace TrinoSqlEngine.Ast.Generators;

/// <summary>Figures of one emit that the compiler needs after generation and that are not part of the compiled result.</summary>
internal sealed class EmitMeasurements
{
    /// <summary>Characters emitted for unmasked catalog columns of governed projections (see <see cref="Buffer.SqlEmitterContext"/>).</summary>
    public long CatalogProjectionLength { get; set; }
}
