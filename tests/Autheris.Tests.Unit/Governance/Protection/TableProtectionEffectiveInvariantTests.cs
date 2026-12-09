using Autheris.Application.Governance.Protection;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Protection;

/// <summary>
/// A table write may keep a redundant column override its writer does not outrank. These invariants show that keeping or clearing such a
/// row never changes the effective protection, and that raising the table class by a lower-ranked writer never loosens class or mask.
/// </summary>
[Trait("Category", "Security")]
public sealed class TableProtectionEffectiveInvariantTests
{
    private static readonly ProtectionClass[] All = [ProtectionClass.Public, ProtectionClass.Internal, ProtectionClass.Confidential, ProtectionClass.Secret];
    private static readonly string[] Columns = ["email", "ssn"];
    private static readonly ContainerDefaults Container = new(new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, IsValid: true);

    [Fact]
    public void HigherRankedColumnKept_EffectiveNeverBelowTable()
    {
        foreach (var newTable in All)
        {
            foreach (var emailOverride in All)
            {
                var overrides = new Dictionary<string, ObjectProtection> { ["email"] = new(emailOverride, null, "ADMIN") };
                var change = ProtectionWriteValidator.ApplyTableChange(Container.DefaultClass, newTable, null, overrides);
                var table = change.NormalizedTableProtection!;

                // Clearing every candidate and keeping every candidate (a higher-ranked writer owns the row) are both reachable outcomes.
                foreach (var kept in new[] { true, false })
                {
                    var remaining = kept
                        ? overrides
                        : overrides.Where(o => !change.ClearedRedundantColumns.Contains(o.Key)).ToDictionary(o => o.Key, o => o.Value);
                    var effective = EffectiveProtectionResolver.Resolve(Container, table, remaining, Columns);

                    foreach (var column in Columns)
                    {
                        ((int)effective.Columns[column].EffectiveClass).ShouldBeGreaterThanOrEqualTo((int)effective.DeclaredTableClass);
                    }

                    if (change.ClearedRedundantColumns.Contains("email"))
                    {
                        var cleared = EffectiveProtectionResolver.Resolve(Container, table, new Dictionary<string, ObjectProtection>(), Columns);
                        effective.Columns["email"].EffectiveClass.ShouldBe(cleared.Columns["email"].EffectiveClass, "a redundant override that is kept changes nothing");
                        effective.TableClass.ShouldBe(cleared.TableClass);
                    }
                }
            }
        }
    }

    [Fact]
    public void TableRaise_ByLowerRank_NeverLoosensEffectiveClassOrMask()
    {
        foreach (var before in All)
        {
            foreach (var raised in All.Where(c => c >= before))
            {
                foreach (var columnOverride in All)
                {
                    var overrides = new Dictionary<string, ObjectProtection> { ["email"] = new(columnOverride, null, "ADMIN") };
                    var beforeEffective = EffectiveProtectionResolver.Resolve(Container, new ObjectProtection(before, "PII"), overrides, Columns);
                    var change = ProtectionWriteValidator.ApplyTableChange(Container.DefaultClass, raised, "PII", overrides);

                    foreach (var kept in new[] { true, false })
                    {
                        // A kept candidate stays; a cleared candidate is removed. A column that is not redundant is never touched.
                        var remaining = kept
                            ? overrides
                            : overrides.Where(o => !change.ClearedRedundantColumns.Contains(o.Key)).ToDictionary(o => o.Key, o => o.Value);
                        var after = EffectiveProtectionResolver.Resolve(Container, change.NormalizedTableProtection, remaining, Columns);

                        ((int)after.TableClass).ShouldBeGreaterThanOrEqualTo((int)beforeEffective.TableClass);
                        after.TableMaskCategory.ShouldBe("PII");
                        foreach (var column in Columns)
                        {
                            ((int)after.Columns[column].EffectiveClass).ShouldBeGreaterThanOrEqualTo((int)beforeEffective.Columns[column].EffectiveClass);
                            after.Columns[column].EffectiveMaskCategory.ShouldBe("PII");
                        }
                    }
                }
            }
        }
    }
}
