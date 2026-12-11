using System.Reflection;
using System.Text.RegularExpressions;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Vocabulary;

/// <summary>
/// The persisted vocabulary is an explicit, exact mapping: every member has one UPPER_SNAKE spelling, and any stored text outside the
/// table (unknown, differently cased, numeric, the old enum name) fails closed without echoing the stored value.
/// </summary>
[Trait("Category", "Security")]
public sealed class StoredVocabularyTests
{
    private static readonly Regex UpperSnake = new("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$", RegexOptions.Compiled);

    /// <summary>Ledger vocabularies keep the representation that is hashed and signed in the grant ledger.</summary>
    private static readonly HashSet<string> LedgerFields = new(StringComparer.Ordinal)
    {
        nameof(PersistedVocabularies.GrantLedgerGranteeType),
        nameof(PersistedVocabularies.GrantLedgerEffect)
    };

    public static TheoryData<string> VocabularyNames()
    {
        var data = new TheoryData<string>();
        foreach (var field in VocabularyFields())
        {
            data.Add(field.Name);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(VocabularyNames))]
    public void EveryVocabulary_CoversEveryMemberWithUpperSnake(string name)
    {
        var field = VocabularyFields().Single(f => f.Name == name);
        var vocabulary = field.GetValue(null)!;
        var enumType = field.FieldType.GetGenericArguments()[0];
        var members = ((System.Collections.IEnumerable)field.FieldType.GetProperty("Members")!.GetValue(vocabulary)!).Cast<object>().ToList();
        var stored = (IReadOnlyList<string>)field.FieldType.GetProperty("StoredValues")!.GetValue(vocabulary)!;

        var defined = Enum.GetValues(enumType).Cast<object>().Where(v => Convert.ToInt64(v, System.Globalization.CultureInfo.InvariantCulture) >= 0).ToList();
        members.OrderBy(m => m.ToString(), StringComparer.Ordinal).ShouldBe(defined.OrderBy(m => m.ToString(), StringComparer.Ordinal), $"{name} must map every defined member");
        stored.Distinct(StringComparer.Ordinal).Count().ShouldBe(stored.Count, $"{name} must not reuse a stored value");
        if (!LedgerFields.Contains(name))
        {
            stored.ShouldAllBe(s => UpperSnake.IsMatch(s), $"{name} must store UPPER_SNAKE");
        }
    }

    [Theory]
    [InlineData("Allow")]
    [InlineData("allow")]
    [InlineData("ALLOW ")]
    [InlineData("0")]
    [InlineData("1")]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("GRANT")]
    public void FromStored_UnknownOrMiscasedOrNumeric_FailsClosed(string? stored)
    {
        PersistedVocabularies.ConsentEffect.TryFromStored(stored, out _).ShouldBeFalse();
        var ex = Should.Throw<StoredValueIntegrityException>(() => PersistedVocabularies.ConsentEffect.FromStored(stored));
        ex.ErrorCode.ShouldBe(StoredValueIntegrityException.Code);
        ex.Column.ShouldBe("CONSENTS.effect");
    }

    [Theory]
    [InlineData("UNKNOWN_LEGACY")]
    [InlineData("MANIFEST")]
    [InlineData("0")]
    public void GrantSource_UnknownValue_FailsClosedOnRead(string stored)
    {
        var ex = Should.Throw<StoredValueIntegrityException>(() => ConsentWorkflowSql.RequireGrantSource(stored, "grant_source"));
        ex.ErrorCode.ShouldBe(StoredValueIntegrityException.Code);
        ex.Message.ShouldNotContain(stored);
    }

    [Theory]
    [InlineData("2")]
    [InlineData("Full")]
    [InlineData("full")]
    public void TableWriteMode_NumericOrEnumName_NeverReadsAsFull(string stored) =>
        Should.Throw<StoredValueIntegrityException>(() => PersistedVocabularies.TableWriteMode.FromStored(stored));

    [Fact]
    public void FromStored_ExceptionNeverEchoesValue()
    {
        const string secret = "S-1-5-21-LEAK";
        var ex = Should.Throw<StoredValueIntegrityException>(() => PersistedVocabularies.GranteeType.FromStored(secret));
        ex.Message.ShouldNotContain(secret);
        ex.ToString().ShouldNotContain(secret);
        ex.InnerException.ShouldBeNull();
    }

    [Fact]
    public void RoundTrip_IsExact()
    {
        PersistedVocabularies.GranteeType.ToStored(GranteeType.ServicePrincipal).ShouldBe("SERVICE_PRINCIPAL");
        PersistedVocabularies.GranteeType.FromStored("SERVICE_PRINCIPAL").ShouldBe(GranteeType.ServicePrincipal);
        PersistedVocabularies.TableWriteMode.FromStored("READ_ONLY").ShouldBe(TableWriteMode.ReadOnly);
        PersistedVocabularies.RelationCardinality.ToStored(RelationCardinality.ManyToOne).ShouldBe("MANY_TO_ONE");
    }

    [Fact]
    public void ToStored_UndefinedMember_Throws() =>
        Should.Throw<ArgumentOutOfRangeException>(() => PersistedVocabularies.ConsentEffect.ToStored((ConsentEffect)99));

    [Fact]
    public void LedgerForm_IsTheHashedEnumName()
    {
        // The grant writer hashes the enum name; revocation and expiry records must hash the same text for the same consent.
        foreach (var type in Enum.GetValues<GranteeType>())
        {
            PersistedVocabularies.GrantLedgerGranteeType.ToStored(type).ShouldBe(type.ToString());
        }

        foreach (var effect in Enum.GetValues<ConsentEffect>())
        {
            PersistedVocabularies.GrantLedgerEffect.ToStored(effect).ShouldBe(effect.ToString());
        }
    }

    internal static IEnumerable<FieldInfo> VocabularyFields() =>
        typeof(PersistedVocabularies).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.FieldType.IsGenericType && f.FieldType.GetGenericTypeDefinition() == typeof(StoredVocabulary<>));
}
