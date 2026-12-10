using System.Data;
using System.Data.Common;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

public sealed class ConsentApiMigrationStep0014Tests
{
    [Trait("Category", "Security")]
    [Fact]
    public void Consents_GrantSource_DefaultsTo_ConsentRequest_NeverDeclarative()
    {
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var sql = GovernanceBaseStep.ReadSql(engine);
            sql.ShouldContain("grant_source");
            sql.ShouldContain("'CONSENT_REQUEST'");
            sql.ShouldNotContain("DEFAULT 'DECLARATIVE'", Case.Insensitive);
            sql.ShouldNotContain("DEFAULT N'DECLARATIVE'", Case.Insensitive);
        }

        new Consent().GrantSource.ShouldBe(ConsentGrantSource.ConsentRequest);
        ConsentGrantSource.ConsentRequest.ToSqlString().ShouldBe("CONSENT_REQUEST");
        ConsentGrantSource.Declarative.ToSqlString().ShouldBe("DECLARATIVE");
        ConsentWorkflowSqlMapping.ParseGrantSourceOrDefault(null).ShouldBe(ConsentGrantSource.ConsentRequest);
        ConsentWorkflowSqlMapping.ParseGrantSourceOrDefault("UNKNOWN_SOURCE").ShouldBe(ConsentGrantSource.ConsentRequest);
    }

    [Fact]
    public void ConsentRequest_And_Consent_NewColumns_RoundTrip()
    {
        var extSysId = Guid.NewGuid();
        var profileId = Guid.NewGuid();
        var profileAssignId = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 11, 14, 12, 0, 0, TimeSpan.Zero);
        var reqValidFrom = now.AddMinutes(-5);
        var updatedAt = now.AddMinutes(5);
        var expiryNoticeStage = 2L;

        var reqId = Guid.NewGuid();
        var tableId = Guid.NewGuid();
        using var reqReader = new SingleRowReader([
            reqId.ToString(),
            tableId.ToString(),
            "S-1-5-21-500",
            "USER",
            "S-1-5-21-500",
            "Need analytics",
            "PENDING_EXTERNAL_APPROVAL",
            now.AddMinutes(-10),
            now.AddDays(30),
            "sales",
            "dbo",
            "orders",
            "tenant-rt",
            "[\"S-1-5-21-500\"]",
            "{}",
            null,
            3,
            "EXTERNAL",
            extSysId.ToString(),
            "EXT-REF-99",
            reqValidFrom,
            updatedAt,
            "PROFILE_ASSIGNMENT",
            profileId.ToString()
        ]);
        reqReader.Read().ShouldBeTrue();
        var hydratedReq = ConsentSqlCore.ReadFullConsentRequestRow(reqReader);
        hydratedReq.Version.ShouldBe(3);
        hydratedReq.WorkflowMode.ShouldBe(ConsentWorkflowMode.External);
        hydratedReq.ExternalSystemId.ShouldBe(extSysId);
        hydratedReq.ExternalReference.ShouldBe("EXT-REF-99");
        hydratedReq.RequestedValidFrom.ShouldBe(reqValidFrom);
        hydratedReq.UpdatedAt.ShouldBe(updatedAt);
        hydratedReq.RequestKind.ShouldBe(ConsentRequestKind.ProfileAssignment);
        hydratedReq.ProfileId.ShouldBe(profileId);

        var consentId = Guid.NewGuid();
        using var subjectReader = new SingleRowReader([
            consentId.ToString(),
            tableId.ToString(),
            reqId.ToString(),
            "ALLOW",
            "USER",
            "S-1-5-21-500",
            now.AddHours(-1),
            now.AddDays(10),
            0,
            "sales",
            "dbo",
            "orders",
            "tenant-rt",
            "DECLARATIVE",
            42L,
            profileAssignId.ToString(),
            expiryNoticeStage
        ]);

        var list = new List<Consent>();
        ConsentSqlCore.ReadAllSubjectConsentRows(
            subjectReader,
            now,
            new HashSet<Sid>([new Sid("S-1-5-21-500")]),
            new HashSet<Guid>(),
            list);

        var hydratedConsent = list.ShouldHaveSingleItem();
        hydratedConsent.GrantSource.ShouldBe(ConsentGrantSource.Declarative);
        hydratedConsent.GrantRecordSeq.ShouldBe(42L);
        hydratedConsent.ProfileAssignmentId.ShouldBe(profileAssignId);
        hydratedConsent.ExpiryNoticeStage.ShouldBe(2);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new DirectoryNotFoundException("Repository root not found.");
    }

    private sealed class SingleRowReader(object?[] values) : DbDataReader
    {
        private bool _read;
        public override bool Read() => !_read && (_read = true);
        public override int FieldCount => values.Length;
        public override bool IsDBNull(int ordinal) => values[ordinal] is null or DBNull;
        public override object GetValue(int ordinal) => values[ordinal] ?? DBNull.Value;
        public override string GetString(int ordinal) => (string)values[ordinal]!;
        public override int GetInt32(int ordinal) => Convert.ToInt32(values[ordinal]);
        public override long GetInt64(int ordinal) => Convert.ToInt64(values[ordinal]);
        public override bool HasRows => true;
        public override bool IsClosed => false;
        public override int RecordsAffected => 0;
        public override int Depth => 0;
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => throw new NotSupportedException();
        public override bool GetBoolean(int ordinal) => Convert.ToBoolean(values[ordinal]);
        public override byte GetByte(int ordinal) => Convert.ToByte(values[ordinal]);
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override char GetChar(int ordinal) => throw new NotSupportedException();
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override string GetDataTypeName(int ordinal) => GetFieldType(ordinal).Name;
        public override DateTime GetDateTime(int ordinal) => Convert.ToDateTime(values[ordinal]);
        public override decimal GetDecimal(int ordinal) => Convert.ToDecimal(values[ordinal]);
        public override double GetDouble(int ordinal) => Convert.ToDouble(values[ordinal]);
        public override Type GetFieldType(int ordinal) => values[ordinal]?.GetType() ?? typeof(object);
        public override float GetFloat(int ordinal) => Convert.ToSingle(values[ordinal]);
        public override Guid GetGuid(int ordinal) => values[ordinal] is Guid g ? g : Guid.Parse((string)values[ordinal]!);
        public override short GetInt16(int ordinal) => Convert.ToInt16(values[ordinal]);
        public override string GetName(int ordinal) => $"col{ordinal}";
        public override int GetOrdinal(string name) => throw new NotSupportedException();
        public override int GetValues(object[] dst) { values.CopyTo(dst, 0); return values.Length; }
        public override bool NextResult() => false;
        public override System.Collections.IEnumerator GetEnumerator() => values.GetEnumerator();
    }
}
