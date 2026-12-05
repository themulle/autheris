namespace TrinoSqlEngine.Tests.Security;

using System;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using Xunit;

[Trait("Category", "Security")]
[Trait("Category", "SqlGate")]
public sealed class DatabricksRegexPatternValidatorMutationTests
{
    private static void Accept(string pattern) => DatabricksRegexPatternValidator.ValidatePattern(pattern);

    private static void Reject(string pattern, string messagePart)
    {
        var ex = Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidatePattern(pattern));
        Assert.Contains(messagePart, ex.Message, StringComparison.Ordinal);
    }

    private static FunctionCallExpression Call(string name, params Expression[] args) =>
        new(new SqlQualifiedName(name), args);

    private static LiteralExpression Str(string s) => new(s, LiteralType.String);

    private static readonly ColumnReference Col = new(new SqlQualifiedName("c"));

    // ---- ValidateIfRegexpReplace ----

    [Fact]
    public void ValidateIfRegexpReplace_NullCall_ThrowsArgumentNull() =>
        Assert.Throws<ArgumentNullException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(null!));

    [Fact]
    public void ValidatePattern_NullPattern_ThrowsArgumentNull() =>
        Assert.Throws<ArgumentNullException>(() => DatabricksRegexPatternValidator.ValidatePattern(null!));

    [Fact]
    public void ValidateIfRegexpReplace_OtherFunction_IsIgnoredEvenWithUnsafeArgs() =>
        DatabricksRegexPatternValidator.ValidateIfRegexpReplace(Call("upper", Col, Str("(a+)+")));

    [Theory]
    [InlineData("regexp_replace")]
    [InlineData("REGEXP_REPLACE")]
    [InlineData("Regexp_Replace")]
    public void ValidateIfRegexpReplace_NameIsCaseInsensitive_UnsafePatternRejected(string name)
    {
        var ex = Assert.Throws<SqlSecurityException>(() =>
            DatabricksRegexPatternValidator.ValidateIfRegexpReplace(Call(name, Col, Str("(a+)+"))));
        Assert.Contains("nested quantifiers", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ValidateIfRegexpReplace_QualifiedName_UsesSimpleName() =>
        Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(
            new FunctionCallExpression(new SqlQualifiedName("db", "regexp_replace"), new Expression[] { Col, Str("(a+)+") })));

    [Fact]
    public void ValidateIfRegexpReplace_Star_Rejected()
    {
        var ex = Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(
            new FunctionCallExpression(new SqlQualifiedName("regexp_replace"), new Expression[] { Col, Str("a") }, IsStar: true)));
        Assert.Equal("Databricks regexp_replace requires a string literal pattern.", ex.Message);
    }

    [Fact]
    public void ValidateIfRegexpReplace_NoArguments_Rejected()
    {
        var ex = Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(Call("regexp_replace")));
        Assert.Equal("Databricks regexp_replace requires a string literal pattern.", ex.Message);
    }

    [Fact]
    public void ValidateIfRegexpReplace_OneArgument_Rejected()
    {
        var ex = Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(Call("regexp_replace", Col)));
        Assert.Equal("Databricks regexp_replace requires a string literal pattern.", ex.Message);
    }

    [Fact]
    public void ValidateIfRegexpReplace_TwoArgumentsWithSafePattern_Accepted() =>
        DatabricksRegexPatternValidator.ValidateIfRegexpReplace(Call("regexp_replace", Col, Str("a+")));

    [Fact]
    public void ValidateIfRegexpReplace_TwoArgumentsWithUnsafePattern_Rejected() =>
        Assert.Throws<SqlSecurityException>(() =>
            DatabricksRegexPatternValidator.ValidateIfRegexpReplace(Call("regexp_replace", Col, Str("(a*)*"))));

    [Fact]
    public void ValidateIfRegexpReplace_ColumnPattern_Rejected()
    {
        var ex = Assert.Throws<SqlSecurityException>(() =>
            DatabricksRegexPatternValidator.ValidateIfRegexpReplace(Call("regexp_replace", Col, Col, Str("x"))));
        Assert.Equal("Databricks regexp_replace requires a string literal pattern.", ex.Message);
    }

    [Fact]
    public void ValidateIfRegexpReplace_NonStringLiteralPattern_Rejected()
    {
        var ex = Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(
            Call("regexp_replace", Col, new LiteralExpression(1L, LiteralType.Integer), Str("x"))));
        Assert.Equal("Databricks regexp_replace requires a string literal pattern.", ex.Message);
    }

    [Fact]
    public void ValidateIfRegexpReplace_NullLiteralPattern_Rejected() =>
        Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(
            Call("regexp_replace", Col, new LiteralExpression(null, LiteralType.Null), Str("x"))));

    [Fact]
    public void ValidateIfRegexpReplace_StringLiteralTypeWithNonStringValue_Rejected() =>
        Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(
            Call("regexp_replace", Col, new LiteralExpression(5, LiteralType.String), Str("x"))));

    [Fact]
    public void ValidateIfRegexpReplace_ParenthesizedSafeLiteral_Accepted() =>
        DatabricksRegexPatternValidator.ValidateIfRegexpReplace(
            Call("regexp_replace", Col, new ParenthesizedExpression(new ParenthesizedExpression(Str("a+"))), Str("x")));

    [Fact]
    public void ValidateIfRegexpReplace_ParenthesizedUnsafeLiteral_Rejected() =>
        Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(
            Call("regexp_replace", Col, new ParenthesizedExpression(Str("(a+)+")), Str("x"))));

    [Fact]
    public void ValidateIfRegexpReplace_ParenthesizedColumn_Rejected() =>
        Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidateIfRegexpReplace(
            Call("regexp_replace", Col, new ParenthesizedExpression(Col), Str("x"))));

    // ---- length / null char ----

    [Fact]
    public void ValidatePattern_MaxLength_AcceptedAndOneOverRejected()
    {
        Accept(new string('a', DatabricksRegexPatternValidator.MaxPatternLength));
        Reject(new string('a', DatabricksRegexPatternValidator.MaxPatternLength + 1), "maximum length of 256 characters");
    }

    [Fact]
    public void ValidatePattern_NullCharacter_Rejected()
    {
        Reject("a\0b", "disallowed null character");
        Reject("\0", "disallowed null character");
    }

    // ---- parentheses / groups ----

    [Theory]
    [InlineData(")")]
    [InlineData("a)")]
    [InlineData("(a))")]
    [InlineData("())")]
    public void ValidatePattern_UnmatchedClosingParen_Rejected(string p) => Reject(p, "unmatched closing parenthesis");

    [Theory]
    [InlineData("(")]
    [InlineData("(a")]
    [InlineData("((a)")]
    [InlineData("(?:a")]
    [InlineData("(?i:a")]
    [InlineData("(?")]
    [InlineData("(?<")]
    [InlineData("(?i")]
    [InlineData("(?:")]
    public void ValidatePattern_UnclosedGroup_Rejected(string p) => Reject(p, "unclosed group");

    [Theory]
    [InlineData("()")]
    [InlineData("(a)")]
    [InlineData("(?:a)")]
    [InlineData("(?>a)")]
    [InlineData("(?<name>a)")]
    [InlineData("(?<n1>a)+")]
    [InlineData("(?i)a")]
    [InlineData("(?i:a)")]
    [InlineData("(?i-)a")]
    [InlineData("(?-i)a")]
    [InlineData("(?d)a")]
    [InlineData("(?m)a")]
    [InlineData("(?s)a")]
    [InlineData("(?u)a")]
    [InlineData("(?U)a")]
    [InlineData("(?ims-u:a)+")]
    [InlineData("((a))")]
    [InlineData("(?:a)+")]
    [InlineData("(?:a)?b")]
    public void ValidatePattern_WellFormedGroups_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("(?=a)")]
    [InlineData("(?!a)")]
    [InlineData("(?<=a)")]
    [InlineData("(?<!a)")]
    public void ValidatePattern_Lookarounds_Rejected(string p) => Reject(p, "lookaround");

    [Theory]
    [InlineData("(?<>a)")]
    [InlineData("(?<1a>a)")]
    [InlineData("(?<n")]
    [InlineData("(?<n!>a)")]
    [InlineData("(?<a_b>x)")]
    [InlineData("(?<na-me>x)")]
    public void ValidatePattern_InvalidNamedGroup_Rejected(string p) => Reject(p, "invalid named group");

    [Theory]
    [InlineData("(?x)a")]
    [InlineData("(?a)")]
    [InlineData("(?)")]
    [InlineData("(?-)")]
    [InlineData("(?--i)")]
    [InlineData("(?#c)")]
    [InlineData("(?:)(?i-s-)")]
    [InlineData("(?i-i-)")]
    [InlineData("(?:i)(?ix)")]
    public void ValidatePattern_DisallowedGroupConstruct_Rejected(string p) => Reject(p, "disallowed group construct");

    // ---- quantifier placement ----

    [Theory]
    [InlineData("*")]
    [InlineData("+")]
    [InlineData("?")]
    [InlineData("{2}")]
    [InlineData("*a")]
    [InlineData("a**")]
    [InlineData("a*+*")]
    [InlineData("a{2}{3}")]
    [InlineData("a*??")]
    [InlineData("a+?+")]
    [InlineData("^*")]
    [InlineData("$+")]
    [InlineData("\\b*")]
    [InlineData("\\A?")]
    [InlineData("\\z+")]
    [InlineData("(?i)+")]
    [InlineData("(+)")]
    [InlineData("a|*")]
    [InlineData("(?:*a)")]
    [InlineData("\\Q\\E*")]
    [InlineData("a?{2}")]
    public void ValidatePattern_InvalidOrChainedQuantifier_Rejected(string p) => Reject(p, "invalid or chained quantifier");

    [Theory]
    [InlineData("a*")]
    [InlineData("a+")]
    [InlineData("a?")]
    [InlineData("a*?")]
    [InlineData("a*+")]
    [InlineData("a+?")]
    [InlineData("a++")]
    [InlineData("a??")]
    [InlineData("a{2}?")]
    [InlineData("a{2,}+")]
    [InlineData("a{2,5}")]
    [InlineData("a{2,2}")]
    [InlineData("a{0}")]
    [InlineData("a{0,0}")]
    [InlineData("a{256}")]
    [InlineData("a{0,256}")]
    [InlineData("a{256,256}")]
    [InlineData("a{256,}")]
    [InlineData("a{10}b{3,4}c*")]
    [InlineData("\\d*")]
    [InlineData("\\w+")]
    [InlineData(".*")]
    [InlineData("[ab]+")]
    [InlineData("\\.+")]
    [InlineData("^a*$")]
    public void ValidatePattern_ValidQuantifiers_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("a{257}")]
    [InlineData("a{300}")]
    [InlineData("a{2570}")]
    [InlineData("a{1,257}")]
    [InlineData("a{257,300}")]
    [InlineData("a{999999999999}")]
    public void ValidatePattern_RepetitionBoundTooLarge_Rejected(string p) => Reject(p, "exceeds maximum of 256");

    [Theory]
    [InlineData("a{2")]
    [InlineData("a{2,")]
    public void ValidatePattern_UnclosedRepetition_Rejected(string p) => Reject(p, "unclosed repetition quantifier");

    [Theory]
    [InlineData("a{")]
    [InlineData("a{}")]
    [InlineData("a{,5}")]
    [InlineData("a{x}")]
    [InlineData("a{2x}")]
    [InlineData("a{2;3}")]
    [InlineData("a{2,x}")]
    [InlineData("a{2,5")]
    [InlineData("a{2,5x}")]
    [InlineData("a{5,2}")]
    [InlineData("a{256,255}")]
    public void ValidatePattern_InvalidRepetition_Rejected(string p) => Reject(p, "invalid repetition quantifier");

    // ---- nested / ambiguous repeats ----

    [Theory]
    [InlineData("(a+)+")]
    [InlineData("(a*)*")]
    [InlineData("(a+)*")]
    [InlineData("(a+){2}")]
    [InlineData("(a+){1,2}")]
    [InlineData("(a+){1,}")]
    [InlineData("(a{2})+")]
    [InlineData("((a+))+")]
    [InlineData("(?:a+)+")]
    [InlineData("(b(a+))+")]
    [InlineData("(\\d+)*")]
    [InlineData("(a?)+")]
    [InlineData("(a?b)+")]
    [InlineData("(ab?)+")]
    [InlineData("(a*b?)+")]
    public void ValidatePattern_NestedQuantifiers_Rejected(string p) => Reject(p, "nested quantifiers");

    [Theory]
    [InlineData("(a+)")]
    [InlineData("(a+)?")]
    [InlineData("(a+){1}")]
    [InlineData("(a+){0}")]
    [InlineData("(a+){0,1}")]
    [InlineData("(a)+")]
    [InlineData("(ab)*")]
    [InlineData("(a)*(b)+")]
    [InlineData("a+b+")]
    public void ValidatePattern_QuantifierOnGroupWithinBounds_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("(a|)+")]
    [InlineData("(|a)+")]
    [InlineData("(a||b)+")]
    [InlineData("()+")]
    [InlineData("(()a)+")]
    [InlineData("(a|b|)*")]
    public void ValidatePattern_NullableRepeatedGroup_Rejected(string p) => Reject(p, "nullable group");

    [Theory]
    [InlineData("(a|b)+")]
    [InlineData("(a?)")]
    [InlineData("(a?)?")]
    [InlineData("(a|)")]
    [InlineData("(a|)?")]
    public void ValidatePattern_NonNullableOrUnrepeatedGroup_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("(a|a)+")]
    [InlineData("(a|a)*")]
    [InlineData("(a|a){2}")]
    [InlineData("(ab|ac)+")]
    [InlineData("(a|b|a)+")]
    [InlineData("((a|a))+")]
    [InlineData("(a|.)+")]
    [InlineData("(.|a)+")]
    [InlineData("(.|.)+")]
    [InlineData("([ab]|[cd])+")]
    [InlineData("([ab]|c)+")]
    [InlineData("(\\d|a)+")]
    [InlineData("(\\x41|a)+")]
    [InlineData("(\\x41|\\x42)+")]
    [InlineData("(\\u0041|a)+")]
    [InlineData("(\\p{L}|\\p{N})+")]
    [InlineData("(?i)(a|A)+")]
    [InlineData("(?i)(A|a)+")]
    [InlineData("(?i)(?:a|A)+")]
    [InlineData("(?i)(?<n>a|A)+")]
    [InlineData("(?i:a|A)+")]
    [InlineData("(\\.|\\.)+")]
    [InlineData("(\\t|\\t)+")]
    [InlineData("(\\n|\\n)+")]
    [InlineData("(\\r|\\r)+")]
    [InlineData("(\\f|\\f)+")]
    [InlineData("(\\a|\\a)+")]
    [InlineData("(\\e|\\e)+")]
    [InlineData("(\\Qa\\E|a)+")]
    [InlineData("((a)|(a))+")]
    [InlineData("((a|b)|c)+")]
    [InlineData("((a|b)c|d)+")]
    [InlineData("(.|a|.)+")]
    public void ValidatePattern_AmbiguousAlternationRepeated_Rejected(string p) => Reject(p, "ambiguous alternation");

    [Theory]
    [InlineData("(a|b)+")]
    [InlineData("(a|b|c)*")]
    [InlineData("(ab|cd)+")]
    [InlineData("(a|A)+")]
    [InlineData("(?i)(a|b)+")]
    [InlineData("(?i)(1|2)+")]
    [InlineData("(?i)(a|b|c)+")]
    [InlineData("(?i)(?-i)(a|A)+")]
    [InlineData("(?-i)(a|A)+")]
    [InlineData("(?s)(a|A)+")]
    [InlineData("(?-i:a|A)+")]
    [InlineData("((?i)a)(b|B)+")]
    [InlineData("(?i)((?-i)a)(b|c)+")]
    [InlineData("((a)|(b))+")]
    [InlineData("(\\t|t)+")]
    [InlineData("(\\n|n)+")]
    [InlineData("(\\n|\\r)+")]
    [InlineData("(\\t|\\n)+")]
    [InlineData("(\\f|\\r)+")]
    [InlineData("(\\a|\\e)+")]
    [InlineData("(\\.|a)+")]
    [InlineData("(\\Qa\\E|b)+")]
    [InlineData("(a[bc]|d)+")]
    [InlineData("(a.|b)+")]
    [InlineData("(a|b)")]
    [InlineData("(a|a)")]
    [InlineData("(a|a)?")]
    [InlineData("(a|a){1}")]
    [InlineData("(a|a){0,1}")]
    [InlineData("a|a")]
    [InlineData("(.|.)")]
    [InlineData("(.)+")]
    [InlineData("([ab])+")]
    [InlineData("(\\d)+")]
    [InlineData("(a|b)+(c|d)+")]
    public void ValidatePattern_DistinctOrUnrepeatedAlternation_Accepted(string p) => Accept(p);

    // ---- escapes ----

    [Theory]
    [InlineData("a\\")]
    [InlineData("\\")]
    [InlineData("(a\\")]
    public void ValidatePattern_TrailingBackslash_Rejected(string p) => Reject(p, "trailing backslash");

    [Theory]
    [InlineData("\\1")]
    [InlineData("\\5")]
    [InlineData("\\9")]
    [InlineData("(a)\\1")]
    [InlineData("\\k<n>")]
    [InlineData("\\k")]
    [InlineData("[\\1]")]
    [InlineData("[\\9]")]
    [InlineData("[a\\k]")]
    [InlineData("[^\\2]")]
    public void ValidatePattern_Backreferences_Rejected(string p) => Reject(p, "backreferences");

    [Theory]
    [InlineData("\\d")]
    [InlineData("\\D")]
    [InlineData("\\s")]
    [InlineData("\\S")]
    [InlineData("\\w")]
    [InlineData("\\W")]
    [InlineData("\\h")]
    [InlineData("\\H")]
    [InlineData("\\v")]
    [InlineData("\\V")]
    [InlineData("\\R")]
    [InlineData("\\X")]
    [InlineData("\\t")]
    [InlineData("\\n")]
    [InlineData("\\r")]
    [InlineData("\\f")]
    [InlineData("\\a")]
    [InlineData("\\e")]
    [InlineData("\\b")]
    [InlineData("\\B")]
    [InlineData("\\A")]
    [InlineData("\\Z")]
    [InlineData("\\z")]
    [InlineData("\\G")]
    [InlineData("\\.")]
    [InlineData("\\(")]
    [InlineData("\\\\")]
    [InlineData("\\-")]
    [InlineData("\\/")]
    public void ValidatePattern_KnownEscapes_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("\\d*")]
    [InlineData("\\t+")]
    [InlineData("\\n?")]
    [InlineData("\\r{2}")]
    [InlineData("\\.{1,3}")]
    [InlineData("\\p{L}+")]
    [InlineData("\\P{L}*")]
    [InlineData("\\N{DIGIT ONE}+")]
    [InlineData("\\x41+")]
    [InlineData("\\x{41}+")]
    [InlineData("\\u0041+")]
    [InlineData("\\cA+")]
    [InlineData("\\012+")]
    [InlineData("\\Qab\\E+")]
    [InlineData("\\Qab+")]
    public void ValidatePattern_ConsumingEscapesAreQuantifiable(string p) => Accept(p);

    [Theory]
    [InlineData("\\y")]
    [InlineData("\\E")]
    [InlineData("\\C")]
    [InlineData("\\i")]
    [InlineData("\\Y")]
    [InlineData("\\g")]
    [InlineData("\\o")]
    [InlineData("\\q")]
    public void ValidatePattern_UnsupportedLetterEscape_Rejected(string p) => Reject(p, "disallowed or unsupported escape");

    [Theory]
    [InlineData("\\p")]
    [InlineData("\\pL")]
    [InlineData("\\P")]
    [InlineData("\\N")]
    [InlineData("\\p(")]
    public void ValidatePattern_InvalidPropertyEscape_Rejected(string p) => Reject(p, "invalid character property escape");

    [Theory]
    [InlineData("\\p{")]
    [InlineData("\\p{}")]
    [InlineData("\\p{L")]
    [InlineData("\\P{}")]
    [InlineData("\\N{")]
    public void ValidatePattern_UnclosedPropertyEscape_Rejected(string p) => Reject(p, "unclosed character property escape");

    [Theory]
    [InlineData("\\p{L}")]
    [InlineData("\\p{Lu}")]
    [InlineData("\\p{IsLatin}a")]
    [InlineData("\\p{L}\\p{N}")]
    [InlineData("\\p{L}b+")]
    [InlineData("\\p{L}(a)+")]
    [InlineData("a\\p{L}")]
    public void ValidatePattern_PropertyEscapes_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("\\x{41}")]
    [InlineData("\\x{1F600}")]
    [InlineData("\\x{abcdef}")]
    [InlineData("\\x41")]
    [InlineData("\\xaF")]
    [InlineData("\\x00")]
    [InlineData("\\x99")]
    [InlineData("\\xfA")]
    [InlineData("\\x41b")]
    [InlineData("\\x{4}\\x{5}")]
    public void ValidatePattern_HexEscapes_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("\\x")]
    [InlineData("\\x4")]
    [InlineData("\\x4g")]
    [InlineData("\\xg4")]
    [InlineData("\\xGG")]
    [InlineData("\\x{")]
    [InlineData("\\x{}")]
    [InlineData("\\x{41")]
    [InlineData("\\x{41g}")]
    [InlineData("\\x{g}")]
    [InlineData("\\x{41 }")]
    public void ValidatePattern_InvalidHexEscapes_Rejected(string p) => Reject(p, "invalid hex escape");

    [Theory]
    [InlineData("\\u0041")]
    [InlineData("\\uabcd")]
    [InlineData("\\uABCD")]
    [InlineData("\\u0000")]
    [InlineData("\\u9999")]
    [InlineData("\\u0041b")]
    [InlineData("\\u00fF+")]
    public void ValidatePattern_UnicodeEscapes_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("\\u")]
    [InlineData("\\u0")]
    [InlineData("\\u004")]
    [InlineData("\\ug041")]
    [InlineData("\\u0g41")]
    [InlineData("\\u00g1")]
    [InlineData("\\u004g")]
    public void ValidatePattern_InvalidUnicodeEscapes_Rejected(string p) => Reject(p, "invalid Unicode escape");

    [Fact]
    public void ValidatePattern_ControlEscape_AcceptedWithOperandRejectedWithout()
    {
        Accept("\\cA");
        Accept("\\c@+");
        Reject("\\c", "invalid control character escape");
        Reject("a\\c", "invalid control character escape");
    }

    [Theory]
    [InlineData("\\00")]
    [InlineData("\\07")]
    [InlineData("\\012")]
    [InlineData("\\0377")]
    [InlineData("\\0777")]
    [InlineData("\\07777")]
    [InlineData("\\0128")]
    public void ValidatePattern_OctalEscapes_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("\\0")]
    [InlineData("\\08")]
    [InlineData("\\09")]
    [InlineData("\\0a")]
    [InlineData("a\\0")]
    public void ValidatePattern_InvalidOctalEscapes_Rejected(string p) => Reject(p, "invalid octal escape");

    [Fact]
    public void ValidatePattern_OctalEscapeConsumesAtMostThreeDigits()
    {
        // "\0777" is one octal escape plus a literal '7'; the literal can then be quantified normally.
        Accept("\\0777*");
        // A fourth digit that would be an invalid chained quantifier target proves the escape stops after three.
        Reject("\\0777**", "invalid or chained quantifier");
    }

    [Theory]
    [InlineData("\\Q")]
    [InlineData("\\Qab")]
    [InlineData("\\Qab\\E")]
    [InlineData("\\Q\\E")]
    [InlineData("\\Q\\Ea")]
    [InlineData("\\Q*+?\\E")]
    [InlineData("\\Q(\\E")]
    [InlineData("\\Q)\\E")]
    [InlineData("\\Q[\\E")]
    [InlineData("\\Q(a+)+\\E")]
    [InlineData("\\Qab\\E+")]
    [InlineData("\\Qab\\Ec+")]
    [InlineData("a\\Qb\\Ec")]
    public void ValidatePattern_QuotedLiteral_Accepted(string p) => Accept(p);

    [Fact]
    public void ValidatePattern_QuotedLiteral_EmptyIsZeroWidthAndContentIsConsuming()
    {
        Reject("\\Q\\E+", "invalid or chained quantifier");
        Accept("\\Qa\\E+");
    }

    // ---- character classes ----

    [Theory]
    [InlineData("[abc]")]
    [InlineData("[a-z]+")]
    [InlineData("[^abc]")]
    [InlineData("[^^]")]
    [InlineData("[]a]")]
    [InlineData("[^]a]+")]
    [InlineData("[[a]b]")]
    [InlineData("[a[b[c]]]")]
    [InlineData("[a-z&&[^b]]")]
    [InlineData("[\\]]")]
    [InlineData("[\\\\]")]
    [InlineData("[\\d\\s]")]
    [InlineData("[(]")]
    [InlineData("[)]")]
    [InlineData("[*+?{]")]
    [InlineData("[|]")]
    [InlineData("[\\Qa]b\\E]")]
    [InlineData("[a]b[c]")]
    [InlineData("x[a][b]y")]
    [InlineData("[ab]*")]
    [InlineData("([ab])+")]
    [InlineData("([ab]c)+")]
    [InlineData("[^a]+")]
    [InlineData("[a^]")]
    public void ValidatePattern_CharacterClasses_Accepted(string p) => Accept(p);

    [Theory]
    [InlineData("[")]
    [InlineData("a[")]
    [InlineData("[a")]
    [InlineData("[]")]
    [InlineData("[^]")]
    [InlineData("[[a]")]
    [InlineData("[a-z")]
    [InlineData("[a[b]")]
    [InlineData("[\\]")]
    public void ValidatePattern_UnclosedCharacterClass_Rejected(string p)
    {
        // "[\]" is an escaped bracket and therefore unclosed; all rows here must fail closed.
        Assert.Throws<SqlSecurityException>(() => DatabricksRegexPatternValidator.ValidatePattern(p));
    }

    [Theory]
    [InlineData("[a\\")]
    [InlineData("[\\")]
    public void ValidatePattern_ClassTrailingEscape_Rejected(string p) => Reject(p, "unclosed character class escape");

    [Theory]
    [InlineData("[\\Qab")]
    [InlineData("[a\\Qb]")]
    public void ValidatePattern_ClassUnterminatedQuote_Rejected(string p) => Reject(p, "unclosed character class");

    [Fact]
    public void ValidatePattern_ClassMessagesAreSpecific()
    {
        Reject("[a", "contains an unclosed character class.");
        Reject("[]", "contains an unclosed character class.");
        Reject("[[a]", "contains an unclosed character class.");
    }

    [Fact]
    public void ValidatePattern_ClassAfterAtomInGroup_DoesNotMakeBranchNullable()
    {
        Accept("([ab])+");
        Accept("(x[ab])+");
        Reject("([ab]|[cd])+", "ambiguous alternation");
    }

    // ---- misc anchors / wildcard ----

    [Theory]
    [InlineData("^")]
    [InlineData("$")]
    [InlineData("^a$")]
    [InlineData("(^a|b$)+")]
    [InlineData(".")]
    [InlineData("(.)")]
    [InlineData("(.)+")]
    [InlineData("a.b")]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("a|b")]
    [InlineData("|")]
    [InlineData("a|")]
    [InlineData("|a")]
    [InlineData("}")]
    [InlineData("]")]
    public void ValidatePattern_MiscValidPatterns_Accepted(string p) => Accept(p);

    [Fact]
    public void ValidatePattern_WildcardInsideGroupIsConsumingNotNullable()
    {
        Accept("(.)+");
        Accept("(.a)+");
        Accept("(a.)+");
        Reject("(.|.)+", "ambiguous alternation");
        Reject("(.|)+", "nullable group");
    }

    [Fact]
    public void ValidatePattern_QuantifiedGroupInsideGroup_PropagatesFlags()
    {
        Reject("((a+))+", "nested quantifiers");
        Reject("((a|))+", "nullable group");
        Reject("((a|a))+", "ambiguous alternation");
        Accept("((a))+");
        Accept("((a|b))+");
    }

    [Fact]
    public void ValidatePattern_AlternationFirstCharsTrackedPerGroup()
    {
        Accept("(a|b)(a|b)");
        Accept("(a|b)+(a|b)+");
        Accept("(ab|cd|ef)+");
        Reject("(ab|cd|ce)+", "ambiguous alternation");
    }
}
