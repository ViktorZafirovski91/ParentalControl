using System.Text.RegularExpressions;
using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Tests.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// ADR-0005 R6 architecture test: every <see cref="AuditPattern"/> registered in the running host is wrapped in
/// <c>\A</c> … <c>\z</c>, declares a <c>maxLength</c>, and contains none of <c>.</c>, <c>\S</c>, <c>\w</c>,
/// <c>\d</c>, <c>@</c>, <c>*</c>, <c>+</c>, <c>{n,}</c>, and (S8b review L1) is made only of the allow-listed grammar:
/// literal <c>[A-Za-z0-9_-]</c>, plain groups, <c>{m,n}</c>, and classes of alphanumeric ranges, alphanumerics and
/// <c>_</c>, with <c>-</c> only first or last; no backslash escape but the two anchors. The check here is written
/// independently of the production <see cref="AuditPatternSafety"/> (one whole-expression regex instead of a
/// walker), and deliberately bad patterns, including range and escape bypasses, prove both fail.
/// </summary>
public partial class AuditPatternArchitectureTests(NoDatabaseApiFactory factory) : IClassFixture<NoDatabaseApiFactory>
{
    private static readonly string[] AdrForbidden = [".", @"\S", @"\w", @"\d", "@", "*", "+"];

    /// <summary>The ADR rules, re-implemented in the test. Returns the reasons a pattern fails (empty = passes).</summary>
    private static List<string> AdrViolations(string expression, int maxLength)
    {
        var reasons = new List<string>();
        if (!expression.StartsWith(@"\A", StringComparison.Ordinal))
        {
            reasons.Add("no leading \\A");
        }

        if (!expression.EndsWith(@"\z", StringComparison.Ordinal) || expression.EndsWith(@"\\z", StringComparison.Ordinal))
        {
            reasons.Add("no trailing \\z");
        }

        if (maxLength <= 0)
        {
            reasons.Add("no maxLength");
        }

        if (!AllowListedGrammar().IsMatch(expression))
        {
            reasons.Add("outside the allow-listed grammar");
        }

        reasons.AddRange(AdrForbidden.Where(t => expression.Contains(t, StringComparison.Ordinal)).Select(t => $"contains {t}"));
        if (OpenEndedQuantifier().IsMatch(expression))
        {
            reasons.Add("contains {n,}");
        }

        return reasons;
    }

    private static IEnumerable<(string EventType, string Key, AuditPattern Pattern)> RegisteredPatterns(IServiceProvider services) =>
        services.GetRequiredService<AuditSchemaRegistry>().Schemas
            .SelectMany(s => s.Keys.Select(k => (s.EventType, k.Key, k.Value.Rule)))
            .Where(x => x.Rule is AuditPattern)
            .Select(x => (x.EventType, x.Key, (AuditPattern)x.Rule));

    [Fact]
    public void Every_registered_pattern_is_anchored_length_bounded_and_free_of_permissive_tokens()
    {
        var patterns = RegisteredPatterns(factory.Services).ToList();

        Assert.Equal(2, patterns.Count); // auth.mfa.reset: reason (ticket id) and operatorId
        Assert.All(patterns, p =>
        {
            Assert.Empty(AdrViolations(p.Pattern.Expression, p.Pattern.MaxLength));
            Assert.Empty(AuditPatternSafety.Violations(p.Pattern.Expression, p.Pattern.MaxLength));
        });
    }

    [Theory]
    [InlineData(@"^[A-Z]{2,6}-[0-9]{1,8}$", 15)] // ^…$: '$' accepts a trailing \n
    [InlineData(@"\A[A-Z]{2,6}-[0-9]{1,8}$", 15)]
    [InlineData(@"^[A-Z]{2,6}\z", 6)]
    [InlineData(@"\A[A-Z]{2,6}\\z", 6)] // a literal backslash and z, not the anchor
    [InlineData(@"\A.{1,10}\z", 10)]
    [InlineData(@"\A\S{1,10}\z", 10)]
    [InlineData(@"\A\w{1,10}\z", 10)]
    [InlineData(@"\A\d{1,10}\z", 10)]
    [InlineData(@"\A[a-z@]{1,10}\z", 10)]
    [InlineData(@"\A[a-z]*\z", 10)]
    [InlineData(@"\A[a-z]+\z", 10)]
    [InlineData(@"\A[a-z]{1,}\z", 10)]
    [InlineData(@"\A[a-z]{1,10}\z", 0)] // no maxLength
    [InlineData(@"\A[!-~]{1,64}\z", 64)] // range over all printable ASCII, '@' and '.' included
    [InlineData(@"\A[--z]{1,64}\z", 64)] // range from '-' to 'z': digits, '@', '.', '/', ...
    [InlineData(@"\A[a-z]{1,20}\x40[a-z]{1,20}\z", 41)] // hex escape for '@'
    [InlineData(@"\A[a-z]{1,20}\u002E[a-z]{1,20}\z", 41)] // unicode escape for '.'
    [InlineData(@"\A[a-z]{1,20}\056[a-z]{1,20}\z", 41)] // octal escape for '.'
    [InlineData(@"\A[a-z\x20]{1,20}\z", 20)] // escape inside a class
    [InlineData(@"\A[a-z]{1,20}\A\z", 20)] // an anchor in the middle
    [InlineData(@"\A[a-z-0-9]{1,20}\z", 20)] // '-' in the middle of a class is a range operator in disguise
    [InlineData(@"\A[a-z]{1,20}?\z", 20)] // lazy quantifier
    public void A_deliberately_bad_pattern_fails_the_adr_check_the_production_check_and_construction(string expression, int maxLength)
    {
        Assert.NotEmpty(AdrViolations(expression, maxLength));
        Assert.NotEmpty(AuditPatternSafety.Violations(expression, maxLength));
        Assert.Throws<ArgumentException>(() => AuditValueRule.Pattern(expression, maxLength));
    }

    [Theory]
    [InlineData(@"\A[a-z]{1,5}\z|[a-z ]{1,60}\z", 64)] // alternation escapes the leading anchor
    [InlineData(@"\A[^@]{1,10}\z", 10)] // negated class admits anything but '@'
    [InlineData(@"\A\s{1,10}\z", 10)]
    [InlineData(@"\A\p{L}{1,10}\z", 10)] // non-ASCII letters
    [InlineData(@"\A(?i)[a-z]{1,10}\z", 10)]
    [InlineData(@"\A[a-zé]{1,10}\z", 10)] // non-ASCII range
    [InlineData(@"\A[a-z]{1,10}\z", 65)] // longer than any audit string may be
    public void The_production_check_also_refuses_the_other_escape_hatches(string expression, int maxLength)
    {
        Assert.NotEmpty(AuditPatternSafety.Violations(expression, maxLength));
        Assert.Throws<ArgumentException>(() => AuditValueRule.Pattern(expression, maxLength));
    }

    [Fact]
    public void A_schema_with_a_bad_pattern_cannot_be_built()
    {
        Assert.Throws<ArgumentException>(() => new AuditEventSchema("auth.test.bad", familyIdRequired: true, new Dictionary<string, AuditKey>
        {
            [AuditDataKeys.Reason] = AuditKey.Req(AuditValueRule.Pattern(@"^[A-Za-z .@]{1,60}$", 60)),
        }));
    }

    [GeneratedRegex(@"\{[0-9]*,\}")]
    private static partial Regex OpenEndedQuantifier();

    /// <summary>
    /// <c>\A</c>, then literals, parentheses, <c>{m,n}</c>, or a class (optional leading/trailing <c>-</c> around
    /// alphanumeric ranges, alphanumerics and <c>_</c>), then <c>\z</c>. Nothing else, so no other escape.
    /// </summary>
    [GeneratedRegex(@"\A\\A(?:[A-Za-z0-9_()-]|\{[0-9]{1,4},[0-9]{1,4}\}|\[-?(?:[A-Z]-[A-Z]|[a-z]-[a-z]|[0-9]-[0-9]|[A-Za-z0-9_])+-?\])*\\z\z")]
    private static partial Regex AllowListedGrammar();
}
