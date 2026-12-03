using System.Text.RegularExpressions;

namespace FamilySafety.Api.Modules.Audit;

/// <summary>
/// A rule for the value of one <see cref="AuditEntry.Data"/> key of one event type (ADR-0005 decision 4, L2). The
/// three kinds are closed sets (<see cref="OneOf(string[])"/>), integer ranges (<see cref="IntRange"/>) and
/// anchored, length-bounded patterns (<see cref="Pattern"/>). A <c>null</c> value never satisfies a rule.
/// </summary>
public abstract class AuditValueRule
{
    private protected AuditValueRule()
    {
    }

    /// <summary>True when <paramref name="value"/> satisfies the rule. Never throws.</summary>
    public abstract bool Accepts(object? value);

    public static AuditOneOf OneOf(params string[] values) => new(values);

    public static AuditOneOf OneOf(IEnumerable<string> values) => new(values);

    public static AuditIntRange IntRange(long min, long max) => new(min, max);

    /// <summary>See <see cref="AuditPattern"/> for the R6 rules the expression must follow.</summary>
    public static AuditPattern Pattern(string expression, int maxLength) => new(expression, maxLength);
}

/// <summary>The value is one of a closed set of code strings (ordinal comparison).</summary>
public sealed class AuditOneOf : AuditValueRule
{
    internal AuditOneOf(IEnumerable<string> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        Values = new HashSet<string>(values, StringComparer.Ordinal);
        if (Values.Count == 0)
        {
            throw new ArgumentException("A OneOf audit rule needs at least one value.", nameof(values));
        }
    }

    public IReadOnlySet<string> Values { get; }

    public override bool Accepts(object? value) => value is string s && Values.Contains(s);
}

/// <summary>The value is an <see cref="int"/> or <see cref="long"/> in [<see cref="Min"/>, <see cref="Max"/>].</summary>
public sealed class AuditIntRange : AuditValueRule
{
    internal AuditIntRange(long min, long max)
    {
        if (min > max)
        {
            throw new ArgumentException("An IntRange audit rule needs min <= max.", nameof(min));
        }

        Min = min;
        Max = max;
    }

    public long Min { get; }

    public long Max { get; }

    public override bool Accepts(object? value) => value switch
    {
        int i => i >= Min && i <= Max,
        long l => l >= Min && l <= Max,
        _ => false,
    };
}

/// <summary>
/// The value is a string of at most <see cref="MaxLength"/> characters that matches <see cref="Expression"/>
/// (ADR-0005 R6). The length is checked before the regex runs. The regex is culture-invariant with a 100 ms match
/// timeout, and a timeout counts as a rejection. The expression itself must pass
/// <see cref="AuditPatternSafety.Violations"/> (an allow-listed grammar: <c>\A</c> … <c>\z</c> anchors, literal
/// <c>[A-Za-z0-9_-]</c>, alphanumeric class ranges, plain groups, bounded <c>{m,n}</c> quantifiers only); the
/// constructor refuses one that does not.
/// </summary>
public sealed class AuditPattern : AuditValueRule
{
    public static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(100);

    private readonly Regex _regex;

    internal AuditPattern(string expression, int maxLength)
    {
        ArgumentNullException.ThrowIfNull(expression);
        var violations = AuditPatternSafety.Violations(expression, maxLength);
        if (violations.Count > 0)
        {
            // The expression is a compile-time constant of the registering module, not data: safe to name.
            throw new ArgumentException(
                $"Audit pattern '{expression}' breaks the R6 rules: {string.Join("; ", violations)}.", nameof(expression));
        }

        Expression = expression;
        MaxLength = maxLength;
        _regex = new Regex(expression, RegexOptions.CultureInvariant, MatchTimeout);
    }

    public string Expression { get; }

    public int MaxLength { get; }

    /// <summary>The compiled regex, for the R6 option and timeout assertions in tests.</summary>
    internal Regex Regex => _regex;

    public override bool Accepts(object? value) => value is string s && IsMatch(s);

    /// <summary>Length first, then the regex; a match timeout is a rejection. Also used to validate inputs.</summary>
    public bool IsMatch(string? value)
    {
        if (value is null || value.Length > MaxLength)
        {
            return false;
        }

        try
        {
            return _regex.IsMatch(value);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }
}

/// <summary>
/// The R6 checks on an audit pattern expression (ADR-0005 decision 4). Used by the <see cref="AuditPattern"/>
/// constructor (fail fast) and by the architecture test over every registered schema.
/// <para>
/// The grammar is an allow-list, not a deny-list: a deny-list of tokens was bypassable with ranges
/// (<c>[!-~]</c>, <c>[--z]</c>) and escapes (<c>\x40</c>, <c>\u002E</c>, <c>\056</c>). Allowed:
/// </para>
/// <list type="bullet">
/// <item><c>\A</c> at the very start and <c>\z</c> at the very end, and no other backslash escape anywhere.</item>
/// <item>Outside a class: literal <c>A-Z a-z 0-9 _ -</c>, the bounded quantifier <c>{m,n}</c> (m &lt;= n), and plain
/// <c>(</c> <c>)</c> groups (so no <c>(?</c>: <c>?</c> is not allowed anywhere).</item>
/// <item>Inside <c>[...]</c>: ranges within one of <c>A-Z</c>, <c>a-z</c>, <c>0-9</c> (for example <c>a-f</c>),
/// single letters and digits, <c>_</c>, and a literal <c>-</c> only as the first or last character. No negation, no
/// nested class, no empty class.</item>
/// </list>
/// </summary>
public static class AuditPatternSafety
{
    private const string StartAnchor = @"\A";
    private const string EndAnchor = @"\z";

    public static IReadOnlyList<string> Violations(string expression, int maxLength)
    {
        ArgumentNullException.ThrowIfNull(expression);
        var violations = new List<string>();
        if (maxLength < 1 || maxLength > AuditEntryRules.DataStringMaxLength)
        {
            violations.Add($"maxLength must be 1 to {AuditEntryRules.DataStringMaxLength}");
        }

        if (!expression.StartsWith(StartAnchor, StringComparison.Ordinal))
        {
            violations.Add(@"must start with \A");
        }

        if (!expression.EndsWith(EndAnchor, StringComparison.Ordinal) || expression.Length < StartAnchor.Length + EndAnchor.Length)
        {
            violations.Add(@"must end with \z");
        }

        if (expression.Any(c => c > 0x7E || c < 0x20))
        {
            violations.Add("must contain printable ASCII only");
        }

        CheckGrammar(expression, violations);
        return violations;
    }

    private static bool IsLiteral(char c) => IsAsciiAlphanumeric(c) || c is '_' or '-';

    private static bool IsAsciiAlphanumeric(char c) => c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9');

    private static bool SameRangeGroup(char from, char to) =>
        from <= to && (
            (from is >= 'A' and <= 'Z' && to is >= 'A' and <= 'Z')
            || (from is >= 'a' and <= 'z' && to is >= 'a' and <= 'z')
            || (from is >= '0' and <= '9' && to is >= '0' and <= '9'));

    /// <summary>Walks the expression once and adds a violation for each token outside the allow-list.</summary>
    private static void CheckGrammar(string expression, List<string> violations)
    {
        var i = 0;
        while (i < expression.Length)
        {
            var c = expression[i];
            switch (c)
            {
                case '\\':
                    i = CheckEscape(expression, i, violations);
                    break;
                case '[':
                    i = CheckClass(expression, i, violations);
                    break;
                case '{':
                    i = CheckQuantifier(expression, i, violations);
                    break;
                case '(' or ')':
                    i++;
                    break;
                default:
                    if (!IsLiteral(c))
                    {
                        violations.Add($"must not contain '{c}' outside a class (allowed: A-Z a-z 0-9 _ - {{m,n}} ( ))");
                    }

                    i++;
                    break;
            }
        }
    }

    /// <summary>Only <c>\A</c> at index 0 and <c>\z</c> as the last two characters.</summary>
    private static int CheckEscape(string expression, int i, List<string> violations)
    {
        var next = i + 1 < expression.Length ? expression[i + 1] : '\0';
        var allowed = (next == 'A' && i == 0) || (next == 'z' && i + 2 == expression.Length);
        if (!allowed)
        {
            violations.Add(@"must not contain a backslash escape other than the leading \A and the trailing \z");
        }

        return i + 2;
    }

    /// <summary><c>{m,n}</c> with decimal m &lt;= n; anything else (including <c>{n,}</c> and <c>{n}</c>) is refused.</summary>
    private static int CheckQuantifier(string expression, int i, List<string> violations)
    {
        var close = expression.IndexOf('}', i);
        var body = close < 0 ? null : expression[(i + 1)..close];
        var parts = body?.Split(',');
        if (parts is not { Length: 2 }
            || !parts.All(p => p.Length is > 0 and <= 4 && p.All(char.IsAsciiDigit))
            || int.Parse(parts[0], System.Globalization.CultureInfo.InvariantCulture) > int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture))
        {
            violations.Add("must use only bounded {m,n} quantifiers with m <= n");
            return close < 0 ? expression.Length : close + 1;
        }

        return close + 1;
    }

    /// <summary>A class of ranges within A-Z, a-z or 0-9, letters, digits, <c>_</c>, and <c>-</c> first or last.</summary>
    private static int CheckClass(string expression, int open, List<string> violations)
    {
        var close = expression.IndexOf(']', open + 1);
        if (close < 0)
        {
            violations.Add("must not contain an unterminated class");
            return expression.Length;
        }

        var body = expression[(open + 1)..close];
        if (body.Length == 0)
        {
            violations.Add("must not contain an empty class");
            return close + 1;
        }

        var j = 0;
        while (j < body.Length)
        {
            var c = body[j];
            var isRange = j + 2 < body.Length && body[j + 1] == '-';
            if (isRange)
            {
                if (!SameRangeGroup(c, body[j + 2]))
                {
                    violations.Add("must use only class ranges within A-Z, a-z or 0-9");
                }

                j += 3;
                continue;
            }

            var ok = IsAsciiAlphanumeric(c) || c == '_' || (c == '-' && (j == 0 || j == body.Length - 1));
            if (!ok)
            {
                violations.Add($"must not contain '{c}' in a class (allowed: ranges within A-Z a-z 0-9, letters, digits, _, and - first or last)");
            }

            j++;
        }

        return close + 1;
    }
}
