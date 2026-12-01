using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using FamilySafety.Api.Modules.Identity;
using FamilySafety.Api.Modules.Identity.Login;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// Security conditions N-1 and C-1: a guard so the next secret-bearing record cannot ship with the compiler-generated
/// <c>ToString</c>. Every record in the <c>FamilySafety.Api</c> assembly (migrations excluded; nested types included)
/// that has a public property or field, declared or inherited, whose name looks secret or personal and whose type can
/// hold text or bytes must print itself through code written by hand. A non-sealed record needs its own
/// <c>PrintMembers</c> (a derived record's synthesized <c>PrintMembers</c> calls the base one, so a <c>ToString</c>
/// override alone would not protect the derived output); a sealed record or record struct may override either.
/// <see cref="SecretRedactionTests"/> proves the output of each override; this test only proves that one exists.
/// </summary>
public partial class RedactionGuardTests
{
    private const string AssemblyRoot = "FamilySafety.Api";

    /// <summary>Genuine false positives: type full name → why its matching members are not secret.</summary>
    private static readonly IReadOnlyDictionary<string, string> AllowList = new Dictionary<string, string>(StringComparer.Ordinal)
    {
    };

    [GeneratedRegex("Token|Password|Secret|Code|Codes|Uri|Email|Hash|Stamp|Key|Credential|Otp|Pin|Jwt|Bearer|Nonce|Salt|Phone|Ticket|Cookie|Passcode",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SensitiveName();

    [Fact]
    public void Every_record_with_a_sensitive_looking_member_declares_its_own_PrintMembers_or_ToString()
    {
        var unredacted = SensitiveRecords()
            .Where(t => !IsCompliant(t) && !AllowList.ContainsKey(t.FullName!))
            .Select(t => $"{t.FullName} ({string.Join(", ", SensitiveMembers(t).Select(m => m.Name))})")
            .ToList();

        Assert.True(unredacted.Count == 0,
            "Records print these members with the compiler-generated ToString; add a PrintMembers override using "
            + "Redaction.Secret (and a SecretRedactionTests case), or allow-list a genuine false positive with a reason: "
            + string.Join("; ", unredacted));
    }

    [Fact]
    public void The_guard_sees_the_known_secret_bearing_records()
    {
        // Proves the scan is not vacuous: the detection finds records we know about, in several namespaces.
        var found = SensitiveRecords().Select(t => t.FullName!.Replace('+', '.')).ToHashSet(StringComparer.Ordinal);

        Assert.Contains($"{AssemblyRoot}.Modules.Identity.Login.LoginOutcome.MfaRequired", found);
        Assert.Contains($"{AssemblyRoot}.Modules.Identity.Endpoints.MeResponse", found);
        Assert.Contains($"{AssemblyRoot}.Modules.Identity.Endpoints.LoginRequest", found);
        Assert.Contains($"{AssemblyRoot}.Modules.Identity.Sessions.OpaqueTokenValue", found);
        Assert.Contains($"{AssemblyRoot}.Modules.Identity.Mfa.TotpSetupOutcome.Started", found);
        Assert.True(found.Count >= 15, $"Only {found.Count} sensitive records found; the scan may be broken.");
    }

    [Fact]
    public void The_scan_covers_the_whole_assembly_and_skips_only_migrations()
    {
        var scanned = ScannedTypes().ToList();

        Assert.DoesNotContain(scanned, t => t.Namespace!.Contains(".Migrations", StringComparison.Ordinal));
        Assert.Contains(scanned, t => t.Namespace == "FamilySafety.Api.Modules.Identity.Login");
        Assert.True(scanned.Select(t => t.Namespace).Distinct().Count() >= 5, "The scan should span several namespaces.");
    }

    [Fact]
    public void The_guard_tells_a_compiler_generated_PrintMembers_from_an_override()
    {
        Assert.False(DeclaresOwnPrinting(typeof(LoginOutcome.Locked)));
        Assert.True(DeclaresOwnPrinting(typeof(LoginOutcome.MfaRequired)));
    }

    [Fact]
    public void A_non_sealed_record_needs_PrintMembers_but_a_sealed_one_may_override_ToString()
    {
        Assert.False(DeclaresOwnPrinting(typeof(UnsealedToStringOnly)));
        Assert.True(DeclaresOwnPrinting(typeof(SealedToStringOnly)));
        Assert.True(DeclaresOwnPrinting(typeof(UnsealedWithPrintMembers)));
        Assert.False(DeclaresOwnPrinting(typeof(UnsealedPlain)));
    }

    [Fact]
    public void A_derived_record_is_only_compliant_when_the_base_that_declares_the_secret_is()
    {
        Assert.True(IsCompliant(typeof(DerivedFromRedactedBase)));
        Assert.False(IsCompliant(typeof(DerivedFromPlainBase)));
        Assert.Equal(["Token"], SensitiveMembers(typeof(DerivedFromPlainBase)).Select(m => m.Name));
    }

    [Fact]
    public void The_member_scan_covers_public_fields_and_the_listed_value_types()
    {
        Assert.Equal(["Cookie"], SensitiveMembers(typeof(FieldRecord)).Select(m => m.Name));
        string[] expected = ["PinChars", "NonceBytes", "SaltMemory", "OtpMemory", "TicketBlobs", "KeyLines", "JwtParts"];
        Assert.Equal(expected.Order(StringComparer.Ordinal), SensitiveMembers(typeof(TypedMembers)).Select(m => m.Name).Order(StringComparer.Ordinal));
        Assert.Empty(SensitiveMembers(typeof(NotSensitive)));
    }

    [Fact]
    public void Every_allow_list_entry_names_an_existing_type_and_gives_a_reason()
    {
        var types = typeof(Redaction).Assembly.GetTypes().Select(t => t.FullName).ToHashSet(StringComparer.Ordinal);
        foreach (var (name, reason) in AllowList)
        {
            Assert.Contains(name, types);
            Assert.False(string.IsNullOrWhiteSpace(reason));
        }
    }

    private static IEnumerable<Type> ScannedTypes() =>
        typeof(Redaction).Assembly.GetTypes()
            .Where(t => t.Namespace is { } ns && !ns.Contains(".Migrations", StringComparison.Ordinal))
            .Where(t => !t.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false))
            .Where(IsRecord);

    private static IEnumerable<Type> SensitiveRecords() => ScannedTypes().Where(t => SensitiveMembers(t).Any());

    /// <summary>Public instance properties and fields, inherited included, with a sensitive-looking name and a text or byte type.</summary>
    private static IEnumerable<MemberInfo> SensitiveMembers(Type type)
    {
        const BindingFlags flags = BindingFlags.Instance | BindingFlags.Public;
        var properties = type.GetProperties(flags)
            .Where(p => p.Name != "EqualityContract" && p.GetIndexParameters().Length == 0)
            .Select(p => (Member: (MemberInfo)p, Type: p.PropertyType));
        var fields = type.GetFields(flags).Select(f => (Member: (MemberInfo)f, Type: f.FieldType));
        return properties.Concat(fields)
            .Where(m => SensitiveName().IsMatch(m.Member.Name) && IsTextOrBytes(m.Type))
            .Select(m => m.Member);
    }

    private static bool IsTextOrBytes(Type type) =>
        type == typeof(string)
        || type == typeof(char[])
        || type == typeof(byte[])
        || type == typeof(ReadOnlyMemory<byte>)
        || type == typeof(ReadOnlyMemory<char>)
        || type == typeof(Memory<byte>)
        || type == typeof(Memory<char>)
        || typeof(IEnumerable<string>).IsAssignableFrom(type)
        || typeof(IEnumerable<byte[]>).IsAssignableFrom(type);

    /// <summary>Record classes have the synthesized <c>&lt;Clone&gt;$</c>; record structs a synthesized <c>PrintMembers</c>.</summary>
    private static bool IsRecord(Type type) =>
        type.GetMethod("<Clone>$", BindingFlags.Instance | BindingFlags.Public) is not null
        || (type.IsValueType && PrintMembersOf(type) is not null);

    /// <summary>
    /// A record is compliant when it prints itself with its own code, or when it declares no sensitive member itself
    /// and its base record (whose <c>PrintMembers</c> the derived one calls) is compliant.
    /// </summary>
    private static bool IsCompliant(Type type)
    {
        if (DeclaresOwnPrinting(type))
        {
            return true;
        }

        var declaresSensitive = SensitiveMembers(type).Any(m => m.DeclaringType == type);
        return !declaresSensitive && type.BaseType is { } baseType && IsRecord(baseType) && IsCompliant(baseType);
    }

    private static bool DeclaresOwnPrinting(Type type)
    {
        var toString = type.GetMethod(nameof(ToString), BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly, Type.EmptyTypes);
        var printMembers = IsUserWritten(PrintMembersOf(type));
        // A derived record's synthesized PrintMembers calls the base PrintMembers, so for a record that can be derived
        // from, a ToString override alone leaves the derived output unprotected.
        return type.IsSealed || type.IsValueType ? printMembers || IsUserWritten(toString) : printMembers;
    }

    private static MethodInfo? PrintMembersOf(Type type) =>
        type.GetMethod("PrintMembers", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly, [typeof(StringBuilder)]);

    private static bool IsUserWritten(MethodInfo? method) =>
        method is not null && !method.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false);

    // Shapes for the rule tests (test assembly; never part of the scan).
    internal record UnsealedPlain(string Token);

    internal record UnsealedToStringOnly(string Token)
    {
        public override string ToString() => "x";
    }

    internal sealed record SealedToStringOnly(string Token)
    {
        public override string ToString() => "x";
    }

    internal record UnsealedWithPrintMembers(string Token)
    {
        protected virtual bool PrintMembers(StringBuilder builder) => builder.Append("x").Length > 0;
    }

    internal record RedactedBase(string Token)
    {
        protected virtual bool PrintMembers(StringBuilder builder) => builder.Append("x").Length > 0;
    }

    internal sealed record DerivedFromRedactedBase(string Token, int Extra) : RedactedBase(Token);

    internal record PlainBase(string Token);

    internal sealed record DerivedFromPlainBase(int Extra) : PlainBase("t");

    internal sealed record FieldRecord
    {
        public string Cookie = "";
    }

    internal sealed record TypedMembers
    {
        public char[] PinChars { get; init; } = [];
        public byte[] NonceBytes { get; init; } = [];
        public ReadOnlyMemory<char> SaltMemory { get; init; }
        public Memory<byte> OtpMemory { get; init; }
        public IEnumerable<byte[]> TicketBlobs { get; init; } = [];
        public IEnumerable<string> KeyLines { get; init; } = [];
        public List<string> JwtParts { get; init; } = [];
    }

    internal sealed record NotSensitive(int TokenCount, Guid KeyId, DateTimeOffset PinnedAt, object? Code);
}
