using System.Reflection;
using FamilySafety.Api.Infrastructure.Hosting;
using FamilySafety.Api.Tests.Infrastructure;

namespace FamilySafety.Api.Tests.Unit;

/// <summary>
/// G-testing-env (ADR-0005 decision 2): only the test project may construct a <see cref="TestHostMarker"/>. A
/// best-effort IL scan fails if code in the API assembly other than <c>EnvironmentGuard</c> constructs the marker,
/// takes its type token, or instantiates a generic over it, any of which could let a production host register it
/// and re-admit the Testing environment (public test keys). It is a tripwire, not a proof: reflection driven by
/// strings stays undetectable.
/// </summary>
public class TestHostMarkerArchitectureTests
{
    private const BindingFlags AllDeclared =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;

    private static readonly ConstructorInfo MarkerConstructor =
        typeof(TestHostMarker).GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public).Single();

    [Fact]
    public void The_marker_has_only_a_non_public_constructor()
    {
        Assert.Empty(typeof(TestHostMarker).GetConstructors(BindingFlags.Instance | BindingFlags.Public));
        Assert.True(MarkerConstructor.IsAssembly);
    }

    [Fact]
    public void No_il_in_the_api_assembly_references_the_marker_outside_the_guard()
    {
        var callers = MethodsReferencingMarker(typeof(TestHostMarker).Assembly);

        Assert.True(callers.Count == 0, "TestHostMarker constructed in the API assembly by: " + string.Join(", ", callers));
    }

    [Fact]
    public void The_scan_detects_the_guards_generic_use_when_it_is_not_allow_listed_control_case()
    {
        var callers = MethodsReferencingMarker(typeof(TestHostMarker).Assembly, allowListGuard: false);

        Assert.Contains(callers, c => c.StartsWith(typeof(EnvironmentGuard).FullName!, StringComparison.Ordinal));
    }

    [Fact]
    public void The_scan_detects_the_test_factory_registration_control_case()
    {
        var callers = MethodsReferencingMarker(typeof(ApiFactory).Assembly);

        Assert.Contains(callers, c => c.StartsWith(typeof(ApiFactory).FullName!, StringComparison.Ordinal));
    }

    /// <summary>
    /// Every method body (nested and compiler-generated types included) is scanned byte by byte for <c>newobj</c>,
    /// <c>call</c>, <c>callvirt</c>, <c>ldftn</c> and <c>ldtoken</c> operands. A hit is the marker constructor, any
    /// <c>ldtoken</c> of the marker type, or any method/constructor whose generic arguments (own or declaring
    /// type's, nested included) mention the marker. <see cref="EnvironmentGuard"/> is allow-listed because it
    /// legitimately reads the marker. Best effort: reflection through strings (for example
    /// <c>Type.GetType("...TestHostMarker")</c> plus <c>Activator</c>) cannot be detected here.
    /// </summary>
    private static List<string> MethodsReferencingMarker(Assembly assembly, bool allowListGuard = true)
    {
        var callers = new List<string>();
        foreach (var type in assembly.GetTypes())
        {
            if (allowListGuard && (type == typeof(EnvironmentGuard) || type.DeclaringType == typeof(EnvironmentGuard)))
            {
                continue;
            }

            var methods = type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared));
            foreach (var method in methods)
            {
                var il = method.GetMethodBody()?.GetILAsByteArray();
                if (il is not null && ReferencesMarker(method.Module, il, method))
                {
                    callers.Add($"{type.FullName}.{method.Name}");
                }
            }
        }

        return callers;
    }

    private static bool ReferencesMarker(Module module, byte[] il, MethodBase context)
    {
        for (var i = 0; i + 4 < il.Length; i++)
        {
            var opcode = il[i];
            var isLdftn = opcode == 0x06 && i > 0 && il[i - 1] == 0xFE;
            if (opcode is not (0x73 or 0x28 or 0x6F or 0xD0) && !isLdftn)
            {
                continue;
            }

            var token = BitConverter.ToInt32(il, i + 1);
            try
            {
                var member = module.ResolveMember(
                    token,
                    context.DeclaringType?.IsGenericType == true ? context.DeclaringType.GetGenericArguments() : null,
                    context.IsGenericMethod ? context.GetGenericArguments() : null);
                if (member is not null && IsMarkerReference(member, opcode == 0xD0))
                {
                    return true;
                }
            }
            catch (Exception ex) when (ex is ArgumentException or BadImageFormatException or MissingMemberException or TypeLoadException)
            {
                // Not a valid member token at this offset (operand bytes of another instruction).
            }
        }

        return false;
    }

    private static bool IsMarkerReference(MemberInfo member, bool isLdtoken)
    {
        if (member is Type type)
        {
            return isLdtoken && MentionsMarker(type);
        }

        if (member is ConstructorInfo ctor && ctor == MarkerConstructor)
        {
            return true;
        }

        if (member is MethodBase method)
        {
            return (method.IsGenericMethod && method.GetGenericArguments().Any(MentionsMarker))
                   || (method.DeclaringType is { IsGenericType: true } declaring && declaring.GetGenericArguments().Any(MentionsMarker));
        }

        return false;
    }

    private static bool MentionsMarker(Type type) =>
        type == typeof(TestHostMarker)
        || (type.HasElementType && MentionsMarker(type.GetElementType()!))
        || (type.IsGenericType && type.GetGenericArguments().Any(MentionsMarker));
}
