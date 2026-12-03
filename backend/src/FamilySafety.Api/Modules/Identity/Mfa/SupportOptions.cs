using FamilySafety.Api.Infrastructure.Hosting;
using Microsoft.Extensions.Options;

namespace FamilySafety.Api.Modules.Identity.Mfa;

/// <summary>
/// Bound from <c>Support</c> (ADR-0005 decision 4). <see cref="OperatorIds"/> lists the opaque support operator ids
/// that may appear in an <c>auth.mfa.reset</c> audit row. Empty by default, which means <see cref="MfaReset"/>
/// refuses to run.
/// <para>
/// This allow-list is <b>not operator authentication</b> (ADR-0005 R7): anyone who can invoke the reset path can claim
/// any listed id. The mapping id → person lives in the operator roster outside the application. Operator
/// authentication must come from the invocation path (CLI or admin tool), which is still open, so the MfaReset gate
/// stays closed for production.
/// </para>
/// </summary>
public sealed class SupportOptions
{
    public const string SectionPath = "Support";

    public const int MaxOperatorIds = 50;

    public List<string> OperatorIds { get; set; } = [];
}

/// <summary>
/// Startup check for <see cref="SupportOptions"/>: at most 50 ids, each matching the operator pattern
/// (<see cref="IdentityAuditSchemas.OperatorId"/>), no duplicates. Messages name the index, never the value.
/// </summary>
public sealed class SupportOptionsValidator : IValidateOptions<SupportOptions>
{
    public ValidateOptionsResult Validate(string? name, SupportOptions options)
    {
        var ids = options.OperatorIds ?? [];
        var failures = new List<string>();
        if (ids.Count > SupportOptions.MaxOperatorIds)
        {
            failures.Add($"Support:OperatorIds may list at most {SupportOptions.MaxOperatorIds} ids.");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < ids.Count; i++)
        {
            if (!IdentityAuditSchemas.OperatorId.IsMatch(ids[i]))
            {
                failures.Add($"Support:OperatorIds:{i} is not an opaque operator id (op_ followed by 6 to 32 of a-z, 0-9).");
            }
            else if (!seen.Add(ids[i]))
            {
                failures.Add($"Support:OperatorIds:{i} is a duplicate.");
            }
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}

/// <summary>
/// The MfaReset gate stays closed for production (ADR-0005 decision 4, R7): the allow-list is not operator
/// authentication, and the operator-authenticated invocation path (CLI or admin tool) does not exist yet. Until that
/// ADR lands, <c>Support:OperatorIds</c> must be empty outside Development and Testing, so a real host cannot run a
/// reset at all (S8b security gate L-2). Remove this guard only together with that ADR.
/// </summary>
public sealed class SupportEnvironmentGuard(IHostEnvironment environment) : IValidateOptions<SupportOptions>
{
    public const string OperatorIdsOutsideDevelopmentMessage =
        "Support:OperatorIds must be empty outside Development and Testing until an operator-authenticated reset path exists (ADR-0005 decision 4).";

    public ValidateOptionsResult Validate(string? name, SupportOptions options) =>
        (options.OperatorIds ?? []).Count > 0 && !environment.IsDevelopmentOrTesting()
            ? ValidateOptionsResult.Fail(OperatorIdsOutsideDevelopmentMessage)
            : ValidateOptionsResult.Success;
}
