using FamilySafety.Api.Modules.Audit;
using FamilySafety.Api.Modules.Identity.Domain;
using FamilySafety.Api.Modules.Identity.Mfa;
using static FamilySafety.Api.Modules.Audit.AuditKey;
using static FamilySafety.Api.Modules.Audit.AuditValueRule;

namespace FamilySafety.Api.Modules.Identity;

/// <summary>
/// The audit schema of every event type the Identity module writes (ADR-0005 decision 4, the "Schemas" table).
/// Registered at startup through <see cref="AuditModule.AddAuditSchemas"/>. Every MFA event carries <c>step</c> and
/// the account's <c>FamilyId</c>. Password-login <c>auth.login.failed</c> is account-scoped and has no
/// <c>FamilyId</c> (ADR-0004 note N-3).
/// <para>
/// Presence rules follow the same principle as value rules (ADR-0005 decision 4): a required field whose source is a
/// nullable read must not gate a security write. <c>auth.lockout.started</c>, <c>auth.mfa.challenge.failed</c>, and
/// <c>auth.sessions.revoked_all</c> are written in the transaction that moves the lockout counter, kills the MFA
/// challenge, or revokes every session, and their family comes from the membership, which brief 10 will make
/// removable. They are <see cref="AuditFamilyIdPresence.WhenAccountHasFamily"/>: the family is written whenever the
/// account has one, and a membership-less account no longer makes the audit write throw and roll the security
/// write back (S8b security gate M-1). <c>auth.session.revoked</c> stays required: its family is the session row's
/// own non-null <c>FamilyId</c>.
/// </para>
/// </summary>
public static class IdentityAuditSchemas
{
    /// <summary>Support ticket id, the only allowed <c>reason</c> of <c>auth.mfa.reset</c> (for example <c>SUP-1042</c>).</summary>
    public static readonly AuditPattern TicketId = Pattern(@"\A[A-Z]{2,6}-[0-9]{1,8}\z", maxLength: 15);

    /// <summary>Opaque support operator id; the person behind it is in the roster outside the app (ADR-0005 R7).</summary>
    public static readonly AuditPattern OperatorId = Pattern(@"\Aop_[a-z0-9]{6,32}\z", maxLength: 35);

    /// <summary>
    /// Upper bound of <c>retryAfterSeconds</c>. A startup check (<c>IdentityModule</c>) keeps the Identity lockout
    /// duration within it, so a lockout can never produce a value this rule rejects (S8b security gate L-1).
    /// </summary>
    public const int MaxRetryAfterSeconds = 86_400;

    /// <summary>
    /// No tighter than the write path can produce (ADR-0005 decision 4): <c>RevokeAllSessionsAsync</c> counts every
    /// unrevoked row, expired ones included, and nothing caps sessions per account until S8c. A tighter bound would
    /// make the audit write throw inside the revocation transaction and roll the revocation back. S8c may re-tighten
    /// it once the count is live sessions only and capped.
    /// </summary>
    private const int MaxSessionsRevoked = int.MaxValue;

    public static readonly IReadOnlyList<AuditEventSchema> All =
    [
        new(AuthAuditEvents.Registered, familyIdRequired: true),
        new(AuthAuditEvents.LoginSucceeded, familyIdRequired: true, Keys(
            (AuditDataKeys.Method, Req(OneOf(AuthAuditEvents.LoginMethods.Password))))),
        new(AuthAuditEvents.LoginFailed, familyIdRequired: false, Keys(
            (AuditDataKeys.Reason, Req(OneOf(AuthAuditEvents.LoginFailedReasons.All))),
            (AuditDataKeys.Step, Req(OneOf(AuthSteps.Login, AuthSteps.Setup))))),
        new(AuthAuditEvents.LockoutStarted, AuditFamilyIdPresence.WhenAccountHasFamily, Keys(
            (AuditDataKeys.Step, Req(OneOf(AuthSteps.Login, AuthSteps.LoginMfa, AuthSteps.Setup, AuthSteps.Confirm, AuthSteps.Regenerate))),
            (AuditDataKeys.RetryAfterSeconds, Req(IntRange(1, MaxRetryAfterSeconds))))),
        new(AuthAuditEvents.RefreshSuperseded, familyIdRequired: true),
        new(AuthAuditEvents.RefreshReuseDetected, familyIdRequired: true),
        new(AuthAuditEvents.SessionRevoked, familyIdRequired: true, Keys(
            (AuditDataKeys.Reason, Req(OneOf(SessionRevokedReasons.All))))),
        new(AuthAuditEvents.SessionsRevokedAll, AuditFamilyIdPresence.WhenAccountHasFamily, Keys(
            (AuditDataKeys.Reason, Req(OneOf(SessionRevokedReasons.All))),
            (AuditDataKeys.SessionsRevoked, Req(IntRange(0, MaxSessionsRevoked))))),
        new(AuthAuditEvents.MfaChallengeSucceeded, familyIdRequired: true, Keys(
            (AuditDataKeys.Step, Req(OneOf(AuthSteps.LoginMfa))),
            (AuditDataKeys.Method, Req(OneOf(AuthAuditEvents.MfaMethods.All))))),
        new(AuthAuditEvents.MfaChallengeFailed, AuditFamilyIdPresence.WhenAccountHasFamily, Keys(
            (AuditDataKeys.Step, Req(OneOf(AuthSteps.LoginMfa, AuthSteps.Confirm, AuthSteps.Regenerate))),
            (AuditDataKeys.Reason, Req(OneOf(AuthAuditEvents.MfaFailedReasons.All))),
            (AuditDataKeys.Method, Opt(OneOf(AuthAuditEvents.MfaMethods.All))),
            // login_mfa only, absent for secret_unavailable: a cross-key condition the key-level schema does not
            // express; MfaAudit.ChallengeFailed refuses it and the endpoint tests assert it per step. The bound is the
            // challenge's own attempt cap, so the two cannot drift apart (S8b security gate L-1).
            (AuditDataKeys.AttemptsRemaining, Opt(IntRange(0, MfaChallenges.MaxFailedAttempts))))),
        new(AuthAuditEvents.MfaRecoveryCodeUsed, familyIdRequired: true, Keys(
            (AuditDataKeys.Step, Req(OneOf(AuthSteps.LoginMfa))))),
        new(AuthAuditEvents.MfaTotpEnrolled, familyIdRequired: true, Keys(
            (AuditDataKeys.Step, Req(OneOf(AuthSteps.Confirm))))),
        new(AuthAuditEvents.MfaRecoveryCodesRegenerated, familyIdRequired: true, Keys(
            (AuditDataKeys.Step, Req(OneOf(AuthSteps.Regenerate))))),
        new(AuthAuditEvents.MfaReset, familyIdRequired: true, Keys(
            (AuditDataKeys.Step, Req(OneOf(AuthSteps.Reset))),
            (AuditDataKeys.Reason, Req(TicketId)),
            (AuditDataKeys.OperatorId, Req(OperatorId)))),
    ];

    private static Dictionary<string, AuditKey> Keys(params (string Key, AuditKey Spec)[] keys) =>
        keys.ToDictionary(k => k.Key, k => k.Spec, StringComparer.Ordinal);
}
