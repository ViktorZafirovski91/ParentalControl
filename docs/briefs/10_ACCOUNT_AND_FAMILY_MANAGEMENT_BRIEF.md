# Account and Family Management -- Project Brief

## Assumptions (confirm)

-   Child devices are Android only. Parents use the Angular dashboard
    (web); there is no parent mobile app.
-   Languages: Macedonian (mk), Albanian (sq), English (en), on the
    dashboard, in emails, and on the child device.
-   Parent TOTP MFA stays mandatory (ADR-0002). The catalogue item
    "optional two-factor authentication" is superseded.
-   Billing is part of the first sellable release. Plans, limits, and
    subscription states are defined in
    `14_BILLING_SUBSCRIPTIONS_AND_ENTITLEMENTS_BRIEF.md`; this brief only
    asks the entitlement service (brief 13) questions such as "can this
    family add another child?".
-   A transactional email provider is available before the first
    production release (required by email verification, password reset,
    invitations, and brief 12).
-   Phase 1 keeps **one family per parent** (unique `UserId` on
    `FamilyMembership`, ADR-0004). Multi-family membership is later.

## Purpose and scope

Complete the parent account lifecycle around the existing auth module
(registration, login, mandatory TOTP, sessions, refresh rotation,
lockout, audit; ADR-0001/0002/0004/0005), and add family management and
child profiles that are separate from devices.

In scope: email verification, forgot/reset password, change email,
change password, account deletion, data export, login history, session
list; family settings, roles, invitations, member removal, ownership
transfer, family deletion, family activity log; child profiles,
age-based protection profiles, multiple devices per child, device
reassignment.

Out of scope here: device pairing protocol and device credentials
(separate pairing ADR, constraint L-e), rule semantics (brief 11),
notification delivery (brief 12), plans and payments (brief 14).

## Functional requirements

### Parent account

1.  **Email verification.** Registration returns 202 "check your inbox"
    and creates no session. A single-use verification link (24 h)
    confirms the mailbox. Registration responses no longer reveal
    whether an email is registered (closes the ADR-0001 register-409
    enumeration once shipped): an existing address receives a "someone
    tried to register with your address" email instead. This **changes
    built behaviour** (see "Change to built behaviour" under Normal
    flows).
2.  **Forgot / reset password.** Request is always answered with 202.
    A single-use reset link (30 min) is emailed. Reset requires the reset
    token **and** a second factor (TOTP or recovery code) for an
    enrolled account, so a compromised mailbox alone cannot sign the
    parent out of every session or take over the account.
3.  **Change password** (signed in): current password plus new password.
4.  **Change email** (signed in): current password plus TOTP code; the
    new address must confirm a link; the old address is notified before
    and after the change.
5.  **Account deletion** with a grace period, step-up authentication, and
    the ownership rules below.
6.  **Data export** of the parent's and the family's data (machine
    readable), step-up required.
7.  **Login history**: sign-ins, failed attempts on the account, lockouts,
    MFA events, session ends, support actions, rendered by `ActorType`
    (ADR-0001, ADR-0004). No IP or device hints while
    `Audit:RecordClientInfo = false`.
8.  **Session list**: live sessions with created/last-used times and a
    "this browser" marker; revoke one session or all.
9.  Social login (Google, Apple): later, not designed here.

### Family

1.  A family is created at registration (existing behaviour) with the
    registrant as `Owner`. Settings: optional name, default time zone
    (IANA), default language.
2.  **Roles**: a fixed set, no custom permissions in Phase 1 (table
    below).

| Permission | Owner | CoParent | Guardian |
|---|---|---|---|
| View children, reports, alerts, device status | yes | yes | yes |
| Mark alerts read / acknowledged | yes | yes | yes |
| Own notification preferences | yes | yes | yes |
| Create/edit rules, grant extensions, emergency access | yes | yes | no (open question 3) |
| Add child, pair device, reassign device, unpair device | yes | yes | no |
| Delete child | yes | no | no |
| Invite / remove members, change roles | yes | no | no |
| View plan and subscription status, no amounts (brief 14 FR-10) | yes | yes | no |
| Billing and plan changes, amounts, payment method, invoices, over-limit selection (brief 14) | yes | no | no |
| Approve or revoke support access grants (brief 15 B-4) | yes | yes | no |
| Transfer ownership, delete family | yes | no | no |

Exactly one `Owner` per family at all times. Role claim values: `owner`,
`co_parent` (reserved today), `guardian` (new). Adding `guardian` means
extending both sides of the explicit mapping and its tests (ADR-0001,
ADR-0004). Until co-parents exist (R2, classification below), every
family has only an Owner, so the CoParent and Guardian columns apply
from R2.

3.  **Invite** a parent or guardian by email (Owner only). One pending
    invitation per address per family; 7-day expiry; the Owner can
    revoke. The response never reveals whether the address has an
    account.
4.  **Accept / decline.** The invitee accepts while signed in with the
    invited, verified address, or registers through the invitation link
    (the link proves the mailbox, so the new account starts verified and
    joins the family directly, without creating its own family).
5.  **One family per parent:** an existing parent can accept only if
    their own family is *empty* (no children, no devices, no other
    members, no active paid subscription). The empty family is deleted
    in the same transaction. Otherwise 409 `family_not_empty` with
    guidance (delete or transfer first).
6.  **Remove a member / leave.** The Owner removes a CoParent or
    Guardian; a member can leave. The removed member gets a new empty
    family as `Owner` in the same transaction, so every parent always has
    exactly one membership. The Owner cannot leave without transferring
    ownership.
7.  **Ownership transfer**: two-step (Owner initiates with step-up;
    target accepts with step-up within 72 h). Roles swap in one
    transaction (old Owner becomes CoParent). Billing consequences per
    brief 14.
8.  **Family deletion** (Owner, step-up, typed confirmation): 7-day
    grace, then deletes children, devices (credentials revoked), activity,
    rules, alerts; other members get new empty families. Subscription is
    cancelled per brief 14.
9.  **Family activity log**: who changed which rule, child, device,
    member, or setting, and when, from audit events. Visible to all
    members. Parent names shown from current memberships; removed members
    show as "former member".
10. Moving a child between families: later.

### Child profiles

1.  Fields: nickname (not legal name, 1–40 chars), avatar (preset set
    only; no photo upload), **age band** (`under_6`, `6_8`, `9_12`,
    `13_15`, `16_17`), time zone (IANA, defaults to the family's),
    language for the child device (defaults to the family's).
2.  No date of birth is collected. Once a year the dashboard asks
    whether the age band is still right.
3.  **Age-based protection profile**: choosing a band offers a preset
    (category blocks and screen-time defaults, brief 04 revision and
    brief 11). The preset is **copied** into ordinary per-child rules
    (no live link), so precedence stays as defined in brief 11. Changing
    the band later offers the new preset as a visible diff; nothing is
    applied silently.
4.  Per child: rules and allowances (brief 11), notification preferences
    (brief 12), reports (brief 12).
5.  A child has 0..n devices; a device belongs to at most one child at a
    time (`DeviceAssignment` history).
6.  **Reassign a device** to another child in the same family: rotates
    the device credential, the device flushes pending events, purges
    local child data, updates its on-device disclosure (new child name),
    and receives the new child's policy. Historical events stay
    attributed to the previous child by event time.
7.  **Remove a child**: devices are unpaired (credentials revoked, the
    device shows "removed from family" at next contact and purges local
    data). Child data is soft-deleted for 7 days (Owner can restore),
    then hard-deleted.
8.  Number of children and devices is limited by entitlements (brief 13,
    brief 14). Over-limit after a downgrade is handled by brief 14; no
    data is deleted because of a plan change.

## User scenarios

-   A parent registers, receives a verification email on another device,
    opens it, enters the password, enrolls TOTP, and lands on the empty
    family home with "Add your first child".
-   A parent forgot the password, still has the authenticator app,
    resets the password, and every other browser is signed out.
-   A mother (Owner) invites the father as CoParent. He already has an
    empty account from last month; accepting replaces his empty family.
-   A grandmother is invited as Guardian: she sees reports and alerts but
    cannot change rules.
-   Parents separate; the Owner removes the CoParent, whose sessions end
    and who gets a new empty family.
-   A child's old phone is handed to a younger sibling: the parent
    reassigns the device; the phone shows the new name and rules.
-   A parent deletes the account: sole member, so the whole family is
    scheduled for deletion in 7 days; they can cancel by signing in.

## Normal flows

### Registration with email verification (replaces the 201 flow)

1.  `POST /api/auth/register {email, password, acceptedTermsVersion}`
    → 202 `{status: "verification_sent"}`. New user: user + family +
    Owner membership + consent record + verification token + audit in
    one transaction (existing registration transaction). Existing email:
    same 202, no state change, "already registered" email sent.
2.  `POST /api/auth/email/verify {token, password}`: token parsed with
    `OpaqueToken.TryHash`; password verified through `AccountAttemptGuard`
    (login gate, `auth-login` policy); in one scope commit: token
    consumed, `EmailConfirmed = true`, pre-enrollment session issued
    through the scope-taking `SessionIssuer` overload, audit
    `auth.email.verified`. Response = today's `AuthenticatedResponse`
    with `mfaEnrollmentRequired: true` and the cookie.
3.  Enrollment continues as today (ADR-0002).

### Change to built behaviour (registration and enrollment entry)

Added 2026-12-01 (consistency pass). Registration **as built** (S3/S4;
ADR-0001 endpoint table; ADR-0002 "Registration leads straight into
enrollment" and "Abandoned enrollment"; dashboard D1, ADR-0006) returns
**201** with `AuthenticatedResponse`, a pre-enrollment session and the
refresh cookie, and 409 `email_already_registered` for a known address;
a login of a not-yet-enrolled account issues a new pre-enrollment
session. The flow above replaces that. It ships only together with the
email provider; until then the interim rule applies.

**Interim, now (no email provider)**

-   The built register → enroll flow stays unchanged (201 + pre-enrollment
    session; the register 409 stays an accepted residual, ADR-0001).
-   New: `login` of an account that is still unenrolled **24 h** after
    registration returns the generic 401 `invalid_credentials` (same body
    and timing class as a wrong password); audit `auth.login.failed`
    with a new reason `enrollment_expired` (schema entry, ADR-0005
    decision 4).
-   The cleanup job deletes such accounts under the M8 deletion rules,
    including the explicit session-termination audit (ADR-0001 M8).

**Backend changes when email verification ships**

-   `POST /api/auth/register`: 201 → 202 `{status: "verification_sent"}`;
    no session, no refresh token, no `Set-Cookie`; request gains
    `acceptedTermsVersion` and writes the consent record (M8); 409
    `email_already_registered` is removed (a known address gets the same
    202 and an "already registered" email); the registration transaction
    creates the `EmailToken` and the outbox email instead of
    `AuthSession`/`RefreshToken`. The `auth-register` policy, the S8d
    `register` gate and its `lock_timeout` stay. The presented-cookie
    hygiene (revoke the presented cookie's session with reason `logout`)
    moves to `email/verify`, which is now the endpoint that issues the
    first session.
-   New anonymous endpoints (`email/verify`, `email/resend`,
    `password/forgot`, `password/reset`, `email/change/confirm`) join the
    ADR-0001 `AllowAnonymous` list and the endpoint-enumeration test;
    all require the CSRF header; `email/verify` and `password/reset`
    are gated verifying endpoints (cross-module rule "gated endpoints":
    `auth-login`/`auth-mfa` policy plus attempt gate, `AccountAttemptScope`,
    scope-taking `SessionIssuer`, session cap).
-   `login` for an unverified or verified-but-unenrolled account issues
    no session and returns 200 `{status: "email_step_required"}`
    (replaces ADR-0002 "Abandoned enrollment"). The pre-enrollment
    allow-list and the 1 h pre-enrollment lifetime are unchanged; only
    `email/verify` creates pre-enrollment sessions.
-   Unenrolled-account deadline moves from 24 h to 7 days (open
    question 5).
-   **Accounts existing at the switch-over**: enrolled accounts keep
    signing in normally (their TOTP proves continuity) and get a
    one-time, non-blocking "confirm your email" prompt; `EmailConfirmed`
    is set when they confirm. Unenrolled accounts follow the new
    `email_step_required` rule.
-   ADR and test changes before implementation: a new ADR (or a recorded
    revision of ADR-0001 and ADR-0002) covering the endpoint table, the
    error table (409 removed), the account-enumeration section and its
    accepted residuals, the two ADR-0002 enforcement bullets, and the
    ADR-0005 audit schemas for the new events and reasons. The S3/S4
    registration tests (201, cookie, 409, 23505 race) are rewritten to
    the 202 contract, and byte-identical response tests are added
    (acceptance criteria below).

**Dashboard changes when email verification ships** (supersede the
ADR-0006 D1 statement "registration routes straight to TOTP enrollment")

-   Register screen: terms and privacy-notice consent before submission
    (also closes the "Privacy notice" pre-production gate) sending
    `acceptedTermsVersion`; on 202 show "Check your inbox" instead of
    routing to `/enroll`; remove the 409 handling; "resend" after 5
    minutes.
-   New `/verify-email` route: reads the token, removes it from the
    address bar (`history.replaceState`), asks for the password, calls
    `email/verify`, then continues to `/enroll` (the D1 enrollment
    screens are unchanged).
-   Login: handle `status: "email_step_required"` with "We emailed you a
    link to continue setting up your account" (no route to `/enroll`).
-   New screens: forgot password, reset password (asks for a TOTP or
    recovery code for enrolled accounts), change email, confirm email
    change; `signedOutGuard` covers the anonymous routes; CSP unchanged.

### Unenrolled-account protection (ADR-0005 open question 6, resolved here)

-   **Pre-enrollment sessions require password + mailbox proof.**
    `login` for an account that is unverified or verified-but-unenrolled
    never issues a session. It returns 200
    `{status: "email_step_required"}` and emails a fresh
    verification/continue-setup link (at most one per 5 minutes per
    account; the response is the same when throttled). Someone who knows
    only the password cannot enroll their own TOTP.
-   **Expiry**: accounts not enrolled within **7 days** of registration
    are deleted by the cleanup job (M8 deletion rules and audit apply),
    which also frees squatted addresses.
-   **Before the email provider exists** (interim, recommended in
    ADR-0005): login of an unenrolled account is refused with the
    generic 401 `invalid_credentials` once **24 h** have passed since
    registration, and the cleanup job deletes such accounts.

### Password reset

1.  `POST /api/auth/password/forgot {email}` → 202 always. Known,
    verified account: earlier reset tokens are killed, a new token
    (32 bytes, SHA-256 stored, 30 min, single use) is emailed. Rate
    limits per IP and per account (HMAC key, as in ADR-0005 M2).
2.  `POST /api/auth/password/reset {token, newPassword, code? |
    recoveryCode?}` (anonymous, CSRF header, `auth-mfa` policy and `mfa`
    gate). Inside one `AccountAttemptScope`: token valid and unconsumed;
    lockout check (423 first); second factor verified (failures count
    toward the shared counter); new password validated and hashed;
    **same commit**: new hash and security stamp, token consumed, all
    sessions revoked (`password_reset`, `revoked_all` always written),
    all outstanding MFA challenges killed (`ExpiresAt = CreatedAt`),
    audit `auth.password.reset`. No session is issued; 204. An email
    confirms the change.
3.  Unenrolled account (no second factor yet): reset is allowed with the
    token alone, because pre-enrollment access needs mailbox proof anyway.

### Change password

`POST /api/me/password {currentPassword, newPassword}` (`ParentMfa`, live
`sid`, CSRF header because it sets a cookie, `auth-login` policy, `login`
gate). Hash verified before the lock with a `CredentialSnapshot`; inside
one scope commit: new hash, revoke all sessions (`password_changed`),
kill MFA challenges, new MFA session for the caller (scope-taking
`SessionIssuer`), audit `auth.password.changed`. Returns
`AuthenticatedResponse` and the new cookie. Email notification.

### Change email

1.  `POST /api/me/email {currentPassword, code, newEmail}` (`ParentMfa`,
    `auth-mfa` + `mfa` gate) → 202. Token emailed to the new address;
    notice to the old address. Response identical whether or not the new
    address is registered (a registered address receives a notice
    instead of a token).
2.  `POST /api/auth/email/change/confirm {token}` (anonymous, CSRF):
    uniqueness re-checked; email updated; all sessions revoked
    (`email_changed`); audit `auth.email.changed`; old address notified.
    A uniqueness conflict at confirm time returns 409
    `email_change_failed` (no detail).

### Invitation

1.  Owner: `POST /api/family/invitations {email, role}` → 202
    `{invitationId}`; email with a link carrying an opaque token
    (7 days).
2.  Invitee signed in: `POST /api/invitations/accept {token}`
    (`ParentMfa`): email match (normalized, verified), own family empty;
    in one transaction: delete own empty family and membership, create
    membership in the inviting family with the invited role, revoke all
    the invitee's sessions (`membership_changed`, rule L-c), issue a new
    session for the caller, audit `family.invitation.accepted` and
    `family.member.joined`.
3.  Invitee new: registration through the link
    (`POST /api/auth/register` with `invitationToken`) creates the user
    with `EmailConfirmed = true` and the invited membership, then
    enrollment.

### Ownership transfer

Owner initiates (step-up) → target notified → target accepts (step-up)
→ one transaction: roles swapped, both users' sessions revoked
(`membership_changed`), caller gets a new session, audit
`family.ownership.transferred`. Pending transfer expires after 72 h or
is cancelled by either party.

### Device reassignment

`POST /api/devices/{deviceId}/reassign {toChildId}` → 202. The Devices
module closes the current `DeviceAssignment`, opens a new one, rotates
the credential (old credential accepted only for event upload of
events with event time before the reassignment instant, for 7 days),
bumps the device's policy version, and signals the device (brief 11
delivery). The device flushes, purges child-specific local data,
re-renders the disclosure, and acknowledges.

## Failure and recovery flows

-   **Email provider down**: verification/reset/invitation emails go
    through an outbox with retry (brief 12). The API still answers 202;
    "resend" is available after 5 minutes.
-   **Link opened twice / expired**: 400 `token_invalid` (one generic
    code for unknown, malformed, expired, and consumed tokens) with a
    "request a new link" action.
-   **Reset while locked**: 423 `account_locked` with `retryAfter` (lock
    checked first); the token stays valid until its expiry.
-   **Lost authenticator and forgot password**: no self-service; manual
    MFA reset (ADR-0002 operator gate), then password reset.
-   **Concurrent membership changes** (two Owners' tabs, accept racing
    revoke): invitation consume is a conditional update; the loser gets
    409 `invitation_not_pending`. Role/membership writes use the family
    row as a lock (`SELECT ... FOR UPDATE` on `identity.families`) so the
    "exactly one Owner" invariant holds.
-   **Owner account deletion with other members**: 409
    `ownership_transfer_required`.
-   **Deletion grace**: login during the grace period is allowed and
    shows "Deletion scheduled for <date> – Cancel". After the grace
    period the deletion job runs idempotently in batches; a crash resumes.
-   **Reassignment while the device is offline**: the device keeps
    enforcing the old child's policy and uploading with the old
    credential until it next connects; events before the reassignment
    instant go to the old child, later events to the new child; the
    dashboard shows "Reassignment pending on device".
-   **Clock skew**: all token expiries use server `TimeProvider`; device
    attribution uses event time and records skew (brief 11).

## Platform constraints

-   Email deliverability: SPF, DKIM, DMARC on the sending domain; links
    point to the dashboard origin only. No tracking pixels or link
    rewriting (privacy).
-   Google Play requires an account-deletion path for apps that create
    accounts. Accounts are created on the web, but the child app's store
    listing must still link to the web deletion page (verify in the Play
    review, brief 08).
-   Browser-only parents: push and session lists are per browser.

## Data / entities and API sketch

All parent endpoints: family scope only from `ICurrentParent.FamilyId`;
child resources in other families return 404; ProblemDetails with `code`
and `traceId`; `Cache-Control: no-store` on account endpoints; IDs are
Guid v7; times `timestamptz` UTC from `TimeProvider` (ADR-0004).
Updates of child profiles and family settings use `If-Match` with a row
version (412 `version_conflict`). Creating POSTs accept an optional
`Idempotency-Key` header (24 h; scope and replay rules in brief 17).

| Entity (module, table) | Key fields | Notes |
|---|---|---|
| `ParentUser` (identity) | existing + `EmailConfirmed`, `PendingDeletionAt?`, `PreferredLanguage` | Identity column `EmailConfirmed` already exists |
| `EmailToken` (identity, `email_tokens`) | Id, UserId, Purpose (`verify`, `enrollment_resume`, `password_reset`, `email_change`), TokenHash, NewEmail? (email_change only), CreatedAt, ExpiresAt, ConsumedAt? | single use; kill = `ExpiresAt = CreatedAt`; deleted 7 days after expiry/consumption |
| `ConsentRecord` (identity) | UserId, TermsVersion, PrivacyNoticeVersion, AcceptedAt | closes M8 consent item |
| `Family` (identity) | existing + `TimeZone`, `DefaultLanguage`, `PendingDeletionAt?`, `RowVersion` | family row is the membership lock |
| `FamilyMembership` (identity) | existing; `Role` ∈ Owner, CoParent, Guardian | unique `UserId` stays in Phase 1 |
| `FamilyInvitation` (identity) | Id, FamilyId, InvitedEmailNormalized, Role, TokenHash, CreatedBy, CreatedAt, ExpiresAt, Status, ResolvedAt? | email deleted 30 days after resolution/expiry |
| `OwnershipTransfer` (identity) | Id, FamilyId, FromUserId, ToUserId, CreatedAt, ExpiresAt, Status | |
| `ChildProfile` (children) | Id, FamilyId, Nickname, AvatarId, AgeBand, TimeZone, Language, CreatedAt, DeletedAt?, RowVersion | `FamilyId` first in indexes |
| `DeviceAssignment` (devices) | Id, FamilyId, DeviceId, ChildProfileId, From, To? | attribution by event time |
| `DataExportJob` (privacy) | Id, FamilyId, RequestedBy, Status, CreatedAt, ExpiresAt, ArtifactRef? | artifact deleted after 24 h |

| Method & route | Auth | Notes |
|---|---|---|
| POST `/api/auth/register` | anonymous, CSRF | 202; optional `invitationToken` |
| POST `/api/auth/email/verify` | anonymous, CSRF, `auth-login` + gate | `{token, password}` → `AuthenticatedResponse` |
| POST `/api/auth/email/resend` | anonymous, CSRF | 202 always |
| POST `/api/auth/password/forgot` | anonymous, CSRF | 202 always |
| POST `/api/auth/password/reset` | anonymous, CSRF, `auth-mfa` + gate | 204 |
| POST `/api/me/password` | `ParentMfa` + live sid, CSRF | new session cookie |
| POST `/api/me/email` | `ParentMfa`, `auth-mfa` + gate | 202 |
| POST `/api/auth/email/change/confirm` | anonymous, CSRF | 204 |
| GET `/api/me/sessions` | `ParentMfa` | id, createdAt, lastUsedAt, current |
| DELETE `/api/me/sessions/{id}` | `ParentMfa` | reason `revoked_by_user` |
| GET `/api/me/access-history` | `ParentMfa` | cursor paging |
| POST / DELETE `/api/me/deletion` | `ParentMfa`, step-up on POST | schedule / cancel |
| GET, PATCH `/api/family` | `ParentMfa`; PATCH Owner | |
| POST `/api/family/invitations`, DELETE `/api/family/invitations/{id}` | Owner | |
| POST `/api/invitations/accept`, `/decline` | `ParentMfa` | |
| PATCH, DELETE `/api/family/members/{userId}` | Owner (DELETE `me` = leave) | revoke target sessions |
| POST, DELETE `/api/family/ownership-transfer`; POST `.../accept` | Owner / target, step-up | |
| POST, DELETE `/api/family/deletion` | Owner, step-up | |
| GET `/api/family/activity` | `ParentMfa` | audit-derived, cursor paging |
| GET, POST `/api/children`; GET, PATCH, DELETE `/api/children/{id}`; POST `/api/children/{id}/restore` | per role table | POST and restore check limit `children.max` (403 `plan_limit_reached`) |
| POST `/api/devices/{id}/reassign`; DELETE `/api/devices/{id}` | Owner, CoParent | reassign checks `devices.max` only if a new device slot is needed |
| POST `/api/family/exports`; GET `/api/family/exports/{id}` (+ `/download`) | Owner, CoParent, step-up on POST | async |

**Step-up** = `currentPassword` + `code` (TOTP or recovery code) in the
request body, verified inside an `AccountAttemptScope` with the `mfa`
gate (cross-module rule "gated endpoints").

New error codes: `token_invalid`, `family_not_empty`,
`invitation_not_pending`, `ownership_transfer_required`,
`email_change_failed`, `version_conflict`, `entitlement_required` and
`plan_limit_reached` (brief 13), `idempotency_key_reused` (brief 17).
Step-up failures reuse the existing `invalid_credentials` and
`invalid_mfa_code` semantics. All codes are listed in the brief 17
registry.

New session revocation reasons (string column, but each needs an audit
schema entry, S8b): `email_changed`, `revoked_by_user`,
`account_deleted`. New audit event types (each with a registered schema,
IDs only, no emails or nicknames): `auth.email.verified`,
`auth.email.changed`, `auth.password.changed`, `auth.password.reset`,
`auth.account.deletion_scheduled|cancelled|completed` (with
`sessionsTerminated` count, rule M8),
`family.invitation.created|accepted|declined|revoked|expired`,
`family.member.joined|removed|left|role_changed`,
`family.ownership.transfer_requested|transferred|cancelled`,
`family.deletion_scheduled|cancelled|completed`, `family.settings.updated`,
`child.created|updated|deleted|restored`, `device.reassigned|unpaired`,
`privacy.export.requested|completed|downloaded`. New `auth.login.failed`
reason: `enrollment_expired` (interim rule). Naming conventions: brief
17.

## Privacy and security notes

-   Emails live only in `identity.users` and, for invitations and pending
    email changes, in the token/invitation row until resolution
    (+30 days). Never in audit `Data`, logs, metrics, or push payloads.
-   Child data minimisation: nickname instead of name, age band instead
    of date of birth, preset avatars instead of photos.
-   All new opaque tokens (email, reset, invitation) are 32 random bytes,
    stored as SHA-256, parsed only with `OpaqueToken.TryHash`, never
    logged; the dashboard removes them from the address bar after reading
    (`history.replaceState`) and sends `Referrer-Policy: no-referrer`
    (already set, ADR-0006).
-   Enumeration: register, forgot, resend, invite, and change-email all
    answer identically for known and unknown addresses. After this ships,
    revisit the ADR-0001 accepted residuals (register 409, timing).
-   Every membership change revokes the affected user's sessions in the
    same transaction (L-c); the 10-minute access-token tail is accepted
    (ADR-0004).
-   Deletion: audit rows outlive the account until retention (12 months)
    with the subject's Guid only; account deletion writes the explicit
    session-termination audit (M8).
-   Support staff get no automatic access to child data; support actions
    are `operator` audit events (ADR-0004).
-   Data export files are encrypted at rest, single-use download, 24 h.

## Acceptance criteria

-   Registration, forgot, resend, invite, and change-email responses are
    byte-identical (apart from `traceId`) for known and unknown
    addresses.
-   A pre-enrollment session can never be obtained with the password
    alone once email verification ships; before that, an unenrolled
    account older than 24 h gets 401 `invalid_credentials`.
-   Password reset and change: new hash, revoke-all with `revoked_all`
    (also count 0), challenge kill, and audit are in one commit; a forced
    failure after the revoke rolls everything back (same test pattern as
    ADR-0002).
-   Reset of an enrolled account without a valid second factor fails and
    counts toward lockout; a locked account gets 423 before any check.
-   Exactly one Owner per family under concurrent role changes, accepts,
    and transfers (parallel test).
-   Removing a member revokes their sessions; their next refresh returns
    `session_expired`; they then have a new empty family.
-   Accepting an invitation with a non-empty own family returns 409
    `family_not_empty` and changes nothing.
-   Child resources of another family return 404 on every route.
-   Device reassignment: events with event time before the reassignment
    are attributed to the old child, after it to the new child,
    including events uploaded late.
-   Child deletion stops collection immediately, restore works within
    7 days, hard delete after; family deletion removes all child data and
    cancels billing (brief 14 test).
-   No email, nickname, token, or code appears in logs, audit `Data`,
    metrics, or traces (extends the S8f sentinel test).

## Dependencies

ADR-0001, 0002, 0004, 0005 (guard, gates, revocation rules, audit
schema); the device pairing ADR (credentials, reassignment); brief 11
(age presets, policy bump on reassignment); brief 12 (email delivery,
security notifications); brief 13 (entitlement checks); brief 14 (plan
limits, billing on ownership transfer and deletion); brief 15 (support
access grants); brief 17 (API conventions, problem-code registry, audit
naming); brief 08 (legal review, PIA, retention, consent versions).

## Explicit non-goals

-   No covert child accounts or monitoring of parents.
-   No legal-name, date-of-birth, school, or photo collection for
    children.
-   No self-service MFA disable or SMS-based recovery.
-   No support-staff browsing of child activity.
-   No account sharing between families in Phase 1.

## Classification

| Item | Class |
|---|---|
| Email verification, forgot/reset, change password | MVP |
| Unenrolled-account expiry (24 h interim, 7 days with email) | MVP |
| Change email | MVP |
| Account deletion, data export, consent record | MVP (pre-production gate M8) |
| Login history (no IP/UA), session list and revoke | MVP |
| Child profiles, age band, presets, multiple devices per child | MVP |
| Device reassignment | MVP |
| Family settings, family activity log | MVP |
| Invitations, CoParent, Guardian, removal, ownership transfer | Later (Phase 2), data model ready in MVP |
| Family deletion with members | Later (MVP: sole-member deletion) |
| Move child between families, multi-family membership | Later |
| Social login | Later |
| IP / device hints in login history | Later, after legal review |
| Child photo avatars, date of birth | Out of scope |

## Open questions for the product owner

1.  **Co-parents in MVP or Phase 2?** Default: Phase 2 (catalogue
    phasing), with the data model and role mapping built in MVP.
2.  **Grace period for account, family, and child deletion.** Default:
    7 days, cancellable.
3.  **Guardian permissions.** Default: view and acknowledge only; no
    rule changes, no extensions.
4.  **Second factor required for password reset.** Default: yes for
    enrolled accounts (protects against mailbox compromise; lost factor
    goes through support).
5.  **Unenrolled-account deadline.** Default: 24 h now (no email), 7
    days once verification ships.
6.  **Email provider and region.** Default: an EU-region transactional
    provider under a DPA (subject to the brief 08 legal review).
7.  **Maximum members per family.** Default: 4 adults (Owner + 3),
    entitlement-controlled (`members.max`, brief 13/14).

## Privacy review 2026-12

Added 2026-12-01 by solution-architect, applying the security/privacy
review of the briefs. Where an item says it supersedes text above, the
item applies; everything else above stays normative. Related: briefs 01
revision (transparency surface), 05 revision (child requests), 08
revision (legal review), 12 (push endpoints, summaries), 16 OPS-7
(backups), 17 IC-7 (device revocation).

1.  **Data export scope** (supersedes "the parent's and the family's
    data" in Parent account item 6): an export contains the family's
    data, the children's data, and the **requester's own** account data
    (profile, consent records, own sessions and login history). It never
    contains other members' email addresses, login history, sessions or
    access history. The download requires `ParentMfa` and must be made
    by the same user who requested the job (`DataExportJob.RequestedBy`);
    single use, 24 h, as above.
2.  **Deletion scheduled means collection stops.** When an account or
    family deletion is scheduled (start of the grace period), the
    family's devices receive a policy document with every collection
    type off and stop the VPN and collection services at their next
    contact; the agent shows "**Family Safety is being removed by your
    parent**" (brief 01 revision status "being removed"). Cancelling the
    deletion restores collection and shows the disclosure again. When
    deletion completes, child removal, or unpairing happens, the device
    receives `device_revoked` (brief 17 IC-7), **purges all local data**
    (Room queue, policy, assignment, credentials) and tells the child
    "Family Safety was removed from this phone. You can uninstall the
    app." This extends Child profiles item 7 and "Family deletion".
3.  **Backups.** The deletion confirmation and the privacy notice state:
    "Deleted data persists in encrypted backups for up to 35 days" (brief
    16 OPS-7); a restore re-applies recorded deletions.
4.  **Member removal cleans delivery data.** Removing a member or a
    member leaving deletes that member's `PushEndpoint` rows and their
    notification preferences and summary subscriptions for the family
    (brief 12) **in the same transaction** as the membership change and
    the session revocation; pending deliveries are cancelled (brief 12).
5.  **One parent removing another** (Owner removes a CoParent who is the
    child's other parent) is flagged as a **legal question for R2**
    (joint parental authority, brief 08 revision item 4). Member removal
    does not ship in R2 until the legal review says whether notice,
    agreement, or a different flow is required.
6.  **Child information.** The child is told on the transparency surface
    how long their data is kept and who sees it (brief 01 revision (b));
    the export and deletion features above do not change that text
    except to show "being removed".

### Review log

-   2026-12: privacy review changes applied.
