# Android Agent -- Project Brief

## Purpose

Create the child-device application responsible for transparent
monitoring, local storage, policy enforcement where supported, and
secure synchronization.

## Responsibilities

-   Onboarding, device pairing, and parent-child association.
-   Display monitoring status and granted/denied permissions.
-   Collect app-usage summaries through UsageStatsManager.
-   Collect observable domain metadata through an explicitly consented
    VpnService.
-   Store events locally using Room.
-   Synchronize batches using WorkManager.
-   Receive policy updates and display parent-configured restrictions.
-   Report service health and last successful synchronization.

## Architecture

Use Kotlin, Jetpack Compose, MVVM, repositories, and clear boundaries
between feature modules: - permissions - usage - network -
website-classification - policy - storage - synchronization -
notifications

## Constraints

Android may restrict background execution, package visibility, and
network attribution. VPN consent is user-visible and only one VPN
service can generally be active at a time. Do not use accessibility
services to extract private content or bypass platform protections.

## Acceptance criteria

-   Permission states are accurately reflected in the UI.
-   Monitoring remains transparent and can be paused or reviewed by the
    device user.
-   Local events are durable across process restarts.
-   Sync retries safely and deduplicates events.
-   Battery and data use are measured on supported test devices.

## Open question 2026-12: who may pause monitoring (conflict with brief 11)

Added 2026-12-01 by solution-architect during the cross-brief
consistency pass. **The acceptance criterion above is unchanged** until
the product owner decides; this section only records the conflict.

-   **Conflict.** This brief says monitoring "can be paused or reviewed
    by the device user". Brief 11 (open question 1) proposes that an
    in-app pause needs parent approval. Both cannot be the rule.
-   **What is not in question.** Monitoring must stay transparent and
    visible to the child (briefs 00, 08; project rule 1). The child can
    **always** review what is collected, which permissions are granted,
    and which rules apply, without asking anyone. The child can
    **always** revoke Usage Access, VPN consent, notification access, or
    overlay access in Android Settings, or uninstall the agent; Android
    Settings is an always-available app (brief 11) and the product never
    hides or blocks these controls. Every revocation or pause is
    reported to the parent as a **monitoring gap**, never as zero usage
    (project rule 3; brief 13 capability report).
-   **Options.**
    1.  Child self-pause in the app without approval (follows this
        brief literally): immediate, time-limited (for example up to
        1 h, then automatic resume), parent informed at once.
    2.  In-app pause on request with parent approval (brief 11
        proposal): the child asks in the app, the parent approves from
        the dashboard with a duration; the pause is visible to both.
        OS-level revocation stays possible at any time as above.
    3.  No in-app pause; review in the app and OS-level revocation only.
-   **Recommended default (updated 2026-12 by the security/privacy
    review; still an open question for the product owner):**
    1.  The child's review screen ("What your parent can see", revision
        below) and revocation through Android Settings are **always**
        available and are explained on the agent's own screen, in the
        child's language, without asking anyone.
    2.  An in-app pause is available **by child request with parent
        approval** (option 2): the parent approves from the dashboard
        with a duration; the pause is visible to both.
    3.  A revocation or pause **never causes automatic escalation** (no
        automatic lock, block, stricter rule, or loss of a grant); it is
        only reported to the parent as a monitoring gap (brief 11).
    4.  The legal review (brief 08 revision) confirms whether the
        `16_17` age band (and possibly `13_15`) must have a child
        self-pause of up to 1 h without approval, with the parent
        informed at once. If it does, option 1 applies to those bands
        and option 2 to the others.
    Rationale: transparency is met by the always-available review screen
    and the always-available OS controls, both of which are reported
    honestly; an in-app pause without approval adds no visibility the
    OS route does not already give, while an approved pause keeps rules
    and reports understandable for the parent. A paused device stops
    collection (brief 11 revision: the VPN and collection services stop;
    heartbeat and help requests keep working); enforcement that does not
    need those services continues unless the parent also grants
    emergency or temporary access (brief 11).
-   **If option 2 is chosen**, the acceptance criterion above is
    reworded to: "Monitoring remains transparent; the device user can
    review it at any time, can stop it at any time through Android
    permission controls (shown to the parent as a gap), and can pause it
    in the app with parent approval." If option 1 is chosen, brief 11
    open question 1 is updated instead.

## Revision 2026-12: child transparency surface (privacy review)

Added 2026-12-01 by solution-architect, applying the security/privacy
review of the briefs. Additions only; the text above stays normative.
This section makes the acceptance criterion "Monitoring remains
transparent" concrete; it does not change its wording. Related: briefs 05
revision (trusted support resources), 08 revision (legal and Play
review), 10 (age bands, deletion), 11 (enforcement feedback, visible
rules, paused devices), 13 (device states, collection gating), 14 FR-1a
(the child-device disclosure is never paywalled), 17 IC-7 item 3
(disclosure version recorded at pairing).

### Child transparency surface (normative)

The agent has one transparency surface, reachable from the agent's home
screen, from its ongoing notification, and from the blocking screen
(brief 11). It is available in every device state and on every plan.

(a) **Visible presence.** While any monitoring or enforcement is active,
    the agent shows a **persistent, non-dismissable ongoing
    notification** ("Family Safety is active on this phone") and keeps a
    **normal launcher icon** with its real name. The agent is never
    hidden, renamed, or disguised. Tapping the notification opens the
    transparency surface. This is also a Google Play requirement for
    monitoring tools: **verify current Play stalkerware /
    `IsMonitoringTool` policy wording** before implementation and before
    every release (brief 08 revision). Where Android itself lets the
    user hide the notification (notification permission denied on
    Android 13+, user-dismissable ongoing notifications on newer
    versions), the agent keeps the launcher icon and the in-app status,
    shows the notification again when it can, and does not treat this as
    tampering.

(b) **"What your parent can see" screen**, written per age band
    (`under_6`, `6_8`, `9_12`, `13_15`, `16_17`; brief 10) in `mk`, `sq`
    and `en`, wording reviewed with a child-safety specialist (brief 09
    revision gate). It lists **each data type actually collected on this
    device**, derived from the current policy document's `collection`
    section and the granted permissions, never a generic list:
    -   app usage (which apps, for how long, when);
    -   website names (domains), **only if `collection.domains = on`**,
        with the plain statement that pages, searches and messages are
        not seen;
    -   blocked attempts (apps; websites as counts per rule when domain
        collection is off);
    -   limit thresholds reached (75 %, 90 %, 100 %);
    -   permission changes (for example Usage Access or VPN turned off);
    -   clock and time-zone changes;
    -   help requests and reports, only what the child chooses to send
        (brief 05 revision).
    For each type the screen states **who receives it** (the family's
    parents by role: Owner and CoParent; Guardians see reports and
    alerts but not the text of help requests, briefs 05 and 10),
    **how long it is kept** (the family's effective retention, brief 14
    Q9, shown as a number of days), and that **support staff may see it
    only if a parent grants access** for a support request (brief 15
    B-4). It also says what is never collected: message or notification
    text, keystrokes, screen content, passwords, location.

(c) **Every active rule** that affects the child, rendered from the rule
    type in the child's language (brief 11 "Privacy and security notes";
    brief 17 IC-10). Hidden rules are not possible.

(d) **Current status**, one of: active; paused (with until when);
    inactive_by_plan ("Monitoring is paused for this device. Your parent
    can turn it back on."); "Rules may be out of date" (no successful
    policy check for 24 h, brief 11); being removed (brief 10 revision).
    Granted and missing permissions are shown next to it.

(e) **How to stop monitoring**, stated honestly: the child can turn off
    Usage Access, VPN, overlay or notification access in Android
    Settings, or uninstall the app; a button opens the matching Settings
    page. The text says "**Your parent can see this** (in the Family Safety app, as a gap in monitoring)" (reported as a
    monitoring gap, never as zero usage, and never followed by automatic
    escalation, brief 11). No discouraging, threatening or shaming text.

(f) **Disclosure versioning.** The disclosure content has a
    `disclosureVersion` per language. Pairing completes only after the
    device has shown the disclosure and the device user has acknowledged
    it; the device sends the version shown and accepted, and the backend
    records it per device with the time (brief 17 IC-7 item 3; pairing
    ADR). When a **new data type** becomes collected on the device (for
    example `collection.domains` turned on, notification counts, a new
    event type) or the disclosure changes materially, the agent shows
    the disclosure again **before** collecting that type and records the
    new version; collection of the new type starts only after it was
    shown. The parent dashboard shows the recorded version per device.
    The acknowledgement records awareness; whether it plays any role in
    the lawful basis is decided by the legal review (brief 08 revision).

### Play policy check (2026-12-01)

A check of Google Play Help Center pages on 2026-12-01 (not of the full
Developer Policy Center text) found: apps that monitor another person are
allowed only if designed and marketed exclusively for parents monitoring
their children (or enterprise management); monitoring apps must declare
the `isMonitoringTool` manifest metadata flag (for this product
`child_monitoring`) in every version code on every track; they must show
a persistent notification at all times while running and a unique icon
that clearly identifies the app; and they must disclose the monitoring
functionality in the Play store description. Item (a) above covers the
notification and the icon; the manifest flag and the store-listing
disclosure are on the brief 08 revision Play checklist. The wording is
re-verified against the Developer Policy Center before implementation
and before every release.

### Who may pause

Still open (section above; brief 11 open question 1). The recommended
default above is the privacy reviewer's.

### Review log

-   2026-12: privacy review changes applied.
