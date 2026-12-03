# Security, Privacy, and Compliance -- Project Brief

## Purpose

Protect child and family data and ensure monitoring is transparent,
proportionate, and lawful.

## Product requirements

-   Clear disclosure on the child device describing what is collected.
-   Appropriate parent authorization and age-appropriate child
    awareness.
-   Data minimization: collect only what each feature needs.
-   No passwords, keystrokes, private message bodies, or raw packet
    payloads.
-   Parent MFA and secure device pairing.
-   Role-based access and audit trail.
-   Encryption in transit and at rest.
-   Configurable retention, export, and deletion.
-   Documented incident response and vulnerability reporting.

## Platform compliance

Review current Android SDK requirements, Google Play policies for Usage
Access, VPNService, package visibility, foreground services, and
child-directed apps. Validate any Device Owner / Android Enterprise
design separately.

## Legal review

Before deployment, obtain legal and data-protection review for the
jurisdictions where the product will be used, including North Macedonia
and any target markets. Confirm lawful basis, parental authority, child
rights, retention, cross-border processing, and vendor contracts.

## Acceptance criteria

A privacy impact assessment, data-flow diagram, threat model, retention
schedule, and permission rationale are approved before production
release.

## Revision 2026-12: legal and platform review items (privacy review)

Added 2026-12-01 by solution-architect, applying the security/privacy
review of the briefs. Additions only; the text above stays normative.
This section lists what the "Legal review" and "Platform compliance"
above must cover at minimum, now that briefs 10–17 exist. Where another
brief says "subject to the brief 08 legal review", it refers to these
items. Release gates: brief 09 revision.

### Legal and data-protection review (minimum scope)

1.  **Lawful basis and roles**: the lawful basis for each processing
    purpose (parent account, child monitoring, enforcement, alerts,
    billing, support, analytics); controller and processor roles (the
    family as instructing party, us, each vendor).
2.  **Child rights by age band** (`under_6` … `16_17`, brief 10):
    information duties, the child-facing notice and its acknowledgement
    (brief 01 revision (f): whether the acknowledgement plays any role in
    the lawful basis), teen notice, and whether the `16_17` (and possibly
    `13_15`) band needs a child self-pause (brief 01 open question
    2026-12, brief 11 open question 1).
3.  **Age thresholds** for digital consent and related rules in North
    Macedonian, Albanian and Kosovo law (and each later market).
4.  **Joint parental authority**: rights of a second parent; what an
    Owner may do alone (for example removing a co-parent, brief 10
    privacy review), and how separated parents are handled.
5.  **Consent for reading usage and network data from the device**
    where ePrivacy-style rules on terminal-equipment access apply.
6.  **DPIA**: mandatory before production (monitoring of children is
    high-risk processing); it covers every data type in the brief 01
    transparency surface and the threat model.
7.  **Retention schedule**, including backup persistence (deleted data
    stays in encrypted backups for up to 35 days, brief 16 OPS-7), the
    brief 14 Q9 rule (min of parent setting and plan window, 30-day
    buffer, 13-month hard cap), child-request retention (brief 05
    revision), audit and billing records.
8.  **Cross-border processing** for families in North Macedonia,
    Albania and Kosovo when hosting is in an EU region (brief 16
    OPS-13), and the transfer instruments needed.
9.  **Processor list** with region, sub-processors, DPA and transfer
    analysis for each: hosting, email provider, FCM / Google (US
    transfer; web push and device wake-ups), payment provider (a Merchant
    of Record is a **separate controller**, named in the privacy notice,
    brief 14), helpdesk, monitoring/error tracking, domain-classification
    provider (brief 04 revision), Google Play Console vitals.
10. **Law-enforcement requests and break-glass**: who decides, how the
    family is told unless the law forbids it (brief 15 B-4).

### Google Play review (minimum scope, re-checked before every release)

-   Monitoring-tool / stalkerware policy: `isMonitoringTool` manifest
    flag (`child_monitoring`) in every version code, persistent
    notification while running, unique identifying icon, monitoring
    disclosed in the store description (brief 01 revision).
-   `VpnService` declaration and permitted use (parental control).
-   `QUERY_ALL_PACKAGES` / package visibility justification (brief 02).
-   Foreground-service types and their declarations on Android 14+.
-   `SYSTEM_ALERT_WINDOW` (overlay) and background activity launch
    restrictions for the blocking screen (brief 11 spike P1).
-   Families policy and child-directed status.
-   Data safety form, kept accurate per release.
-   "The child app sells nothing" (brief 14 R-1).
-   AccessibilityService and Device Admin declarations only if those
    research rows ever return (brief 11; Device Admin is removed, and
    AccessibilityService is not in MVP).
-   Prominent disclosure screens and permission rationale texts.

### Acceptance criteria additions

-   The DPIA, the data-flow diagram (including the classification
    provider and FCM), the processor list with regions and DPAs, and the
    permission rationale are approved before production release.

### Review log

-   2026-12: privacy review changes applied.
