# Communication Safety -- Project Brief

## Purpose

Offer limited, privacy-preserving awareness of communication-app use
without claiming access to private conversations.

## Supported MVP capabilities

-   Report usage duration for supported messaging applications.
-   Optionally report notification counts and timestamps after explicit
    Notification Listener access.
-   Avoid storing notification bodies, message text, contact names,
    OTPs, or other sensitive content.
-   Provide parent guidance and age-appropriate safety resources.

## Advanced integrations

Conversation-content analysis is only in scope where an official
provider API or user-authorized export explicitly permits it, or within
a browser experience controlled by the product. Review provider terms,
child-consent requirements, and applicable law before implementing an
integration.

## Non-goals

No keylogging, covert capture, accessibility scraping, notification-text
harvesting, or attempts to access third-party app databases or decrypt
end-to-end encrypted messages.

## Acceptance criteria

-   Feature is optional and permission status is visible.
-   Metadata collection is minimized and documented.
-   The product never implies that notification counts represent all
    messages.

## Revision 2026-12

Additions only; the purpose, capabilities, non-goals, and acceptance
criteria above stay normative. These features are **child-initiated and
visible**: the child decides what is sent, sees exactly what is sent,
and nothing is captured from other apps. Related: briefs 10 (age bands),
12 (alert types `child.help_request`, `child.interaction_report`,
`child.check_in_response`), 07 (parent screens).

### Child-facing safety education

-   An "Online safety" section in the agent with short, age-band-based
    content (brief 10 bands) in mk, sq, en: cyberbullying, online
    strangers, sharing personal information, suspicious links (ties to
    brief 04 phishing education), asking for help.
-   Later: scenarios and short quizzes; answers stay on the device and
    are not reported to parents (education, not assessment).
-   Parent counterpart: conversation guides per age band in the
    dashboard.

### "I need help" and reporting a suspicious interaction

-   A clearly visible "I need help" action in the agent (home screen and
    blocking screen).
-   The child chooses:
    1.  **See help now**: trusted support resources (below), shown
        immediately, without notifying anyone.
    2.  **Tell my parent**: sends a `child.help_request` (urgent) to the
        family's parents, optionally with a picklist reason ("someone is
        bothering me", "I saw something upsetting", "someone asked for
        photos or personal information", "other") and an optional short
        message written by the child (max 500 characters).
    3.  **Report something that happened**: `child.interaction_report`
        with the same picklist, optional app name chosen by the child
        from their app list, optional short message.
-   Before sending, the child sees the exact content that will be sent
    and to whom, and can cancel. After sending, the agent confirms and
    shows the resources again.
-   No automatic attachments: no screenshots, screen recordings,
    notification text, contacts, or messages are added. Location is not
    collected.
-   Requests are queued offline (Room) with client event ID, event time,
    time zone, and schema version, and sent when online; the child sees
    "will be sent when you're online".
-   The parent sees the request in the inbox (brief 12) with guidance on
    how to respond calmly.

### Safety check-in

-   A parent can send a check-in ("How are you doing online?"); the
    child answers with simple options ("All good", "I'd like to talk",
    "Not now") or ignores it. The answer is a `child.check_in_response`.
    At most one open check-in per child; no repeated nagging (max one
    per day).
-   Later: scheduled check-ins chosen by the parent and visible to the
    child.

### Trusted support resources

-   Curated per market (North Macedonia, Albania, Kosovo and others as
    added) and language: local emergency number, child helplines,
    online-abuse reporting services. Each entry has a verified source and
    review date; contents are verified before release and re-checked
    every 6 months. No entry is invented or unverified.
-   Shown to the child without parent involvement, so a child whose
    concern involves a family member can still reach help.

### Privacy and safety notes

-   Child messages are child-authored content: stored encrypted at rest,
    visible only to family parents with view rights, never used for
    analytics, never logged, retained per brief 08 (superseded by the Privacy review 2026-12 retention bullet) (default 12 months,
    deletable by the parent).
-   No inference about the child from education usage.
-   Wording reviewed with a child-safety specialist before release.

### Additional non-goals (unchanged rules restated)

-   No monitoring of conversations to detect bullying or grooming.
-   No accessibility scraping or notification-text harvesting to
    "verify" a report.
-   No covert or automatic triggering of help requests.

### Classification

| Item | Class |
|---|---|
| "I need help" with resources, help request, interaction report | MVP |
| Trusted support resources (curated, verified) | MVP |
| Age-based safety tips (static content) | MVP |
| Safety check-in (parent-initiated) | Later (Phase 2) |
| Scenarios and quizzes, scheduled check-ins, parent safety checklists | Later |
| Safety incident history view | Later |

### Open questions for the product owner

1.  **Child free-text message in help requests.** Default: allowed,
    max 500 characters, optional.
2.  **Markets for the first resource list.** Default: North Macedonia
    and Albania, in mk, sq, en.

### Privacy review 2026-12

Added 2026-12-01 by solution-architect, applying the security/privacy
review of the briefs. It extends "Trusted support resources" and
supersedes the retention bullet of "Privacy and safety notes" above;
everything else above stays normative. Related: briefs 01 revision
(transparency surface), 03 revision, 10 (roles), 11 (domain decision
step 0, enforcement feedback), 12 (delivery), 15 B-3 (Tier 3), 17 IC-8
and IC-13.

**Trusted support resources (normative additions)**

-   The list is **compiled into the agent** for each market and language
    (updated by app release after re-verification), so showing it needs
    no network call that could reveal that the child opened it.
-   **Never observed**: opening the list or any resource creates no
    event, no alert, no counter, no log line and no analytics record.
    The domains and phone numbers on the list are never observed or
    counted by the VPN (brief 03 revision) and never classified (brief 04
    revision).
-   **Never blocked**: no rule, preset, downtime window, emergency
    setting or allowlist-only mode can block a resource domain or the
    resource screen (brief 11 domain decision step 0; the agent and the
    dialer are essential apps).
-   **Always reachable** from the agent's home screen, the blocking
    screen and the transparency surface (brief 01 revision), in every
    device state (active, paused, `inactive_by_plan`, being removed) and
    on every plan.

**Help requests and reports (normative additions)**

-   **Recipients named**: the confirmation screen names who will see the
    request by role ("Your parents (account owner and co-parent) will see
    your message"), never by a generic "your family".
-   **Who sees what**: Owner and CoParent see the reason and the
    child-written text. Guardians (R2, brief 10) see only that a request
    exists (type, child, time), never the reason or the text.
-   **Retention** (supersedes "default 12 months" above): the
    child-written text is deleted **90 days after a parent acknowledged
    the request**, or **6 months after it was sent if it was never
    acknowledged**; the reason code and timestamps are kept **12
    months**; a parent with view rights can delete the request earlier.
    The child is told this retention on the confirmation screen and on
    the transparency surface. Brief 14 Q9 plan trims never shorten or
    extend it.
-   **Never elsewhere**: the text is never shown to support staff, not
    even with a Tier 3 grant (brief 15 B-3), and never appears in push,
    email, logs, metrics, traces or analytics (brief 12, brief 17
    IC-13).
-   **Device side**: the queued request is deleted from Room as soon as
    the server answers `accepted` or `duplicate` (brief 17 IC-8); its
    content is never written to Logcat or any log.
-   **No push flooding**: at most 3 urgent pushes per child per hour per
    recipient; further requests in that hour are folded into one
    follow-up push, while each request still appears in the inbox at
    once (brief 12).

### Review log

-   2026-12: privacy review changes applied.
