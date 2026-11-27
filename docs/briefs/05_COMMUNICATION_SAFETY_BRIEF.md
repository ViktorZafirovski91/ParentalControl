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
