# Website Classification and Safety -- Project Brief

## Purpose

Classify observable domains and identify known malicious or
age-inappropriate destinations.

## Classification dimensions

-   Malware and phishing
-   Adult content
-   Gambling
-   Dating
-   Violence
-   Drugs
-   Social media
-   Messaging
-   Gaming
-   Education
-   News
-   Unknown / unclassified

## Detection sources

Combine curated parent-managed rules, reputable domain-reputation
services, and a maintained internal classification catalogue. Record
provider, update time, category, confidence, and reason.

## Risk engine

Use explainable rules rather than opaque scores alone. Example signals
include a known phishing classification, a parent-blocked category, or
repeated access to a flagged domain. Do not infer harmful intent from a
single domain visit.

## Parent actions

Review, allow, block where technically supported, or dismiss an alert.
Keep an audit trail of policy changes.

## Acceptance criteria

-   Every alert includes a reason and source.
-   False positives can be reported and overridden by an authorized
    parent.
-   Unknown domains are not automatically described as dangerous.
-   Classification data is refreshed and versioned.
