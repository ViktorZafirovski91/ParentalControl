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
