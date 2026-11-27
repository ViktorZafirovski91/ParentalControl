# Angular Parent Dashboard -- Project Brief

## Purpose

Give parents a clear overview of a child's digital activity, safety
alerts, and configured limits.

## Main screens

1.  Overview: screen time, application usage, domain activity, device
    health.
2.  Applications: per-app duration, sessions, trends.
3.  Websites: observed domains, categories, timestamps, detection
    confidence.
4.  Alerts: severity, explanation, source, parent action.
5.  Parental policies: schedules, limits, category rules, exceptions.
6.  Devices: pairing, permissions, VPN status, last synchronization.
7.  Privacy and audit: collected data, retention, access history.

## Technology

Angular with standalone components, Signals for view state, RxJS for
asynchronous streams, typed API clients, and SignalR for live alert
updates.

## UX principles

-   Make missing permissions and monitoring gaps obvious.
-   Distinguish observed facts from estimates and classifications.
-   Avoid alarmist wording and unsupported conclusions.
-   Provide clear explanations for every alert and parent action.
-   Support mobile and desktop layouts and accessible controls.

## Acceptance criteria

A parent can pair a device, understand its monitoring status, inspect
daily/weekly reports, manage supported policies, and review alerts
without needing technical knowledge.
