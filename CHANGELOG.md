# Changelog

## 2.4.0 — 2026-12-12

- Fix SMTP initialization on NetBox 4.7.6. Report delivery stages, network errors, TLS verification failures and SMTP status codes in test results and delivery logs.
- Supply the correct parent model for certificate authority and template journal and changelog pages. Keep authorized downloads and bundle exports available across tabs.
- Separate Monitoring and Notifications on saved objects. Each tab shows the global default and effective value and resets independently.
- Move public PEM below Tags for certificates and CSRs. Add structured X.509 extension views, including visible matches for a private key.
- Move Logs to Administration, separate finding counts from actions and remove the footer frame from plugin forms.
- Complete plugin metadata and update setup, upgrade and operator guides.

Upgrade existing 2.x installations in place and keep the same encryption key. No schema migration was added.

## 2.3.0 — 2026-12-04

- Fix the real health-scan POST failing with UnboundLocalError on populated inventories.
- Use NetBox 4.7 theme variables for cards, hover states, navigation and text in light/dark mode.
- Show and validate only the selected alert channel's destination fields; preserve inactive credentials.
- Record test sends alongside scheduled alert deliveries. Include safe SMTP response codes and actionable failure guidance without storing server text or credentials.
- Replace duplicate activity menu entries with one General > Logs page for findings, service/revocation checks, deliveries and key access. Existing URLs redirect there.
- Restore public certificate and CSR PEM material on their main pages. Move useful metadata and extension details there and remove the Advanced Extensions tab. Private-key material remains protected.
- Redesign Overview below the existing top cards with an action queue, expiration schedule, compact check activity and status sidebar.
- Restyle HTML email in black and green, remove generic review/generated text, add the NetBox object ID, and format timestamps as YYYY-MM-DD HH:MM:SS.
- Test NetBox 4.7.6 on Python 3.12 as well as 3.13.

Upgrade existing 2.x installations in place; keep the same encryption key. No new database migration is required for 2.2.0 to 2.3.0.

## 2.2.0 — 2026-12-04

- Use spaced, separated table rows in the dashboard expiration widget and list all
  upcoming entries rather than stopping at eight.
- Rename contact labels to Requester while preserving field identifiers and relationships.
- Replace settings navigation with clickable cards, plain-language explanations,
  grouped controls and a table of default checks and alert switches.
- Offer fixed dropdown choices for RSA sizes, processing intervals and list limits.
- Remove configurable network policy. Internal/private endpoints no longer need an
  allowlist; connection timeouts, TLS options, DNS pinning and metadata-address
  protections remain. The upgrade migration removes only the retired policy field.
- Consolidate activity under General into Checks and Alerts & Access, with independent
  pagination and column preferences. Remove the settings audit history link.
- Let entry rows wrap and keep Remove buttons readable. Restore requester and
  monitoring fields omitted by the old service editor.
- Use NetBox 4.7.6 as the test target for this and subsequent releases.

Upgrade existing 2.x installations in place and run migrations. Keep the existing
inventory and encryption key; no export/reimport is required.

## 2.1.0 — 2026-12-04

- Rename the top-level menu to SSL Certificates, with Overview, Import Objects
  and Generate CSR in General. Remove the duplicate Health Findings menu entry.
- Replace JSON configuration editors with typed monitoring controls, network-policy
  fields, recipient/URL/header rows, alert-rule selectors and CSR template fields.
- Refresh Overview with quick actions, collapsible filters and configurable finding
  columns. Extend all native inventory tables, including authorities and templates,
  with optional model attributes and consistent acronym labels. Activity histories
  also support configurable columns. Remove duplicate owner/comment controls.
- Keep encrypted credentials out of table columns and enforce material-download
  permissions when displaying public material.

Existing 2.0.0 installations upgrade in place; no inventory reset is needed.
Production workflow acceptance remains a separate user review.

## 2.0.0 — 2026-12-04

Breaking replacement release: internal Python/Django application is now
`netbox_certificates`. Export and reimport data; retire the legacy schema before
installation. The distribution remains `netbox-certificates`.

Only `encryption_key` is accepted in plugin configuration. Monitoring master
switches and outbound network policy move into NetBox settings. No NetBox URL is
required. Key rotation reads the previous key from a protected file during
maintenance. Adds legacy schema checks and replacement instructions.

## 1.0.0 — 2026-12-04

New independent application and schema derived from the Apache-2.0 legacy
v1.9.2 source. Adds logical CAs, CSR templates, requested contacts, metadata and
lifecycle fields, stable shared-key bundles, optional revocation monitoring,
multi-URL service checks, Mattermost transport, keyring rotation, constrained
outbound networking and automated release validation.

Includes native inventory tabs, per-object monitoring controls, signed revocation
verification with fallback, operational Event Rules, audit/history, bounded delivery
and network controls, and isolated installation alongside the legacy plugin.
Legacy release history remains in its original repository.
