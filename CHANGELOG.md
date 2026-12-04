# Changelog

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
