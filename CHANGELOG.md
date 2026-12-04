# Changelog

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
