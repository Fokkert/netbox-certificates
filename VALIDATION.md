# Validation

The release target is NetBox 4.7.6. GitHub Actions runs the NetBox suite with Python 3.12 and 3.13, PostgreSQL 16 and Redis 7. The publishing workflow requires both integration jobs and the distribution checks to succeed.

| Local verification | Result |
| --- | --- |
| Standalone tests | 137 passed |
| NetBox integration tests | 139 passed |
| Browser checks | 88 passed across 22 pages, two viewport widths and two themes |
| Django migration consistency | No missing plugin migrations |

The browser checks used synthetic inventory in a local NetBox instance at 390 and 1440 pixels. They covered settings, alert rules, object actions, X.509 extensions and history tabs. The development checkout lacks generated NetBox documentation assets, which causes a Django static directory warning.

Production data, live SMTP delivery, webhook receivers, Mattermost and external certificate endpoints are outside this test environment. Verify deployment-specific access, trust and delivery with a controlled destination.
