"""Disposable NetBox CI configuration; never use these credentials in production."""
import os

from netbox.configuration_testing import *  # noqa: F403

PLUGINS = ["netbox_certificate_manager"]
PLUGINS_CONFIG = {
    "netbox_certificate_manager": {
        "encryption_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    },
}

if os.environ.get("NBCERT_COEXIST") == "1":
    PLUGINS.append("netbox_certificates")
    PLUGINS_CONFIG["netbox_certificates"] = {"encryption_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}

if os.environ.get("NBCERT_TEST_DATABASE_TEMPLATE") == "netbox":
    # CI has already migrated this disposable database. Clone it into Django's
    # separate test database rather than applying NetBox's full graph twice.
    DATABASES["default"]["TEST"] = {"TEMPLATE": "netbox"}  # noqa: F405

DATABASES["default"]["HOST"] = os.environ.get("PGHOST", "localhost")
DATABASES["default"]["PASSWORD"] = os.environ.get("PGPASSWORD", "netbox")
for config in REDIS.values():
    config["HOST"] = os.environ.get("REDIS_HOST", "localhost")
DEVELOPER = True
