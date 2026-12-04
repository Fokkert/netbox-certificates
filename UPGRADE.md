# Installation and upgrades

This is a separate plugin, not an in-place upgrade of `netbox-certificates-plugin`.
Its app name is `netbox_certificate_manager`; never substitute that name into
the legacy plugin's migration records. Normal upgrades within this application
use `pip install --upgrade netbox-certificates`, `manage.py migrate`, static
collection and service restarts after verified backups.

No legacy transfer command, automatic data copy, cleanup SQL or removal script
is included. Production transfer and retirement need a separately verified plan.
Keep the old repository and release history intact.
