# Disable the plugin

Back up PostgreSQL, the configuration and the encryption key. Stop integrations that depend on the plugin. Stop the NetBox web and RQ services before editing configuration.

1. Remove `netbox_certificates` from `PLUGINS` and its entry from `PLUGINS_CONFIG`.
2. Remove `netbox-certificates` from `local_requirements.txt` and uninstall it from the NetBox virtual environment.
3. Run `manage.py check` and restart the web and worker services.

Uninstalling the Python distribution leaves database records intact. Retain the original encryption key for recovery.
