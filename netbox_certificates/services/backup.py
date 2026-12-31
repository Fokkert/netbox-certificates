"""Authorization for administrative object imports."""
from django.core.exceptions import PermissionDenied


class BackupError(ValueError):
    pass


def require_backup_user(user):
    if not user.is_active or not user.is_superuser:
        raise PermissionDenied("Service and group imports require a NetBox superuser.")
