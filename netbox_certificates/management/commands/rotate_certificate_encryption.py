"""Rotate only this application's ciphertext under the configured active key."""
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from ...models import PrivateKey, Bundle, AlertChannel
from ...activity import PrivateKeyAccessRecord
from ...services.encryption import rotate_ciphertext, PrivateKeyEncryptionError


class Command(BaseCommand):
    help = "Verify or rotate encrypted fields. Keep previous keys and a verified backup."

    def add_arguments(self, parser):
        parser.add_argument("--previous-key-file", help="Protected file containing the previous key; never logged.")
        parser.add_argument("--apply", action="store_true", help="Write verified ciphertext; otherwise dry-run.")

    def handle(self, *args, **options):
        from pathlib import Path
        from ...services.encryption import rotation_keys
        previous = Path(options["previous_key_file"]).read_text().strip() if options["previous_key_file"] else None
        token = rotation_keys.set([previous] if previous else [])
        try:
            return self.rotate(options)
        finally:
            rotation_keys.reset(token)

    def rotate(self, options):
        count = 0
        for model, fields in ((PrivateKey, ("encrypted_material",)), (Bundle, ("encrypted_archive",)),
            (AlertChannel, ("smtp_password_encrypted", "webhook_url_encrypted", "webhook_headers_encrypted", "mattermost_token_encrypted"))):
            for pk in model.objects.order_by("pk").values_list("pk", flat=True).iterator(chunk_size=200):
                try:
                    with transaction.atomic():
                        obj = model.objects.select_for_update().get(pk=pk)
                        updates = []
                        for field in fields:
                            value = getattr(obj, field)
                            if not value:
                                continue
                            rotated = rotate_ciphertext(value.encode("ascii") if isinstance(value,str) else value)
                            setattr(obj, field, rotated.decode("ascii") if isinstance(value,str) else rotated)
                            updates.append(field)
                        if updates:
                            count += 1
                            if options["apply"]:
                                obj.save(update_fields=updates)
                                PrivateKeyAccessRecord.objects.create(key_id=pk if model is PrivateKey else 0,
                                    key_name=f"{model.__name__} {pk}", actor="system", operation="encryption_rotation", result="success")
                                from ...services.events import emit
                                emit("rotation_completed",obj)
                except PrivateKeyEncryptionError as exc:
                    PrivateKeyAccessRecord.objects.create(key_id=pk if model is PrivateKey else 0,
                        key_name=f"{model.__name__} {pk}", actor="system", operation="encryption_rotation", result="failed", response_status=500)
                    raise CommandError("Rotation stopped: protected data could not be verified. Retain all configured keys; rerun after correcting configuration.") from exc
        self.stdout.write(f"{'Rotated' if options['apply'] else 'Verified'} {count} protected objects.")
