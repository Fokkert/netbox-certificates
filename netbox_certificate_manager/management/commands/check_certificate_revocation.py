from django.core.management.base import BaseCommand
from ...models import Certificate
from ...services.revocation import check


class Command(BaseCommand):
    help = "Run enabled revocation checks using local issuers and configured outbound policy."

    def handle(self, *args, **options):
        for cert in Certificate.objects.select_related("parent_certificate").iterator(chunk_size=100):
            check(cert)
