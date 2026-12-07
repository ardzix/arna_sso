"""Explicit, idempotent operator registration. Never rotates an existing secret."""

import os
import re
import secrets
from pathlib import Path
from uuid import UUID

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from authentication.models import SSOAllowedRedirectURI, ServiceAccount
from authentication.smart_home_proof import MEMBERSHIP_AUDIENCE, MEMBERSHIP_SCOPE, SMART_HOME_CLIENT_ID


class Command(BaseCommand):
    help = "Register reviewed Smart Home callbacks and a dedicated membership service."

    def add_arguments(self, parser):
        parser.add_argument("--callback", action="append", required=True)
        parser.add_argument("--client-id", default="arna-smart-home-membership")
        parser.add_argument("--credential-output", required=True)
        scope = parser.add_mutually_exclusive_group(required=True)
        scope.add_argument("--organization")
        scope.add_argument("--global-service", action="store_true")
        parser.add_argument("--tenant")

    def handle(self, *args, **options):
        client = options["client_id"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", client):
            raise CommandError("Invalid service client ID.")
        try:
            organization = UUID(options["organization"]) if options.get("organization") else None
            tenant = UUID(options["tenant"]) if options.get("tenant") else None
        except ValueError as exc:
            raise CommandError("Organization and tenant must be verified UUIDs.") from exc
        if tenant and not organization:
            raise CommandError("Tenant-scoped service requires an organization.")
        destination = Path(options["credential_output"]).resolve()
        wrote = False
        try:
            with transaction.atomic():
                account = ServiceAccount.objects.select_for_update().filter(client_id=client).first()
                if account and (not account.is_active or account.scopes != [MEMBERSHIP_SCOPE]
                    or account.audiences != [MEMBERSHIP_AUDIENCE] or account.organization_id != organization
                    or account.tenant_id != tenant):
                    raise CommandError("Existing service registration differs; no secret or grant was changed.")
                for callback in options["callback"]:
                    row, created = SSOAllowedRedirectURI.objects.get_or_create(client_id=SMART_HOME_CLIENT_ID,
                        redirect_uri=callback, defaults={"is_active": True, "notes": "Reviewed Smart Home callback"})
                    if not created and not row.is_active:
                        raise CommandError("A callback is revoked; explicit operator review is required.")
                if account:
                    self.stdout.write("Registration unchanged. Use the existing authoritative service credential.")
                    return
                secret = secrets.token_urlsafe(48)
                account = ServiceAccount(name="Smart Home current membership", client_id=client,
                    scopes=[MEMBERSHIP_SCOPE], audiences=[MEMBERSHIP_AUDIENCE], organization_id=organization, tenant_id=tenant)
                account.set_client_secret(secret)
                account.save()
                destination.parent.mkdir(parents=True, exist_ok=True)
                descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                wrote = True
                with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                    output.write("ARNA_IAM_CLIENT_ID=" + client + "\nARNA_IAM_CLIENT_SECRET=" + secret + "\n")
        except Exception:
            if wrote:
                destination.unlink(missing_ok=True)
            raise
        self.stdout.write("Smart Home callback and dedicated service registered. Credential written privately; values omitted.")
