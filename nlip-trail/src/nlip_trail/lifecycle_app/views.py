"""The lifecycle operations of the third plan, served by the login server.

``DjangoStore`` keeps the same records as ``nlip_trail.lifecycle.MemoryStore``,
in the login server's database, beside the second plan's ``AgentKey`` table.
Because the second plan's status answer reads ``AgentKey.good``, a key that was
rotated or recovered is reported as revoked by the next answer.
"""

import json
import time

from django.conf import settings
from django.db import IntegrityError, transaction
from django.http import HttpRequest, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from nlip_trail.core import Key, Refused
from nlip_trail.iam_app.models import AgentKey
from nlip_trail.lifecycle import CODE_LIFETIME, OPERATIONS, Lifecycle

from .models import EnrolmentCode, KeyEvent, UsedRequest

_anchor: Key | None = None


class DjangoStore:
    def key(self, kid: str):
        row = AgentKey.objects.filter(kid=kid).first()
        if row is None:
            return None
        event = KeyEvent.objects.filter(kid=kid).order_by("id").first()
        return {"identity": row.identity, "credential": row.credential, "good": row.good,
                "reason": event.reason if event else (None if row.good else "administrator")}

    def good_kids(self, identity: str) -> list[str]:
        return list(AgentKey.objects.filter(identity=identity, good=True)
                    .values_list("kid", flat=True))

    def known_identity(self, identity: str) -> bool:
        return AgentKey.objects.filter(identity=identity).exists()

    def add_code(self, digest: str, identity: str, purpose: str, expires: float) -> None:
        EnrolmentCode.objects.create(digest=digest, identity=identity, purpose=purpose,
                                     expires=expires)

    def code(self, digest: str):
        row = EnrolmentCode.objects.filter(digest=digest).first()
        if row is None:
            return None
        return {"identity": row.identity, "purpose": row.purpose, "expires": row.expires,
                "used": row.used_at is not None}

    def use_request(self, jti: str, until: float, now: float) -> None:
        UsedRequest.objects.filter(until__lte=now).delete()
        try:
            with transaction.atomic():
                UsedRequest.objects.create(jti=jti, until=until)
        except IntegrityError as error:
            raise Refused("replayed", "lifecycle request already used") from error

    def issue_with_code(self, digest: str, now: float, kid: str, identity: str,
                        cred: dict) -> None:
        with transaction.atomic():  # a refusal below undoes the use of the code
            used = EnrolmentCode.objects.filter(
                digest=digest, used_at__isnull=True, expires__gt=now).update(used_at=now)
            if used != 1:
                raise Refused("code_used")
            if AgentKey.objects.filter(kid=kid).exists():
                raise Refused("key_reused")
            unrevoked = list(AgentKey.objects.filter(identity=identity, good=True))
            if any(now < row.credential["exp"] for row in unrevoked):
                raise Refused("already_enrolled")  # a key that is still live
            for row in unrevoked:  # expired, never revoked: retired now (policy 2)
                AgentKey.objects.filter(pk=row.pk, good=True).update(good=False)
                KeyEvent.objects.create(kid=row.kid, identity=identity, reason="expired",
                                        at=now)
            AgentKey.objects.create(identity=identity, kid=kid, credential=cred, good=True)
            EnrolmentCode.objects.filter(identity=identity, used_at__isnull=True).update(
                used_at=now)  # one use ends every code for the name

    def renew(self, kid: str, cred: dict) -> None:
        if AgentKey.objects.filter(kid=kid, good=True).update(credential=cred) != 1:
            raise Refused("credential_revoked")

    def rotate(self, old_kid: str, new_kid: str, identity: str, cred: dict,
               now: float) -> None:
        with transaction.atomic():
            if AgentKey.objects.filter(kid=old_kid, good=True).update(good=False) != 1:
                raise Refused("credential_revoked")
            if AgentKey.objects.filter(kid=new_kid).exists():
                raise Refused("key_reused")
            KeyEvent.objects.create(kid=old_kid, identity=identity, reason="rotated", at=now)
            AgentKey.objects.create(identity=identity, kid=new_kid, credential=cred, good=True)

    def revoke_identity(self, identity: str, reason: str, now: float) -> int:
        with transaction.atomic():
            kids = list(AgentKey.objects.filter(identity=identity, good=True)
                        .values_list("kid", flat=True))
            AgentKey.objects.filter(kid__in=kids, good=True).update(good=False)
            for kid in kids:
                KeyEvent.objects.create(kid=kid, identity=identity, reason=reason, at=now)
            EnrolmentCode.objects.filter(identity=identity, used_at__isnull=True).update(
                used_at=now)  # codes issued earlier die with the keys
            return len(kids)


def lifecycle() -> Lifecycle:
    global _anchor
    if _anchor is None:
        _anchor = Key.from_pem(settings.NLIP_TRAIL_ANCHOR.read_bytes())
    options = getattr(settings, "NLIP_TRAIL_LIFECYCLE", {})
    return Lifecycle(settings.NLIP_TRAIL_ORG, _anchor, DjangoStore(), clock=time.time,
                     cred_lifetime=float(options.get("credential_seconds", 86400.0)),
                     code_lifetime=float(options.get("code_seconds", CODE_LIFETIME)))


@csrf_exempt
@require_POST
def operation(request: HttpRequest, op: str) -> JsonResponse:
    """Only what an agent may ask for. Issuing a code, recovery and revocation
    are the administrator's and are not reachable from the network."""
    if op not in OPERATIONS:
        return JsonResponse({"error": "unknown operation"}, status=404)
    try:
        payload = json.loads(request.body or b"{}")
        if not isinstance(payload, dict):
            raise Refused("malformed", "body must be an object")
        answer = lifecycle().handle(op, payload)
    except Refused as refusal:
        return JsonResponse({"error": refusal.code}, status=403)
    except (ValueError, KeyError):
        return JsonResponse({"error": "malformed"}, status=400)
    return JsonResponse(answer)
