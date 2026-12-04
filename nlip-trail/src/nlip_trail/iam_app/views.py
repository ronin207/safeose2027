"""The login-server operations of the second plan, served by nlip-iam.

Each request builds ``nlip_trail.login.LoginServer`` from the database, so the
logic is exactly the code the in-process tests exercise, and a key revoked in
the admin page is reported as revoked by the next answer.

``token`` and ``key`` serve only the guidelines baseline (nlip_trail/wire.py):
nlip-iam at commit 7b9fa9c depends on Django, django-oauth-toolkit and
django-cors-headers and offers neither token exchange nor DPoP, so that baseline
needs them added here. The token operations of ``nlip_trail/actor.py`` are not
offered.
"""

import json

from django.conf import settings
from django.http import HttpRequest, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from nlip_trail.core import Key, Refused
from nlip_trail.login import LoginServer

from .models import AgentKey, Cancellation

OFFERED = ("keys", "status", "cancel", "token", "key")
_anchor: Key | None = None
_proofs_seen = None  # one replay memory per server process


def server() -> LoginServer:
    global _anchor
    if _anchor is None:
        _anchor = Key.from_pem(settings.NLIP_TRAIL_ANCHOR.read_bytes())
    core = LoginServer(settings.NLIP_TRAIL_ORG, _anchor)
    from nlip_trail.wire_audit import SignedJournal
    core.token_audit = SignedJournal(core.org, core.key,
                                    settings.NLIP_TRAIL_LOGIN_DIR / "audit-token")
    for row in AgentKey.objects.all():
        core.creds[row.kid] = row.credential
        if not row.good:
            core.revoked.add(row.kid)
    core.cancelled = set(Cancellation.objects.values_list("user", "rid"))
    global _proofs_seen
    if _proofs_seen is None:
        _proofs_seen = core._exchanged  # noqa: SLF001
    core._exchanged = _proofs_seen  # noqa: SLF001
    peers = settings.NLIP_TRAIL_LOGIN_DIR / "peers.json"
    if peers.exists():  # other organisations' login-server keys, set by the administrator
        core.peer_anchors = json.loads(peers.read_text())
    return core


def enrol(identity: str, pub: str, kid: str, lifetime: float = 86400.0) -> dict:
    """Administrator's action (used by the setup command)."""
    issuer = server()
    issuer.cred_lifetime = lifetime
    cred = issuer.enrol(identity, pub, kid)
    AgentKey.objects.update_or_create(kid=kid, defaults={"identity": identity,
                                                         "credential": cred, "good": True})
    return cred


@csrf_exempt
@require_POST
def operation(request: HttpRequest, op: str) -> JsonResponse:
    if op not in OFFERED:
        return JsonResponse({"error": "unknown operation"}, status=404)
    try:
        payload = json.loads(request.body or b"{}")
        if not isinstance(payload, dict):
            raise Refused("malformed", "body must be an object")
        core = server()
        answer = core.handle(op, payload)
        if op == "cancel":
            for user, rid in core.cancelled:
                Cancellation.objects.get_or_create(user=user, rid=rid)
    except Refused as refusal:
        return JsonResponse({"error": refusal.code}, status=403)
    except (ValueError, KeyError):
        return JsonResponse({"error": "malformed"}, status=400)
    return JsonResponse(answer)
