"""Selective-disclosure integration at the existing NLIP security hooks.

The forwarding model receives only the shared task. Recipient context is exposed
to local application code separately; it is never concatenated into model input.
The service opens and verifies the exact original before its handler can act.
"""
from __future__ import annotations

import secrets

from nlip_sdk import NLIPMessage

from . import core, privacy
from .extension import TrailExtension


class PrivacyExtension(TrailExtension):
    supports_privacy = True
    def __init__(self, *, enc_key=None, disclosure_policy=None, **options):
        if options.get("mode", "full") != "full":
            raise ValueError("selective disclosure requires the full trail")
        super().__init__(**options)
        self.enc_key = enc_key
        self.disclosure_policy = disclosure_policy
        self._encryption_keys = {}
        self._contexts = {}
        self._originals = {}

    def hello(self, nonce):
        doc = super().hello(nonce)
        if self.enc_key is not None:
            doc["encryption"] = self.enc_key.binding(self.key, self.me, nonce, now=self.clock())
        return doc

    async def _prepare(self, hook, event):
        await super()._prepare(hook, event)
        if hook != "client_egress" or self.role != "user":
            return
        policy = self.disclosure_policy
        if policy is None:
            raise core.Refused("no_disclosure_policy")
        if self.discover is None:
            raise core.Refused("discovery_required", "encryption keys need authenticated discovery")
        # Fresh discovery on each request prevents retaining a stale encryption key.
        keys = {}
        for identity in [*policy.contexts, policy.service]:
            name = identity.partition("@")[0].casefold()
            if name not in self.endpoints:
                raise core.Refused("unknown_peer", identity)
            nonce = secrets.token_urlsafe(16)
            try:
                doc = await self.discover(name, nonce)
                cred, hello, binding = doc["cred"], doc["hello"], doc["encryption"]
                if not isinstance(binding, dict):
                    raise core.Refused("malformed", "encryption binding is not an object")
                core.check_shape(cred, "cred")
                core.check_shape(hello, "hello")
            except core.Refused:
                raise
            except Exception as error:
                raise core.Refused("encryption_discovery_failed", name) from error
            if self.trust.directory is not None:
                await self.trust.directory.refresh([(cred["org"], cred["kid"])])
            now = self.clock()
            creds = {cred["kid"]: cred}
            self.trust.verify(hello, "hello", "id", creds, now)
            if (hello["id"] != identity or hello["nonce"] != nonce
                    or hello["endpoint"] != self.endpoints[name]
                    or abs(hello["iat"] - now) > self.window):
                raise core.Refused("bad_hello", "encryption recipient or endpoint mismatch")
            pub = self.trust.resolve(identity, hello["kid"], creds, now,
                                     "service" if identity == policy.service else "peer")
            if binding.get("kid") != hello["kid"]:
                raise core.Refused("bad_enc_binding", "different signing key")
            keys[identity] = privacy.check_enc_binding(
                binding, pub, expect_id=identity, nonce=nonce, now=now)
        self._encryption_keys[event.session.id] = keys

    def _make_origin(self, event, bare, dest, now):
        sealed = privacy.seal_request(
            self.key, self.me, dest, bare.extract_text(language=None) or "",
            self.disclosure_policy, self._encryption_keys.pop(event.session.id), now=now,
            lifetime=self.origin_lifetime, rid=self._rid_hint.pop(event.session.id, None))
        # Preserve NLIP's session/control fields while replacing only application text.
        public = bare.model_copy(deep=True)
        public.content = sealed.public_text
        # Accept only a single text request. Extra application parts would otherwise
        # escape the configured disclosure policy.
        content = core.content_of(bare)
        if len(content["parts"]) != 1 or content["parts"][0]["format"] != "text":
            raise core.Refused("privacy_text_only")
        origin = self.key.sign("origin", {
            "rid": sealed.origin["rid"], "iss": self.me, "kid": self.key.kid,
            "aud": dest, "iat": now, "exp": sealed.origin["exp"],
            "content": core.content_of(public), "privacy": sealed.bundle})
        return origin, public

    def _ingress_extra(self, event, envelope, proof, origin, now):
        if envelope.get("grant") is not None:
            raise core.Refused("malformed", "unexpected grant")
        if origin is None or "privacy" not in origin:
            raise core.Refused("privacy_required")
        bundle = origin["privacy"]
        pub = self.trust.resolve(origin["iss"], origin["kid"],
                                 core.creds_by_kid(envelope["creds"]), now, "user")
        privacy.check_bundle(bundle, pub, now=now)
        inner = bundle["origin"]
        if any(inner[k] != origin[k] for k in ("rid", "iss", "kid", "aud", "iat", "exp")):
            raise core.Refused("privacy_origin_mismatch")
        if core.content_of(NLIPMessage.text(privacy.open_public(bundle))) != origin["content"]:
            raise core.Refused("privacy_origin_mismatch", "public text differs")
        if self.enc_key is None:
            raise core.Refused("no_enc_key", self.me)
        context = privacy.open_context(bundle, self.me, self.enc_key)
        original = None
        if self.role == "service":
            original = privacy.open_original(bundle, self.me, self.enc_key, pub)
        def commit():
            self._contexts[event.session.id] = context
            if original is not None:
                self._originals[event.session.id] = original
        return commit

    def local_context(self, session_id):
        """Recipient-only lines for local code, separate from forwarding model input."""
        return list(self._contexts.get(session_id, []))

    def _audit_private(self, session_id, origin):
        """Retain only this recipient's already-authorized disclosure locally."""
        bundle = origin["privacy"]
        inner = bundle["origin"]
        if self.role == "service":
            kind = privacy.KIND_ORIGINAL
        elif self.me in inner["contexts"]:
            kind = privacy.KIND_CONTEXT
        else:
            return None
        context = privacy._context(inner["rid"], inner["iss"], self.me, kind)
        opened = privacy._open_box(bundle["boxes"][self.me], context, self.enc_key)
        return {"recipient": self.me, "original": opened["original"],
                "openings": opened["openings"]}

    def describe(self, session_id):
        record = super().describe(session_id)
        original = self._originals.get(session_id)
        if original is not None:
            record["user_said"] = original.text
            record["original_verified"] = True
            record["disclosure_manifest"] = privacy.manifest(self._inbound[session_id].origin["privacy"]["origin"])
        return record

    def forget(self, session_id):
        super().forget(session_id)
        self._contexts.pop(session_id, None)
        self._originals.pop(session_id, None)
