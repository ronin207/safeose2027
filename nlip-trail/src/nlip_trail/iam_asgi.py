"""ASGI entry point: nlip-iam with the agent-key app, served by uvicorn over TLS."""

import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "nlip_trail.iam_settings")

from django.core.asgi import get_asgi_application  # noqa: E402

application = get_asgi_application()
