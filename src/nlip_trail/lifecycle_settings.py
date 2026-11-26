"""The second plan's login-server settings plus the lifecycle app (third plan).

Selected with DJANGO_SETTINGS_MODULE=nlip_trail.lifecycle_settings; the second
plan's own settings and files are unchanged. ``lifecycle.json`` in the
organisation's directory may set ``credential_seconds`` and ``code_seconds``.
"""

import json

from .iam_settings import *  # noqa: F401,F403
from .iam_settings import DATABASES, INSTALLED_APPS, LOGIN_DIR

INSTALLED_APPS = [*INSTALLED_APPS, "nlip_trail.lifecycle_app"]
ROOT_URLCONF = "nlip_trail.lifecycle_app.urls"
# One writer at a time from the first statement of a transaction, so "use the
# code, then issue the key" cannot interleave with another redemption.
DATABASES["default"]["OPTIONS"] = {"transaction_mode": "IMMEDIATE", "timeout": 20}
_options = LOGIN_DIR / "lifecycle.json"
NLIP_TRAIL_LIFECYCLE = json.loads(_options.read_text()) if _options.exists() else {}
