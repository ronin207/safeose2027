"""Settings that extend NLIP's development login server (nlip-iam, commit 7b9fa9c)
with the agent-key app, without changing its files.

Environment:
  NLIP_IAM_DIR          path to nlip-iam's ``nlipiam`` directory
  NLIP_TRAIL_LOGIN_DIR  this organisation's own directory: database, signing key,
                        Django secret and OIDC key. One directory per organisation.

nlip-iam's settings read ``oidc.key`` from the working directory and ship a fixed
SECRET_KEY and a committed OIDC key; none of those are used here.
"""

import os
import sys
from pathlib import Path

LOGIN_DIR = Path(os.environ["NLIP_TRAIL_LOGIN_DIR"]).resolve()
sys.path.insert(0, str(Path(os.environ["NLIP_IAM_DIR"]).resolve()))
os.chdir(LOGIN_DIR)  # so nlip-iam's settings open this organisation's oidc.key

from nlipiam.settings import *  # noqa: E402,F401,F403

SECRET_KEY = (LOGIN_DIR / "django-secret").read_text().strip()
DEBUG = False
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
INSTALLED_APPS = [*INSTALLED_APPS, "nlip_trail.iam_app"]  # noqa: F405
ROOT_URLCONF = "nlip_trail.iam_app.urls"
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3",
                         "NAME": LOGIN_DIR / "db.sqlite3"}}
NLIP_TRAIL_ORG = (LOGIN_DIR / "org").read_text().strip()
NLIP_TRAIL_ANCHOR = LOGIN_DIR / "anchor.pem"
NLIP_TRAIL_LOGIN_DIR = LOGIN_DIR
