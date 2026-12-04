"""Administrator's commands for one organisation's login server.

    NLIP_IAM_DIR=... NLIP_TRAIL_LOGIN_DIR=... python -m nlip_trail.iam_admin migrate
    ... python -m nlip_trail.iam_admin enrol IDENTITY PUBLIC_KEY KEY_ID   (prints the credential)
    ... python -m nlip_trail.iam_admin revoke IDENTITY

The same revocation can be done in nlip-iam's admin page (Agent keys, untick "good").
"""

import json
import os
import sys


def main(argv: list[str]) -> int:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "nlip_trail.iam_settings")
    import django
    django.setup()
    from django.core.management import call_command

    command = argv[0]
    if command == "migrate":
        call_command("migrate", verbosity=0, interactive=False)
    elif command == "enrol":
        from nlip_trail.iam_app.views import enrol
        print(json.dumps(enrol(argv[1], argv[2], argv[3],
                               float(argv[4]) if len(argv) > 4 else 86400.0)))
    elif command == "revoke":
        from nlip_trail.iam_app.models import AgentKey
        changed = AgentKey.objects.filter(identity=argv[1]).update(good=False)
        print(f"revoked {changed} key(s) of {argv[1]}")
        return 0 if changed else 1
    else:
        raise SystemExit(f"unknown command {command}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
