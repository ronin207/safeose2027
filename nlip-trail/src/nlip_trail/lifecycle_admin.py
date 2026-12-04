"""Administrator's commands of the third plan, for one organisation's login server.

    NLIP_IAM_DIR=... NLIP_TRAIL_LOGIN_DIR=... python -m nlip_trail.lifecycle_admin migrate
    ... python -m nlip_trail.lifecycle_admin code IDENTITY        (prints a one-time enrolment code)
    ... python -m nlip_trail.lifecycle_admin recover IDENTITY     (revokes every key, prints a code)
    ... python -m nlip_trail.lifecycle_admin revoke IDENTITY
    ... python -m nlip_trail.lifecycle_admin record IDENTITY      (prints the keys and what happened)

These run on the login server's own machine. None of them is offered over the network.
"""

import json
import os
import sys


def main(argv: list[str]) -> int:
    os.environ["DJANGO_SETTINGS_MODULE"] = "nlip_trail.lifecycle_settings"
    import django
    django.setup()
    from django.core.management import call_command

    from nlip_trail.core import Refused

    command = argv[0]
    if command == "migrate":
        call_command("migrate", verbosity=0, interactive=False)
        return 0
    from nlip_trail.iam_app.models import AgentKey
    from nlip_trail.lifecycle_app.models import KeyEvent
    from nlip_trail.lifecycle_app.views import lifecycle
    try:
        if command == "code":
            print(lifecycle().issue_code(argv[1]))
        elif command == "recover":
            print(lifecycle().recover(argv[1]))
        elif command == "revoke":
            changed = lifecycle().revoke(argv[1])
            print(f"revoked {changed} key(s) of {argv[1]}")
            return 0 if changed else 1
        elif command == "record":
            events = {e.kid: {"reason": e.reason, "at": e.at}
                      for e in KeyEvent.objects.filter(identity=argv[1]).order_by("-id")}
            print(json.dumps([{"kid": row.kid, "good": row.good, "event": events.get(row.kid),
                               "credential": row.credential}
                              for row in AgentKey.objects.filter(identity=argv[1]).order_by("id")]))
        else:
            raise SystemExit(f"unknown command {command}")
    except Refused as refusal:
        print(f"refused: {refusal.code}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
