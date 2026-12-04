"""Policy 5: a key that stopped being good never becomes good again.

The rule is put in the database itself, so it also holds for the second plan's
administrator command (``iam_admin enrol``), which would otherwise set a revoked
key back to good. Seen on 24 November 2026.
"""

from django.db import migrations

FORWARD = """
CREATE TRIGGER nlip_trail_revoked_for_good
BEFORE UPDATE OF good ON agentkeys_agentkey
WHEN OLD.good = 0 AND NEW.good = 1
BEGIN
    SELECT RAISE(ABORT, 'nlip-trail: a revoked key cannot be made good again');
END;
"""


class Migration(migrations.Migration):
    dependencies = [("agentlifecycle", "0001_initial")]
    operations = [migrations.RunSQL(FORWARD, "DROP TRIGGER nlip_trail_revoked_for_good;")]
