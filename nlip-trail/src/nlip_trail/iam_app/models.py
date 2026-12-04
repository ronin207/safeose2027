from django.db import models


class AgentKey(models.Model):
    """One identity's key, as vouched for by this login server. Untick ``good``
    in the admin page to revoke it; services stop accepting it once the answer
    they remember (10 seconds by default) is gone."""

    identity = models.CharField(max_length=200)
    kid = models.CharField(max_length=64, unique=True)
    credential = models.JSONField()
    good = models.BooleanField(default=True)
    created = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.identity} ({'good' if self.good else 'revoked'})"


class Cancellation(models.Model):
    """A user's signed withdrawal of one request."""

    user = models.CharField(max_length=200)
    rid = models.CharField(max_length=64)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [("user", "rid")]

    def __str__(self) -> str:
        return f"{self.user} cancelled {self.rid}"
