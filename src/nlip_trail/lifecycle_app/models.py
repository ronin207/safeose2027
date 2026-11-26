from django.db import models


class EnrolmentCode(models.Model):
    """A one-time code an administrator created for one identity (policy 1).
    Only the digest of the code is kept."""

    digest = models.CharField(max_length=64, unique=True)
    identity = models.CharField(max_length=200)
    purpose = models.CharField(max_length=16)
    expires = models.FloatField()
    used_at = models.FloatField(null=True, blank=True)

    def __str__(self) -> str:
        return f"{self.purpose} code for {self.identity} ({'used' if self.used_at else 'unused'})"


class KeyEvent(models.Model):
    """Why and when a key stopped being good: rotated, recovered or administrator.
    Rows are only ever added. Receivers are told "revoked" in every case."""

    kid = models.CharField(max_length=64)
    identity = models.CharField(max_length=200)
    reason = models.CharField(max_length=16)
    at = models.FloatField()

    def __str__(self) -> str:
        return f"{self.identity} {self.kid[:8]} {self.reason}"


class UsedRequest(models.Model):
    """A renewal or rotation request that was acted on, so it works once."""

    jti = models.CharField(max_length=120, unique=True)
    until = models.FloatField()
