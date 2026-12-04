"""Under the third plan a key that stopped being good stays that way (policy 5).
The second plan's admin page lets "good" be ticked again, so that page is
replaced here by one where a key can be revoked and nothing else."""

from django.contrib import admin

from nlip_trail.iam_app.models import AgentKey

from .models import EnrolmentCode, KeyEvent

admin.site.unregister(AgentKey)


@admin.register(AgentKey)
class AgentKeyAdmin(admin.ModelAdmin):
    list_display = ("identity", "kid", "good", "created")
    readonly_fields = ("identity", "kid", "credential", "good", "created")
    actions = ["revoke"]

    @admin.action(description="Revoke the selected keys for good")
    def revoke(self, request, queryset) -> None:
        import time
        for row in queryset.filter(good=True):
            if AgentKey.objects.filter(pk=row.pk, good=True).update(good=False):
                KeyEvent.objects.create(kid=row.kid, identity=row.identity,
                                        reason="administrator", at=time.time())
                EnrolmentCode.objects.filter(identity=row.identity,
                                             used_at__isnull=True).update(used_at=time.time())

    def has_add_permission(self, request) -> bool:
        return False

    def has_delete_permission(self, request, obj=None) -> bool:
        return False


@admin.register(EnrolmentCode, KeyEvent)
class ReadOnly(admin.ModelAdmin):
    def has_add_permission(self, request) -> bool:
        return False

    def has_change_permission(self, request, obj=None) -> bool:
        return False

    def has_delete_permission(self, request, obj=None) -> bool:
        return False
