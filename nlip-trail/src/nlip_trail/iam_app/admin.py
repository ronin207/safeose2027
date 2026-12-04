from django.contrib import admin

from .models import AgentKey, Cancellation


@admin.register(AgentKey)
class AgentKeyAdmin(admin.ModelAdmin):
    list_display = ("identity", "kid", "good", "created")
    list_editable = ("good",)
    readonly_fields = ("identity", "kid", "credential", "created")


admin.site.register(Cancellation)
