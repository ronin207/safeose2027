from django.apps import AppConfig


class AgentLifecycleConfig(AppConfig):
    name = "nlip_trail.lifecycle_app"
    label = "agentlifecycle"
    verbose_name = "Agent key lifecycle (nlip-trail, third plan)"
    default_auto_field = "django.db.models.BigAutoField"
