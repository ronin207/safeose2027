from django.apps import AppConfig


class AgentKeysConfig(AppConfig):
    name = "nlip_trail.iam_app"
    label = "agentkeys"
    verbose_name = "Agent keys (nlip-trail)"
    default_auto_field = "django.db.models.BigAutoField"
