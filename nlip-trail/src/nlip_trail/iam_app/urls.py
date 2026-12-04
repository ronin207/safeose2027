"""nlip-iam's own routes (admin, OAuth, login) plus the agent-key operations."""

from django.urls import path
from nlipiam.urls import urlpatterns as iam_urlpatterns

from . import views

urlpatterns = [path("nlip-trail/<str:op>", views.operation), *iam_urlpatterns]
