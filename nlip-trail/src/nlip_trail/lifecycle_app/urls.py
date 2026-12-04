"""The second plan's routes plus the lifecycle operations of the third."""

from django.urls import path

from nlip_trail.iam_app.urls import urlpatterns as second_plan

from . import views

urlpatterns = [path("nlip-trail-lifecycle/<str:op>", views.operation), *second_plan]
