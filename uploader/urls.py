from django.urls import path
from . import views

urlpatterns = [
    path('upload_js/', views.upload_js, name='upload_js'),
    path('check_js/', views.check_js, name='check_js'),
]
