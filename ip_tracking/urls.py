# ip_tracking/urls.py
from django.urls import path
from . import views

urlpatterns = [
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('logs/', views.logs_view, name='logs'),
    path('blocked-ips/', views.blocked_ips_view, name='blocked_ips'),
    path('suspicious-ips/', views.suspicious_ips_view, name='suspicious_ips'),
    path('analytics/', views.analytics_view, name='analytics'),
    path('health/', views.health_check, name='health_check'),
]