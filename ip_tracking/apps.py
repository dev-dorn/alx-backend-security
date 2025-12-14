# ip_tracking/apps.py
from django.apps import AppConfig


class IpTrackingConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'ip_tracking'
    
    def ready(self):
        """Import signals when app is ready."""
        try:
            import ip_tracking.signals
        except ImportError:
            pass