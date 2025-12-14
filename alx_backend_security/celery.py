# celery.py (in your project directory)
import os
from celery import Celery

# Set the default Django settings module
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'your_project.settings')

app = Celery('your_project')

# Using a string here means the worker doesn't have to serialize
# the configuration object to child processes.
app.config_from_object('django.conf:settings', namespace='CELERY')

# Load task modules from all registered Django app configs.
app.autodiscover_tasks()


# For Task 4: Schedule the anomaly detection task to run hourly
from celery.schedules import crontab

app.conf.beat_schedule = {
    'detect-anomalous-ips-hourly': {
        'task': 'ip_tracking.tasks.detect_anomalous_ips',
        'schedule': crontab(minute=0, hour='*/1'),  # Run every hour
    },
    'update-geolocation-daily': {
        'task': 'ip_tracking.tasks.update_geolocation_cache',
        'schedule': crontab(minute=0, hour=0),  # Run daily at midnight
    },
    'cleanup-old-logs-weekly': {
        'task': 'ip_tracking.tasks.cleanup_old_logs',
        'schedule': crontab(minute=0, hour=0, day_of_week='sunday'),  # Run weekly
    },
}