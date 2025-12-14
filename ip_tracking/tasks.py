# ip_tracking/tasks.py
from celery import shared_task
from django.utils import timezone
from datetime import timedelta
from .models import RequestLog, SuspiciousIP
from django.db.models import Count
import logging

logger = logging.getLogger(__name__)


@shared_task
def detect_anomalous_ips():
    """
    Celery task to detect anomalous IP activity (Task 4).
    Runs hourly to flag suspicious IPs.
    """
    logger.info("Starting anomaly detection task")
    
    # Time range: last 1 hour
    one_hour_ago = timezone.now() - timedelta(hours=1)
    
    # Task 4: Detect IPs exceeding 100 requests/hour
    high_volume_ips = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago
    ).values('ip_address').annotate(
        request_count=Count('id')
    ).filter(request_count__gt=100)
    
    for ip_data in high_volume_ips:
        ip_address = ip_data['ip_address']
        count = ip_data['request_count']
        
        SuspiciousIP.objects.update_or_create(
            ip_address=ip_address,
            reason=SuspiciousIP.SuspicionReason.HIGH_REQUEST_VOLUME,
            defaults={
                'description': f'High request volume: {count} requests in the last hour',
                'is_active': True,
                'request_count': count,
                'detected_at': timezone.now()
            }
        )
        logger.info(f"Flagged IP {ip_address} for high volume: {count} requests")
    
    # Task 4: Detect IPs accessing sensitive paths
    sensitive_paths = ['/admin/', '/login/', '/wp-admin/', '/phpmyadmin/', '/api/auth/']
    
    for path in sensitive_paths:
        suspicious_access = RequestLog.objects.filter(
            timestamp__gte=one_hour_ago,
            path__contains=path
        ).values('ip_address').annotate(
            access_count=Count('id')
        ).filter(access_count__gt=5)  # More than 5 accesses to sensitive path
        
        for access_data in suspicious_access:
            ip_address = access_data['ip_address']
            count = access_data['access_count']
            
            SuspiciousIP.objects.update_or_create(
                ip_address=ip_address,
                reason=SuspiciousIP.SuspicionReason.SENSITIVE_PATH_ACCESS,
                defaults={
                    'description': f'Multiple accesses ({count}) to sensitive path {path} in the last hour',
                    'is_active': True,
                    'request_count': count,
                    'detected_at': timezone.now()
                }
            )
            logger.info(f"Flagged IP {ip_address} for suspicious access to {path}")
    
    # Detect multiple failed logins (status code 401/403)
    failed_logins = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago,
        path__contains='/login',
        status_code__in=[401, 403]
    ).values('ip_address').annotate(
        failed_count=Count('id')
    ).filter(failed_count__gt=3)  # More than 3 failed login attempts
    
    for login_data in failed_logins:
        ip_address = login_data['ip_address']
        count = login_data['failed_count']
        
        SuspiciousIP.objects.update_or_create(
            ip_address=ip_address,
            reason=SuspiciousIP.SuspicionReason.MULTIPLE_FAILED_LOGINS,
            defaults={
                'description': f'Multiple failed login attempts ({count}) in the last hour',
                'is_active': True,
                'request_count': count,
                'detected_at': timezone.now()
            }
        )
        logger.info(f"Flagged IP {ip_address} for {count} failed login attempts")
    
    # Clean up old suspicious IPs (older than 7 days)
    week_ago = timezone.now() - timedelta(days=7)
    old_suspicious = SuspiciousIP.objects.filter(
        detected_at__lt=week_ago,
        is_active=True
    )
    
    deactivated_count = old_suspicious.update(is_active=False)
    logger.info(f"Deactivated {deactivated_count} old suspicious IPs")
    
    return {
        'high_volume_ips_detected': high_volume_ips.count(),
        'sensitive_access_detected': sum(1 for _ in sensitive_paths),
        'failed_logins_detected': failed_logins.count(),
        'old_ips_deactivated': deactivated_count
    }


@shared_task
def update_geolocation_cache():
    """
    Task to update geolocation cache for frequently seen IPs.
    """
    from django.core.cache import cache
    import requests
    
    # Get IPs with frequent requests in last 24 hours
    yesterday = timezone.now() - timedelta(days=1)
    
    frequent_ips = RequestLog.objects.filter(
        timestamp__gte=yesterday
    ).values('ip_address').annotate(
        count=Count('id')
    ).filter(count__gt=10).order_by('-count')[:100]
    
    for ip_data in frequent_ips:
        ip_address = ip_data['ip_address']
        
        # Skip local IPs
        if ip_address in ['127.0.0.1', 'localhost', '::1']:
            continue
        
        # Update cache by making new API call
        try:
            response = requests.get(
                f'http://ip-api.com/json/{ip_address}',
                timeout=3
            )
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('status') == 'success':
                    geolocation_data = {
                        'country': data.get('country', 'Unknown'),
                        'city': data.get('city', 'Unknown'),
                        'country_code': data.get('countryCode', 'UNK'),
                        'latitude': data.get('lat'),
                        'longitude': data.get('lon'),
                        'isp': data.get('isp', 'Unknown'),
                    }
                    
                    cache_key = f'geolocation_{ip_address}'
                    cache.set(cache_key, geolocation_data, 86400)  # 24 hours
        except Exception as e:
            logger.error(f"Failed to update geolocation for {ip_address}: {e}")
    
    return {'ips_updated': len(frequent_ips)}


@shared_task
def cleanup_old_logs():
    """
    Task to clean up old request logs (keep 30 days).
    """
    from django.db import connection
    
    month_ago = timezone.now() - timedelta(days=30)
    
    # Delete logs older than 30 days
    deleted_count, _ = RequestLog.objects.filter(
        timestamp__lt=month_ago
    ).delete()
    
    # Vacuum the database table (SQLite specific, remove for other databases)
    if 'sqlite3' in connection.settings_dict['ENGINE']:
        with connection.cursor() as cursor:
            cursor.execute('VACUUM')
    
    logger.info(f"Cleaned up {deleted_count} old request logs")
    return {'logs_deleted': deleted_count}