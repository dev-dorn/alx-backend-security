# ip_tracking/middleware.py
import time
import json
from django.core.cache import cache
from django.http import HttpResponseForbidden, JsonResponse
from django.utils import timezone
from django.contrib.auth.models import AnonymousUser
from .models import RequestLog, BlockedIP, SuspiciousIP
from django.contrib.auth import get_user_model
import requests
from datetime import timedelta


class IPTrackingMiddleware:
    """
    Comprehensive middleware for IP tracking, blocking, geolocation, and logging.
    Handles Tasks 0, 1, 2, and helps with Task 4.
    """
    
    def __init__(self, get_response):
        self.get_response = get_response
        self.sensitive_paths = ['/admin/', '/login/', '/wp-admin/', '/phpmyadmin/']
    
    def __call__(self, request):
        # Start timer for response time
        start_time = time.time()
        
        # Get client IP address
        ip_address = self.get_client_ip(request)
        
        # Task 1: Check if IP is blocked
        if self.is_ip_blocked(ip_address):
            # Log blocked attempt
            self.log_request(
                request, 
                ip_address, 
                403, 
                time.time() - start_time,
                is_blocked=True
            )
            return HttpResponseForbidden(
                "Access Denied: Your IP address has been blocked."
            )
        
        # Process the request
        response = self.get_response(request)
        
        # Calculate response time
        response_time = time.time() - start_time
        
        # Task 0 & 2: Log the request with geolocation
        self.log_request(request, ip_address, response.status_code, response_time)
        
        return response
    
    def get_client_ip(self, request):
        """
        Extract client IP address from request, handling proxies.
        """
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR')
        
        # Handle IPv6 loopback
        if ip == '::1':
            ip = '127.0.0.1'
        
        return ip
    
    def is_ip_blocked(self, ip_address):
        """
        Check if IP is in the blocked list (Task 1).
        Uses cache for performance.
        """
        cache_key = f'blocked_ip_{ip_address}'
        is_blocked = cache.get(cache_key)
        
        if is_blocked is None:
            is_blocked = BlockedIP.objects.filter(
                ip_address=ip_address, 
                is_active=True
            ).exists()
            # Cache for 5 minutes
            cache.set(cache_key, is_blocked, 300)
        
        return is_blocked
    
    def log_request(self, request, ip_address, status_code, response_time, is_blocked=False):
        """
        Log request details to database with geolocation (Tasks 0 & 2).
        """
        # Skip logging for certain paths if needed
        if self.should_skip_logging(request.path):
            return
        
        # Get geolocation data (Task 2)
        geolocation_data = self.get_geolocation(ip_address)
        
        # Get user if authenticated
        user = request.user if not isinstance(request.user, AnonymousUser) else None
        
        # Create the log entry
        RequestLog.objects.create(
            ip_address=ip_address,
            path=request.path,
            method=request.method,
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
            status_code=403 if is_blocked else status_code,
            response_time=response_time,
            country=geolocation_data.get('country'),
            city=geolocation_data.get('city'),
            country_code=geolocation_data.get('country_code'),
            latitude=geolocation_data.get('latitude'),
            longitude=geolocation_data.get('longitude'),
            isp=geolocation_data.get('isp'),
            user=user
        )
    
    def get_geolocation(self, ip_address):
        """
        Get geolocation data for IP address (Task 2).
        Uses cache to avoid excessive API calls (24 hours cache).
        """
        # Skip private/local IPs
        if ip_address in ['127.0.0.1', 'localhost', '::1']:
            return {
                'country': 'Local',
                'city': 'Local',
                'country_code': 'LOCAL',
                'latitude': None,
                'longitude': None,
                'isp': 'Local Network'
            }
        
        cache_key = f'geolocation_{ip_address}'
        cached_data = cache.get(cache_key)
        
        if cached_data:
            return cached_data
        
        try:
            # Using ip-api.com (free tier, no API key required)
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
                        'region': data.get('regionName', 'Unknown'),
                        'timezone': data.get('timezone', 'Unknown'),
                    }
                    
                    # Cache for 24 hours (Task 2 requirement)
                    cache.set(cache_key, geolocation_data, 86400)
                    return geolocation_data
        except (requests.RequestException, json.JSONDecodeError) as e:
            print(f"Geolocation error for {ip_address}: {e}")
        
        # Return default data on error
        default_data = {
            'country': 'Unknown',
            'city': 'Unknown',
            'country_code': 'UNK',
            'latitude': None,
            'longitude': None,
            'isp': 'Unknown',
        }
        cache.set(cache_key, default_data, 3600)  # Cache error for 1 hour
        return default_data
    
    def should_skip_logging(self, path):
        """
        Determine if we should skip logging for certain paths.
        """
        # Skip logging for static/media files
        skip_paths = ['/static/', '/media/', '/favicon.ico']
        return any(path.startswith(skip_path) for skip_path in skip_paths)
    
    def check_suspicious_activity(self, ip_address, path):
        """
        Check for suspicious activity patterns (helps with Task 4).
        """
        # Check for sensitive path access
        is_sensitive = any(sensitive_path in path for sensitive_path in self.sensitive_paths)
        
        if is_sensitive:
            # Check recent access to sensitive paths
            recent_access = RequestLog.objects.filter(
                ip_address=ip_address,
                path__in=self.sensitive_paths,
                timestamp__gte=timezone.now() - timedelta(minutes=5)
            ).count()
            
            if recent_access > 3:
                self.flag_suspicious_ip(
                    ip_address, 
                    SuspiciousIP.SuspicionReason.SENSITIVE_PATH_ACCESS,
                    f"Multiple accesses to sensitive path {path} within 5 minutes"
                )