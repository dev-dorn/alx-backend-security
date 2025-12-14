# ip_tracking/models.py
from django.db import models
from django.utils import timezone
from django.contrib.auth.models import User
import json


class RequestLog(models.Model):
    """Model to store request logs with IP addresses (Task 0 & 2)"""
    ip_address = models.GenericIPAddressField()
    timestamp = models.DateTimeField(auto_now_add=True)
    path = models.CharField(max_length=500)
    method = models.CharField(max_length=10, default='GET')
    user_agent = models.TextField(blank=True, null=True)
    status_code = models.IntegerField(default=200)
    response_time = models.FloatField(default=0.0)  # in seconds
    
    # Geolocation fields (Task 2)
    country = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)
    country_code = models.CharField(max_length=10, blank=True, null=True)
    latitude = models.DecimalField(max_digits=9, decimal_places=6, null=True, blank=True)
    longitude = models.DecimalField(max_digits=9, decimal_places=6, null=True, blank=True)
    isp = models.CharField(max_length=200, blank=True, null=True)
    
    # User info if authenticated
    user = models.ForeignKey(
        User, 
        on_delete=models.SET_NULL, 
        null=True, 
        blank=True
    )
    
    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['ip_address', 'timestamp']),
            models.Index(fields=['timestamp']),
            models.Index(fields=['country']),
            models.Index(fields=['path']),
        ]
        verbose_name = "Request Log"
        verbose_name_plural = "Request Logs"
    
    def __str__(self):
        return f"{self.ip_address} - {self.path} - {self.timestamp}"


class BlockedIP(models.Model):
    """Model to store blocked IP addresses (Task 1)"""
    ip_address = models.GenericIPAddressField(unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    reason = models.TextField(blank=True, null=True)
    is_active = models.BooleanField(default=True)
    blocked_by = models.ForeignKey(
        User, 
        on_delete=models.SET_NULL, 
        null=True, 
        blank=True,
        related_name='blocked_ips'
    )
    
    class Meta:
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['is_active']),
        ]
    
    def __str__(self):
        return f"{self.ip_address} - {self.reason[:50] if self.reason else 'No reason'}"


class SuspiciousIP(models.Model):
    """Model to store suspicious IP addresses (Task 4)"""
    class SuspicionReason(models.TextChoices):
        HIGH_REQUEST_VOLUME = 'high_volume', 'High Request Volume'
        SENSITIVE_PATH_ACCESS = 'sensitive_path', 'Sensitive Path Access'
        MULTIPLE_FAILED_LOGINS = 'failed_logins', 'Multiple Failed Logins'
        OTHER = 'other', 'Other'
    
    ip_address = models.GenericIPAddressField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    reason = models.CharField(
        max_length=50,
        choices=SuspicionReason.choices,
        default=SuspicionReason.OTHER
    )
    description = models.TextField(blank=True, null=True)
    is_active = models.BooleanField(default=True)
    request_count = models.IntegerField(default=0)
    detected_at = models.DateTimeField()
    
    class Meta:
        verbose_name = "Suspicious IP"
        verbose_name_plural = "Suspicious IPs"
        indexes = [
            models.Index(fields=['ip_address', 'is_active']),
            models.Index(fields=['detected_at']),
        ]
        unique_together = ['ip_address', 'reason']
    
    def __str__(self):
        return f"{self.ip_address} - {self.get_reason_display()}"