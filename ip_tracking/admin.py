# ip_tracking/admin.py
from django.contrib import admin
from django.utils.html import format_html
from .models import RequestLog, BlockedIP, SuspiciousIP


@admin.register(RequestLog)
class RequestLogAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'path', 'method', 'status_code', 'country', 'city', 'timestamp')
    list_filter = ('method', 'status_code', 'country', 'timestamp')
    search_fields = ('ip_address', 'path', 'user_agent')
    readonly_fields = ('timestamp', 'response_time')
    date_hierarchy = 'timestamp'
    
    fieldsets = (
        ('Request Details', {
            'fields': ('ip_address', 'path', 'method', 'user_agent')
        }),
        ('Response Details', {
            'fields': ('status_code', 'response_time', 'timestamp')
        }),
        ('Geolocation', {
            'fields': ('country', 'city', 'country_code', 'latitude', 'longitude', 'isp')
        }),
        ('User', {
            'fields': ('user',)
        }),
    )


@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'reason', 'is_active', 'created_at', 'blocked_by')
    list_filter = ('is_active', 'created_at')
    search_fields = ('ip_address', 'reason')
    actions = ['activate', 'deactivate']
    
    def activate(self, request, queryset):
        queryset.update(is_active=True)
    activate.short_description = "Activate selected IP blocks"
    
    def deactivate(self, request, queryset):
        queryset.update(is_active=False)
    deactivate.short_description = "Deactivate selected IP blocks"


@admin.register(SuspiciousIP)
class SuspiciousIPAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'get_reason_display', 'is_active', 'request_count', 'detected_at')
    list_filter = ('reason', 'is_active', 'detected_at')
    search_fields = ('ip_address', 'description')
    readonly_fields = ('detected_at', 'request_count')
    
    actions = ['mark_as_resolved']
    
    def mark_as_resolved(self, request, queryset):
        queryset.update(is_active=False)
    mark_as_resolved.short_description = "Mark selected suspicious IPs as resolved"