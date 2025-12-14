# ip_tracking/views.py
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from ratelimit.decorators import ratelimit
from ratelimit.exceptions import Ratelimited
from .models import RequestLog, BlockedIP, SuspiciousIP
from django.core.paginator import Paginator
import json


@ratelimit(key='ip', rate='5/m', method='POST', block=True)
@csrf_exempt
def login_view(request):
    """
    Login view with rate limiting (Task 3).
    5 requests per minute for anonymous users.
    """
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        
        user = authenticate(request, username=username, password=password)
        
        if user is not None:
            login(request, user)
            messages.success(request, 'Login successful!')
            return redirect('dashboard')
        else:
            messages.error(request, 'Invalid credentials')
    
    return render(request, 'login.html')


@login_required
@ratelimit(key='user', rate='10/m', block=True)
def dashboard(request):
    """
    Dashboard view with rate limiting (Task 3).
    10 requests per minute for authenticated users.
    """
    # Get recent logs for the current user's IP
    recent_logs = RequestLog.objects.filter(
        ip_address=request.META.get('REMOTE_ADDR')
    ).order_by('-timestamp')[:10]
    
    context = {
        'user': request.user,
        'recent_logs': recent_logs,
        'ip_address': request.META.get('REMOTE_ADDR'),
    }
    
    return render(request, 'dashboard.html', context)


@login_required
def logs_view(request):
    """
    View to display request logs (paginated).
    """
    logs_list = RequestLog.objects.all().order_by('-timestamp')
    paginator = Paginator(logs_list, 50)  # 50 logs per page
    
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)
    
    return render(request, 'logs.html', {'page_obj': page_obj})


@login_required
def blocked_ips_view(request):
    """
    View to display and manage blocked IPs.
    """
    blocked_ips = BlockedIP.objects.filter(is_active=True).order_by('-created_at')
    return render(request, 'blocked_ips.html', {'blocked_ips': blocked_ips})


@login_required
def suspicious_ips_view(request):
    """
    View to display suspicious IPs.
    """
    suspicious_ips = SuspiciousIP.objects.filter(is_active=True).order_by('-created_at')
    return render(request, 'suspicious_ips.html', {'suspicious_ips': suspicious_ips})


@require_http_methods(["GET"])
def health_check(request):
    """
    Simple health check endpoint.
    """
    return JsonResponse({
        'status': 'healthy',
        'service': 'ip_tracking',
        'timestamp': timezone.now().isoformat()
    })


@login_required
def analytics_view(request):
    """
    Analytics view showing geolocation data.
    """
    # Get top countries
    top_countries = RequestLog.objects.exclude(
        country__isnull=True
    ).values('country', 'country_code').annotate(
        count=models.Count('id')
    ).order_by('-count')[:10]
    
    # Get recent suspicious activity
    recent_suspicious = SuspiciousIP.objects.filter(
        is_active=True
    ).order_by('-created_at')[:10]
    
    context = {
        'top_countries': top_countries,
        'recent_suspicious': recent_suspicious,
        'total_logs': RequestLog.objects.count(),
        'total_blocked': BlockedIP.objects.filter(is_active=True).count(),
    }
    
    return render(request, 'analytics.html', context)


def handler403(request, exception=None):
    """
    Custom 403 handler for rate limiting and IP blocking.
    """
    if isinstance(exception, Ratelimited):
        return render(request, '403_ratelimit.html', status=403)
    return render(request, '403.html', status=403)