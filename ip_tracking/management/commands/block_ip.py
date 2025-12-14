# ip_tracking/management/commands/block_ip.py
from django.core.management.base import BaseCommand
from django.contrib.auth import get_user_model
from ip_tracking.models import BlockedIP
import argparse


class Command(BaseCommand):
    help = 'Block or unblock IP addresses'
    
    def add_arguments(self, parser):
        parser.add_argument(
            'ip_address',
            type=str,
            help='IP address to block/unblock'
        )
        parser.add_argument(
            '--reason',
            type=str,
            default='',
            help='Reason for blocking the IP'
        )
        parser.add_argument(
            '--unblock',
            action='store_true',
            help='Unblock the IP instead of blocking it'
        )
        parser.add_argument(
            '--user',
            type=str,
            help='Username of admin performing the action'
        )
    
    def handle(self, *args, **options):
        ip_address = options['ip_address']
        reason = options['reason']
        unblock = options['unblock']
        username = options['user']
        
        User = get_user_model()
        user = None
        if username:
            try:
                user = User.objects.get(username=username)
            except User.DoesNotExist:
                self.stdout.write(
                    self.style.ERROR(f'User "{username}" not found')
                )
                return
        
        if unblock:
            # Unblock the IP
            blocked_ip = BlockedIP.objects.filter(ip_address=ip_address).first()
            if blocked_ip:
                blocked_ip.is_active = False
                blocked_ip.save()
                self.stdout.write(
                    self.style.SUCCESS(f'IP {ip_address} has been unblocked')
                )
            else:
                self.stdout.write(
                    self.style.WARNING(f'IP {ip_address} was not found in blocked list')
                )
        else:
            # Block the IP
            blocked_ip, created = BlockedIP.objects.update_or_create(
                ip_address=ip_address,
                defaults={
                    'reason': reason,
                    'is_active': True,
                    'blocked_by': user
                }
            )
            
            if created:
                self.stdout.write(
                    self.style.SUCCESS(f'IP {ip_address} has been blocked')
                )
            else:
                self.stdout.write(
                    self.style.SUCCESS(f'IP {ip_address} blocking status updated')
                )