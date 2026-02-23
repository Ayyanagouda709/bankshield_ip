from django.db import models
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.core.validators import MinValueValidator
from decimal import Decimal
import uuid
import random
import datetime
from django.utils import timezone

class UserManager(BaseUserManager):
    def create_user(self, account_number, email, password=None, **extra_fields):
        if not account_number:
            raise ValueError('Account number is required')
        if not email:
            raise ValueError('Email is required')
        
        email = self.normalize_email(email)
        user = self.model(account_number=account_number, email=email, **extra_fields)
        
        # Set a random password that the user will reset later
        if not password:
            password = self.make_random_password()
        
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, account_number, email, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        
        return self.create_user(account_number, email, password, **extra_fields)

class User(AbstractBaseUser, PermissionsMixin):
    account_number = models.CharField(max_length=20, unique=True)
    email = models.EmailField(unique=True)
    first_name = models.CharField(max_length=30)
    last_name = models.CharField(max_length=30)
    phone = models.CharField(max_length=15, blank=True)
    
    # Email verification fields
    email_verified = models.BooleanField(default=False)
    email_verification_token = models.UUIDField(default=uuid.uuid4, unique=True)
    pending_email = models.EmailField(blank=True, null=True)
    
    # Password reset fields
    password_reset_token = models.UUIDField(blank=True, null=True, unique=True)
    password_reset_token_created_at = models.DateTimeField(blank=True, null=True)
    
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    is_superuser = models.BooleanField(default=False)
    
    date_joined = models.DateTimeField(auto_now_add=True)
    last_login = models.DateTimeField(auto_now=True)
    
    objects = UserManager()
    
    USERNAME_FIELD = 'account_number'
    REQUIRED_FIELDS = ['email', 'first_name', 'last_name']
    
    def get_full_name(self):
        return f"{self.first_name} {self.last_name}"
    
    def get_short_name(self):
        return self.first_name
    
    def __str__(self):
        return f"{self.account_number} - {self.get_full_name()}"
    
    def generate_email_verification_token(self):
        """Generate new email verification token"""
        self.email_verification_token = uuid.uuid4()
        self.save()
        return self.email_verification_token
    
    def request_email_change(self, new_email):
        """Request email change with verification"""
        self.pending_email = new_email
        self.generate_email_verification_token()
        self.save()
        return self.email_verification_token
    
    def generate_password_reset_token(self):
        """Generate password reset token"""
        self.password_reset_token = uuid.uuid4()
        self.password_reset_token_created_at = timezone.now()
        self.save()
        return self.password_reset_token
    
    def is_password_reset_token_valid(self):
        """Check if password reset token is valid (24 hours)"""
        if not self.password_reset_token or not self.password_reset_token_created_at:
            return False
        
        # Check if token is expired (24 hours)
        expiry_time = self.password_reset_token_created_at + datetime.timedelta(hours=24)
        return timezone.now() <= expiry_time
    
    def clear_password_reset_token(self):
        """Clear password reset token after use"""
        self.password_reset_token = None
        self.password_reset_token_created_at = None
        self.save()

class UserProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
    whitelisted_ips = models.TextField(blank=True, help_text="Comma-separated IP addresses")
    
    # OTP fields for IP whitelisting
    ip_otp = models.CharField(max_length=6, blank=True, null=True)
    ip_otp_created_at = models.DateTimeField(blank=True, null=True)
    pending_ip = models.GenericIPAddressField(blank=True, null=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return f"Profile - {self.user.account_number}"
    
    def generate_ip_otp(self):
        """Generate a 6-digit OTP for IP verification"""
        self.ip_otp = str(random.randint(100000, 999999))
        self.ip_otp_created_at = timezone.now()
        self.save()
        return self.ip_otp
    
    def is_ip_otp_valid(self, otp):
        """Check if OTP is valid and not expired (10 minutes)"""
        if not self.ip_otp or not self.ip_otp_created_at:
            return False
        
        if self.ip_otp != otp:
            return False
        
        # Check if OTP is expired (10 minutes)
        expiry_time = self.ip_otp_created_at + datetime.timedelta(minutes=10)
        return timezone.now() <= expiry_time
    
    def clear_otp(self):
        """Clear OTP after use"""
        self.ip_otp = None
        self.ip_otp_created_at = None
        self.pending_ip = None
        self.save()

class Account(models.Model):
    ACCOUNT_TYPES = [
        ('SAVINGS', 'Savings'),
        ('CHECKING', 'Checking'),
    ]
    
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='accounts')
    account_type = models.CharField(max_length=10, choices=ACCOUNT_TYPES, default='SAVINGS')
    account_number = models.CharField(max_length=20, unique=True)
    balance = models.DecimalField(
        max_digits=15, 
        decimal_places=2, 
        default=0.00, 
        validators=[MinValueValidator(Decimal('0.00'))]
    )
    created_at = models.DateTimeField(auto_now_add=True)
    is_active = models.BooleanField(default=True)
    
    def __str__(self):
        return f"{self.account_number} ({self.account_type})"

class Transaction(models.Model):
    TRANSACTION_TYPES = [
        ('DEPOSIT', 'Deposit'),
        ('WITHDRAWAL', 'Withdrawal'),
        ('TRANSFER', 'Transfer'),
    ]
    
    from_account = models.ForeignKey(
        Account, 
        on_delete=models.CASCADE, 
        related_name='sent_transactions'
    )
    to_account = models.ForeignKey(
        Account, 
        on_delete=models.CASCADE, 
        related_name='received_transactions',
        null=True,
        blank=True
    )
    amount = models.DecimalField(
        max_digits=15, 
        decimal_places=2, 
        validators=[MinValueValidator(Decimal('0.01'))]
    )
    transaction_type = models.CharField(max_length=10, choices=TRANSACTION_TYPES)
    description = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField()
    timestamp = models.DateTimeField(auto_now_add=True)
    status = models.CharField(
        max_length=10, 
        default='PENDING',
        choices=[
            ('PENDING', 'Pending'),
            ('COMPLETED', 'Completed'),
            ('FAILED', 'Failed')
        ]
    )
    
    def __str__(self):
        return f"{self.transaction_type} - ${self.amount}"


class SecurityAlert(models.Model):
    ALERT_TYPES = [
        ('UNAUTHORIZED_IP', 'Unauthorized IP Attempt'),
        ('SUSPICIOUS_LOGIN', 'Suspicious Login'),
        ('OTP_VERIFICATION', 'OTP Verification'),
        ('IP_WHITELIST_ADD', 'IP Whitelist Added'),
        ('IP_WHITELIST_REMOVE', 'IP Whitelist Removed'),
        ('TRANSACTION_BLOCKED', 'Transaction Blocked'),
        ('LOGIN_SUCCESS', 'Login Successful'),
        ('PASSWORD_CHANGE', 'Password Changed'),
        ('TRANSACTION_COMPLETED', 'Transaction Completed'),
        ('PASSWORD_RESET_REQUEST', 'Password Reset Requested'),
        ('PASSWORD_RESET_SUCCESS', 'Password Reset Success'),
    ]
    
    SEVERITY_LEVELS = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]
    
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='security_alerts')
    alert_type = models.CharField(max_length=50, choices=ALERT_TYPES)
    severity = models.CharField(max_length=10, choices=SEVERITY_LEVELS, default='MEDIUM')
    ip_address = models.GenericIPAddressField()
    user_agent = models.TextField(blank=True)
    description = models.TextField()
    additional_data = models.JSONField(default=dict, blank=True)  # This will store IP details
    timestamp = models.DateTimeField(auto_now_add=True)
    is_resolved = models.BooleanField(default=False)
    resolved_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['user', 'timestamp']),
            models.Index(fields=['alert_type', 'timestamp']),
        ]
    
    def __str__(self):
        return f"{self.get_alert_type_display()} - {self.user.account_number} - {self.timestamp}"
    
    def mark_resolved(self):
        self.is_resolved = True
        self.resolved_at = timezone.now()
        self.save()
    
    def get_ip_details(self):
        """Get IP details from additional_data"""
        return self.additional_data.get('ip_details', {})
    
    def get_location_summary(self):
        """Get formatted location summary"""
        ip_details = self.get_ip_details()
        if ip_details and not ip_details.get('error'):
            location_parts = []
            if ip_details.get('city') != 'Unknown':
                location_parts.append(ip_details['city'])
            if ip_details.get('region') != 'Unknown':
                location_parts.append(ip_details['region'])
            if ip_details.get('country_name') != 'Unknown':
                location_parts.append(ip_details['country_name'])
            
            return ', '.join(location_parts) if location_parts else 'Location unknown'
        return 'Location details unavailable'
    
    @classmethod
    def create_alert(cls, user, alert_type, ip_address, description, user_agent='', severity='MEDIUM', **additional_data):
        """Helper method to create security alerts"""
        try:
            return cls.objects.create(
                user=user,
                alert_type=alert_type,
                severity=severity,
                ip_address=ip_address,
                user_agent=user_agent,
                description=description,
                additional_data=additional_data
            )
        except Exception as e:
            print(f"Error creating security alert: {e}")
            return cls.objects.create(
                user=user,
                alert_type=alert_type,
                severity=severity,
                ip_address=ip_address,
                user_agent=user_agent,
                description=description
            )