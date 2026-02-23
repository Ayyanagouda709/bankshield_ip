from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.contrib import messages
from django.core.mail import send_mail, EmailMultiAlternatives

from django.conf import settings
from django.utils import timezone
from .models import User, UserProfile, Account, Transaction, SecurityAlert
import uuid

@admin.register(User)
class CustomUserAdmin(UserAdmin):
    list_display = ('account_number', 'email', 'first_name', 'last_name', 'email_verified', 'is_active', 'date_joined')
    list_filter = ('email_verified', 'is_active', 'is_staff', 'date_joined')
    search_fields = ('account_number', 'email', 'first_name', 'last_name')
    ordering = ('-date_joined',)
    readonly_fields = ('date_joined', 'last_login', 'email_verification_token')

    fieldsets = (
        (None, {'fields': ('account_number', 'password')}),
        ('Personal Info', {'fields': ('email', 'first_name', 'last_name', 'phone')}),
        ('Email Verification', {'fields': ('email_verified', 'email_verification_token', 'pending_email')}),
        ('Password Reset', {'fields': ('password_reset_token', 'password_reset_token_created_at')}),
        ('Permissions', {'fields': ('is_active', 'is_staff', 'is_superuser', 'groups', 'user_permissions')}),
        ('Important Dates', {'fields': ('last_login', 'date_joined')}),
    )

    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': ('account_number', 'email', 'first_name', 'last_name', 'phone', 'password1', 'password2'),
        }),
    )

    actions = ['send_welcome_email', 'resend_verification_email', 'deactivate_users', 'send_password_reset_link']

    def save_model(self, request, obj, form, change):
        """Override save to handle email notifications"""
        if not change:  # Creating a new user
            # Generate verification token
            obj.email_verification_token = uuid.uuid4()

            # Set initial password if not provided
            if not obj.password:
                from django.contrib.auth.hashers import make_password
                import secrets
                temp_password = secrets.token_urlsafe(12)
                obj.password = make_password(temp_password)

            super().save_model(request, obj, form, change)

            # REMOVED: UserProfile creation (handled by signal)
            # REMOVED: Account creation (we'll handle this separately or via signal)

            # Send welcome email
            self.send_welcome_email_to_user(obj, request)

            # Create security alert
            SecurityAlert.create_alert(
                obj,
                'ACCOUNT_CREATED',
                'SYSTEM',
                f'Account created by admin: {request.user.get_full_name()}',
                severity='LOW'
            )

            messages.success(request, f'Account created successfully. Welcome email sent to {obj.email}.')
        else:
            # Handle email changes
            if 'email' in form.changed_data:
                old_email = form.initial.get('email')
                new_email = obj.email

                # If email changed, require verification
                if old_email != new_email:
                    obj.email_verified = False
                    obj.generate_email_verification_token()

                    # Send email change verification
                    self.send_email_change_verification(obj, request, old_email)

                    messages.warning(request, f'Email changed. Verification required for {new_email}.')

            super().save_model(request, obj, form, change)

    def send_welcome_email_to_user(self, user, request):
        """Send welcome email to new user with verification link"""
        verification_url = f"https://bankshild.pythonanywhere.com/verify-email/{user.email_verification_token}/"

        subject = 'Welcome to Banking App - Account Created'
        from_email = settings.EMAIL_HOST_USER
        message = f'''
Dear {user.get_full_name()},

Your bank account has been successfully created by our administration team.

📋 **Account Details:**
- Account Number: {user.account_number}
- Account Holder: {user.get_full_name()}
- Email: {user.email}
- Phone: {user.phone or 'Not provided'}

🔐 **Next Steps:**
1. Verify your email address by clicking the link below:
   {verification_url}

2. After verification, you can:
   - Set your password
   - Add IP addresses to whitelist
   - Start banking securely

3. Login to your account at: https://bankshild.pythonanywhere.com/login/

🛡️ **Security Features:**
- IP-based transaction security
- Email verification for critical operations
- Real-time security alerts
- OTP verification for IP whitelisting

For any assistance, please contact our support team.

Welcome aboard!
Banking App Team
'''
        mail = EmailMultiAlternatives(subject, message, from_email,[user.email], reply_to=[from_email] )
        try:
            # send_mail(
            #     subject,
            #     message,
            #     settings.DEFAULT_FROM_EMAIL,
            #     [user.email],
            #     fail_silently=False,
            # )
            mail.send()
        except Exception as e:
            messages.error(request, f'Failed to send welcome email: {e}')

    def send_email_change_verification(self, user, request, old_email):
        """Send email change verification email"""
        verification_url = f"https://bankshild.pythonanywhere.com/verify-email/{user.email_verification_token}/"
        from_email = settings.EMAIL_HOST_USER
        subject = 'Email Change Verification - Banking App'
        message = f'''
Dear {user.get_full_name()},

Your account email address has been changed.

📧 **Email Change Details:**
- Old Email: {old_email}
- New Email: {user.email}
- Account: {user.account_number}

🔐 **Verification Required:**
Please verify your new email address by clicking the link below:
{verification_url}

⚠️ **Security Notice:**
- You must verify your new email to continue using banking services
- All security alerts will be sent to the new email after verification
- If you didn't request this change, contact support immediately

Stay secure,
Banking App Team
'''
        mail = EmailMultiAlternatives(subject, message, from_email,[user.email], reply_to=[from_email] )
        try:
            # send_mail(
            #     subject,
            #     message,
            #     settings.DEFAULT_FROM_EMAIL,
            #     [user.email],
            #     fail_silently=False,
            # )
            mail.send()
            # Also notify old email
            old_email_subject = 'Email Address Changed - Banking App'
            old_email_message = f'''
Dear {user.get_full_name()},

This is to notify you that the email address for your account {user.account_number} has been changed.

Your account email was changed from {old_email} to {user.email}.

If you did not authorize this change, please contact our support team immediately.

Stay secure,
Banking App Team
'''
            # send_mail(
            #     old_email_subject,
            #     old_email_message,
            #     settings.DEFAULT_FROM_EMAIL,
            #     [old_email],
            #     fail_silently=False,
            # )
            mail = EmailMultiAlternatives(subject, message, from_email,[old_email], reply_to=[from_email] )
            mail.send()
        except Exception as e:
            messages.error(request, f'Failed to send email change notification: {e}')

    def send_welcome_email(self, request, queryset):
        """Admin action to resend welcome email"""
        for user in queryset:
            self.send_welcome_email_to_user(user, request)
        self.message_user(request, f'Welcome emails sent to {queryset.count()} users.')
    send_welcome_email.short_description = "Send welcome email to selected users"

    def resend_verification_email(self, request, queryset):
        """Admin action to resend verification email"""
        for user in queryset:
            if not user.email_verified:
                verification_url = f"https://bankshild.pythonanywhere.com/verify-email/{user.email_verification_token}/"
                from_email = settings.EMAIL_HOST_USER
                subject = 'Email Verification - Banking App'
                message = f'''
Dear {user.get_full_name()},

Please verify your email address by clicking the link below:

{verification_url}

This verification is required to access all banking features.

Thank you,
Banking App Team
'''
                mail = EmailMultiAlternatives(subject, message, from_email,[user.email], reply_to=[from_email] )
                try:
                    # send_mail(
                    #     subject,
                    #     message,
                    #     settings.DEFAULT_FROM_EMAIL,
                    #     [user.email],
                    #     fail_silently=False,
                    # )
                    mail.send()
                except Exception as e:
                    messages.error(request, f'Failed to send verification email to {user.email}: {e}')

        self.message_user(request, f'Verification emails sent to {queryset.count()} users.')
    resend_verification_email.short_description = "Resend verification email to selected users"

    def deactivate_users(self, request, queryset):
        """Admin action to deactivate users"""
        updated = queryset.update(is_active=False)
        self.message_user(request, f'{updated} users deactivated.')
    deactivate_users.short_description = "Deactivate selected users"

    def send_password_reset_link(self, request, queryset):
        """Admin action to send password reset links"""
        for user in queryset:
            if user.email_verified:
                reset_token = user.generate_password_reset_token()
                reset_url = f"https://bankshild.pythonanywhere.com/reset-password/{reset_token}/"
                from_email = settings.EMAIL_HOST_USER
                subject = 'Password Reset - Banking App'
                message = f'''
Dear {user.get_full_name()},

A password reset has been initiated for your account by an administrator.

🔐 **Reset Your Password:**
Click the link below to set a new password:
{reset_url}

This link will expire in 24 hours.

If you didn't request this reset, please contact support immediately.

Banking App Team
'''
                mail = EmailMultiAlternatives(subject, message, from_email,[user.email], reply_to=[from_email] )
                try:
                    # send_mail(
                    #     subject,
                    #     message,
                    #     settings.DEFAULT_FROM_EMAIL,
                    #     [user.email],
                    #     fail_silently=False,
                    # )
                    mail.send()
                except Exception as e:
                    messages.error(request, f'Failed to send reset email to {user.email}: {e}')

        self.message_user(request, f'Password reset links sent to {queryset.count()} users.')
    send_password_reset_link.short_description = "Send password reset link to selected users"


@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = ('user', 'created_at')
    list_filter = ('created_at',)
    search_fields = ('user__account_number', 'user__email')

@admin.register(Account)
class AccountAdmin(admin.ModelAdmin):
    list_display = ('account_number', 'user', 'account_type', 'balance', 'is_active')
    list_filter = ('account_type', 'is_active', 'created_at')
    search_fields = ('account_number', 'user__account_number', 'user__email')
    readonly_fields = ('created_at',)

    actions = ['activate_accounts', 'deactivate_accounts']

    def activate_accounts(self, request, queryset):
        updated = queryset.update(is_active=True)
        self.message_user(request, f'{updated} accounts activated.')
    activate_accounts.short_description = "Activate selected accounts"

    def deactivate_accounts(self, request, queryset):
        updated = queryset.update(is_active=False)
        self.message_user(request, f'{updated} accounts deactivated.')
    deactivate_accounts.short_description = "Deactivate selected accounts"

@admin.register(Transaction)
class TransactionAdmin(admin.ModelAdmin):
    list_display = ('id', 'from_account', 'to_account', 'amount', 'transaction_type', 'status', 'timestamp')
    list_filter = ('transaction_type', 'status', 'timestamp')
    search_fields = ('from_account__account_number', 'to_account__account_number')
    readonly_fields = ('timestamp',)

@admin.register(SecurityAlert)
class SecurityAlertAdmin(admin.ModelAdmin):
    list_display = ('user', 'alert_type', 'severity', 'ip_address', 'timestamp', 'is_resolved')
    list_filter = ('alert_type', 'severity', 'is_resolved', 'timestamp')
    search_fields = ('user__account_number', 'user__email', 'ip_address')
    readonly_fields = ('timestamp',)
    list_per_page = 50

    def mark_resolved(self, request, queryset):
        queryset.update(is_resolved=True, resolved_at=timezone.now())
    mark_resolved.short_description = "Mark selected alerts as resolved"

    actions = [mark_resolved]