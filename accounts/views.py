from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, logout, authenticate
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden, JsonResponse
from django.core.mail import send_mail, EmailMultiAlternatives
from django.template.loader import render_to_string
from banking_app.settings import EMAIL_HOST_USER
from django.conf import settings
from django.contrib import messages
from django.db import transaction as db_transaction
from django.utils import timezone
import uuid

from .models import User, UserProfile, Account, Transaction, SecurityAlert
from .forms import UserLoginForm, TransferForm, WithdrawForm, IPWhitelistForm, OTPVerificationForm, ForgotPasswordForm, ResetPasswordForm

# def register(request):
#     if request.method == 'POST':
#         form = UserRegistrationForm(request.POST)
#         if form.is_valid():
#             user = form.save()

#             # Create user profile with verification token
#             profile = UserProfile.objects.create(user=user)

#             # Create account
#             Account.objects.create(
#                 user=user,
#                 account_number=user.account_number,
#                 account_type='SAVINGS',
#                 balance=1000.00  # Initial balance for demo
#             )

#             # Send verification email
#             send_verification_email(user, profile.verification_token)

#             messages.success(request, 'Registration successful! Please check your email for verification.')
#             return redirect('login')
#     else:
#         form = UserRegistrationForm()

#     return render(request, 'accounts/register.html', {'form': form})

def verify_email(request, token):
    try:
        user = User.objects.get(email_verification_token=token)

        if user.pending_email:
            # This is an email change verification
            old_email = user.email
            user.email = user.pending_email
            user.pending_email = None
            user.email_verified = True
            user.email_verification_token = uuid.uuid4()  # Invalidate token
            user.save()

            # Create security alert
            create_security_alert(
                user,
                'EMAIL_CHANGED',
                request.META.get('REMOTE_ADDR'),
                f'Email changed from {old_email} to {user.email}',
                request,
                severity='MEDIUM'
            )

            messages.success(request, 'Email address changed and verified successfully!')
        else:
            # This is initial email verification
            user.email_verified = True
            user.email_verification_token = uuid.uuid4()  # Invalidate token
            user.save()

            messages.success(request, 'Email verified successfully! You can now login and set your password.')

        return redirect('login')
    except User.DoesNotExist:
        messages.error(request, 'Invalid verification link.')
        return redirect('login')

@login_required
def profile_settings(request):
    """Allow users to change their email (requires verification)"""
    if request.method == 'POST':
        new_email = request.POST.get('email')

        if new_email and new_email != request.user.email:
            # Check if email is already taken
            if User.objects.filter(email=new_email).exists():
                messages.error(request, 'This email is already registered with another account.')
            else:
                # Request email change
                token = request.user.request_email_change(new_email)

                # Send verification email
                verification_url = f"https://bankshild.pythonanywhere.com/verify-email/{token}/"
                subject = 'Email Change Verification - Banking App'
                from_email = settings.EMAIL_HOST_USER
                message_new_email = f'''
Dear {request.user.get_full_name()},

You have requested to change your email address.

📧 **Change Details:**
- Current Email: {request.user.email}
- New Email: {new_email}
- Account: {request.user.account_number}

🔐 **Verification Required:**
Please verify your new email address by clicking the link below:
{verification_url}

⚠️ **Important:**
- You must verify this change within 24 hours
- All security alerts will be sent to the new email
- Your login email will be updated after verification


Stay secure,
Banking App Team
'''

                message_old_email = f'''
Dear {request.user.get_full_name()},

You have requested to change your email address.

📧 **Change Details:**
- Current Email: {request.user.email}
- New Email: {new_email}
- Account: {request.user.account_number}


⚠️ **Important:**
- You must verify this change within 24 hours
- All security alerts will be sent to the new email
- Your login email will be updated after verification

If you didn't request this change, please contact support immediately.

Stay secure,
Banking App Team
'''
                try:
                    # send_mail(
                    #     subject,
                    #     message_new_email,
                    #     settings.DEFAULT_FROM_EMAIL,
                    #     [new_email],
                    #     fail_silently=False,
                    # )
                    mail = EmailMultiAlternatives(subject, message, from_email,[new_email], reply_to=[from_email] )
                    mail.send()
                    # send_mail(
                    #     subject,
                    #     message_old_email,
                    #     settings.DEFAULT_FROM_EMAIL,
                    #     [request.user.email],
                    #     fail_silently=False,
                    # )
                    mail = EmailMultiAlternatives(subject, message, from_email,[request.user.email], reply_to=[from_email] )
                    mail.send()

                    # Create security alert
                    create_security_alert(
                        request.user,
                        'EMAIL_CHANGE_REQUEST',
                        request.META.get('REMOTE_ADDR'),
                        f'Email change requested from {request.user.email} to {new_email}',
                        request,
                        severity='MEDIUM'
                    )

                    messages.info(request, f'Verification email sent to {new_email}. Please check your email to complete the change.')
                except Exception as e:
                    messages.error(request, f'Failed to send verification email: {e}')

        return redirect('profile_settings')

    return render(request, 'accounts/profile_settings.html', {
        'user': request.user
    })

@login_required
def change_password(request):
    """Allow users to change their password"""
    if request.method == 'POST':
        current_password = request.POST.get('current_password')
        new_password = request.POST.get('new_password')
        confirm_password = request.POST.get('confirm_password')

        if not request.user.check_password(current_password):
            messages.error(request, 'Current password is incorrect.')
        elif new_password != confirm_password:
            messages.error(request, 'New passwords do not match.')
        elif len(new_password) < 8:
            messages.error(request, 'Password must be at least 8 characters long.')
        else:
            request.user.set_password(new_password)
            request.user.save()

            # Create security alert
            create_security_alert(
                request.user,
                'PASSWORD_CHANGE',
                request.META.get('REMOTE_ADDR'),
                'Password changed successfully',
                request,
                severity='MEDIUM'
            )

            # Re-login the user
            login(request, request.user)

            messages.success(request, 'Password changed successfully!')
            return redirect('dashboard')

    return render(request, 'accounts/change_password.html')


def send_verification_email(user, token):
    verification_url = f"https://bankshild.pythonanywhere.com/verify-email/{token}/"
    from_email = settings.EMAIL_HOST_USER
    subject = 'Verify Your Email - Banking App'
    message = f'''
    Hello {user.get_full_name()},

    Please verify your email address by clicking the link below:

    {verification_url}

    After verification, you can add your IP address to the whitelist for transactions.

    Best regards,
    Banking Team
    '''
    # send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [user.email])
    mail = EmailMultiAlternatives(subject, message, from_email,[user.email], reply_to=[from_email] )
    mail.send()


def send_otp_email(user, otp, ip_address):
    subject = 'IP Whitelist Verification - Banking App'
    from_email = settings.EMAIL_HOST_USER
    message = f'''
    Hello {user.get_full_name()},

    You are attempting to add a new IP address to your whitelist.

    IP Address: {ip_address}
    Verification Code: {otp}

    Enter this code on the verification page to complete the process.

    This code will expire in 10 minutes.

    If you did not request this, please ignore this email and review your account security.

    Best regards,
    Banking Team
    '''
    # send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [user.email])
    mail = EmailMultiAlternatives(subject, message, from_email,[user.email], reply_to=[from_email] )
    mail.send()

def user_login(request):
    if request.method == 'POST':
        form = UserLoginForm(request, data=request.POST)
        if form.is_valid():
            account_number = form.cleaned_data.get('username')
            password = form.cleaned_data.get('password')
            user = authenticate(request, account_number=account_number, password=password)

            if user is not None:
                # Check email verification
                if not user.email_verified:
                    messages.error(request, 'Please verify your email before logging in.')
                    return redirect('login')

                # Get client IP for security logging
                x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
                client_ip = x_forwarded_for.split(',')[0] if x_forwarded_for else request.META.get('REMOTE_ADDR')

                # Create login security alert
                create_security_alert(
                    user,
                    'LOGIN_SUCCESS',
                    client_ip,
                    f'Successful login from IP: {client_ip}',
                    request,
                    severity='LOW'
                )

                login(request, user)
                messages.success(request, f'Welcome back, {user.first_name}!')
                return redirect('dashboard')
            else:
                # Failed login attempt
                messages.error(request, 'Invalid account number or password.')
    else:
        form = UserLoginForm()

    return render(request, 'accounts/login.html', {'form': form})

@login_required
def dashboard(request):
    accounts = Account.objects.filter(user=request.user, is_active=True)
    transactions = Transaction.objects.filter(
        from_account__user=request.user
    ).select_related('to_account').order_by('-timestamp')[:10]

    return render(request, 'accounts/dashboard.html', {
        'accounts': accounts,
        'transactions': transactions
    })

@login_required
def transfer_money(request):
    if request.method == 'POST':
        form = TransferForm(request.POST)
        if form.is_valid():
            try:
                # Get client IP for logging
                x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
                client_ip = x_forwarded_for.split(',')[0] if x_forwarded_for else request.META.get('REMOTE_ADDR')

                # Note: IP whitelist check is now handled by middleware
                # If we reach here, the IP is whitelisted and email is verified

                with db_transaction.atomic():
                    from_account = Account.objects.get(user=request.user, is_active=True)
                    to_account = Account.objects.get(
                        account_number=form.cleaned_data['to_account_number'],
                        is_active=True
                    )
                    amount = form.cleaned_data['amount']

                    # Check balance
                    if from_account.balance < amount:
                        messages.error(request, 'Insufficient funds.')
                        return render(request, 'accounts/transfer.html', {'form': form})

                    # Create transaction
                    transaction = Transaction.objects.create(
                        from_account=from_account,
                        to_account=to_account,
                        amount=amount,
                        transaction_type='TRANSFER',
                        description=form.cleaned_data['description'],
                        ip_address=client_ip,
                        status='COMPLETED'
                    )

                    # Update balances
                    from_account.balance -= amount
                    to_account.balance += amount

                    from_account.save()
                    to_account.save()

                    # Log successful transaction
                    create_security_alert(
                        request.user,
                        'TRANSACTION_COMPLETED',
                        client_ip,
                        f'Successful transfer of ₹{amount} to account {to_account.account_number}',
                        request,
                        severity='LOW',
                        amount=float(amount),
                        target_account=to_account.account_number
                    )

                    messages.success(request, f'Successfully transferred ₹{amount} to {to_account.user.get_full_name()}')
                    return redirect('dashboard')

            except Account.DoesNotExist:
                messages.error(request, 'Account not found.')
            except Exception as e:
                print(e)
                messages.error(request, 'Transaction failed. Please try again.')
    else:
        form = TransferForm()

    return render(request, 'accounts/transfer.html', {'form': form})

@login_required
def withdraw_money(request):
    if request.method == 'POST':
        form = WithdrawForm(request.POST, user=request.user)
        if form.is_valid():
            try:
                # Get client IP for logging
                x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
                client_ip = x_forwarded_for.split(',')[0] if x_forwarded_for else request.META.get('REMOTE_ADDR')

                # Note: IP whitelist check is now handled by middleware
                # If we reach here, the IP is whitelisted and email is verified

                with db_transaction.atomic():
                    account = Account.objects.get(user=request.user, is_active=True)
                    amount = form.cleaned_data['amount']

                    # Check balance
                    if account.balance < amount:
                        messages.error(request, 'Insufficient funds.')
                        return render(request, 'accounts/withdraw.html', {'form': form})

                    # Create withdrawal transaction
                    transaction = Transaction.objects.create(
                        from_account=account,
                        to_account=None,
                        amount=amount,
                        transaction_type='WITHDRAWAL',
                        description=form.cleaned_data['description'] or 'Cash withdrawal',
                        ip_address=client_ip,
                        status='COMPLETED'
                    )

                    # Update balance
                    account.balance -= amount
                    account.save()

                    # Log successful withdrawal
                    create_security_alert(
                        request.user,
                        'TRANSACTION_COMPLETED',
                        client_ip,
                        f'Successful withdrawal of ₹{amount}',
                        request,
                        severity='LOW',
                        amount=float(amount)
                    )

                    messages.success(request, f'Successfully withdrew ₹{amount}. New balance: ₹{account.balance}')
                    return redirect('dashboard')

            except Account.DoesNotExist:
                messages.error(request, 'Account not found.')
            except Exception as e:
                messages.error(request, f'Withdrawal failed: {str(e)}')
    else:
        form = WithdrawForm(user=request.user)

    # Get current balance for display
    try:
        account = Account.objects.get(user=request.user, is_active=True)
        current_balance = account.balance
    except Account.DoesNotExist:
        current_balance = 0

    return render(request, 'accounts/withdraw.html', {
        'form': form,
        'current_balance': current_balance
    })


@login_required
def security_alerts(request):
    alerts = SecurityAlert.objects.filter(user=request.user).order_by('-timestamp')[:20]
    return render(request, 'accounts/security_alerts.html', {'alerts': alerts})


@login_required
def ip_whitelist(request):
    profile = request.user.profile

    # Get current IP
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    current_ip = x_forwarded_for.split(',')[0] if x_forwarded_for else request.META.get('REMOTE_ADDR')

    whitelisted_ips = profile.whitelisted_ips.split(',') if profile.whitelisted_ips else []
    whitelisted_ips = [ip.strip() for ip in whitelisted_ips if ip.strip()]

    if request.method == 'POST':
        form = IPWhitelistForm(request.POST)
        if form.is_valid():
            new_ip = form.cleaned_data.get('new_ip')

            # Check if IP is already whitelisted
            if new_ip in whitelisted_ips:
                messages.warning(request, f'IP {new_ip} is already whitelisted.')
                return redirect('ip_whitelist')

            # Generate OTP and store pending IP
            otp = profile.generate_ip_otp()
            profile.pending_ip = new_ip
            profile.save()

            # Send OTP email
            send_otp_email(request.user, otp, new_ip)

            messages.info(request, f'Verification code sent to your email for IP {new_ip}')
            return redirect('verify_ip_otp')
    else:
        form = IPWhitelistForm()

    return render(request, 'accounts/ip_whitelist.html', {
        'form': form,
        'whitelisted_ips': whitelisted_ips,
        'current_ip': current_ip
    })

@login_required
def verify_ip_otp(request):
    profile = request.user.profile

    # Check if there's a pending IP
    if not profile.pending_ip:
        messages.error(request, 'No IP address pending verification.')
        return redirect('ip_whitelist')

    if request.method == 'POST':
        form = OTPVerificationForm(request.POST)
        if form.is_valid():
            otp = form.cleaned_data.get('otp')

            if profile.is_ip_otp_valid(otp):
                # Add IP to whitelist
                current_ips = profile.whitelisted_ips.split(',') if profile.whitelisted_ips else []
                current_ips = [ip.strip() for ip in current_ips if ip.strip()]
                current_ips.append(profile.pending_ip)
                profile.whitelisted_ips = ','.join(current_ips)

                # Clear OTP data
                profile.clear_otp()

                messages.success(request, f'IP {profile.pending_ip} successfully added to whitelist!')
                return redirect('ip_whitelist')
            else:
                messages.error(request, 'Invalid or expired verification code.')
    else:
        form = OTPVerificationForm()

    return render(request, 'accounts/verify_otp.html', {
        'form': form,
        'pending_ip': profile.pending_ip
    })

@login_required
def resend_otp(request):
    profile = request.user.profile

    if not profile.pending_ip:
        messages.error(request, 'No IP address pending verification.')
        return redirect('ip_whitelist')

    # Generate new OTP
    otp = profile.generate_ip_otp()

    # Send OTP email
    send_otp_email(request.user, otp, profile.pending_ip)

    messages.info(request, 'New verification code sent to your email.')
    return redirect('verify_ip_otp')

@login_required
def remove_ip(request, ip_address):
    if request.method == 'POST':
        profile = request.user.profile
        current_ips = profile.whitelisted_ips.split(',') if profile.whitelisted_ips else []
        current_ips = [ip.strip() for ip in current_ips if ip.strip()]

        if ip_address in current_ips:
            current_ips.remove(ip_address)
            profile.whitelisted_ips = ','.join(current_ips)
            profile.save()
            messages.success(request, f'IP {ip_address} removed from whitelist.')

    return redirect('ip_whitelist')

@login_required
def user_logout(request):
    logout(request)
    messages.success(request, 'You have been logged out successfully.')
    return redirect('login')


def create_security_alert(user, alert_type, ip_address, description, request=None, severity='MEDIUM', **additional_data):
    """Helper function to create security alerts"""
    user_agent = ""
    if request:
        user_agent = request.META.get('HTTP_USER_AGENT', '')[:500]

    alert = SecurityAlert.create_alert(
        user=user,
        alert_type=alert_type,
        ip_address=ip_address,
        description=description,
        user_agent=user_agent,
        severity=severity,
        **additional_data
    )

    # Send email for critical security events
    if alert_type in ['UNAUTHORIZED_IP', 'SUSPICIOUS_LOGIN', 'TRANSACTION_BLOCKED']:
        send_security_alert_email(user, ip_address, alert_type, description, user_agent)



def send_security_alert_email(user, ip_address, transaction_type, user_agent=None):
    """Send security alert email for unauthorized attempts"""
    subject = '🚨 Security Alert: Unauthorized Transaction Attempt - Banking App'

    transaction_name = "Transfer" if 'transfer' in transaction_type else "Withdrawal"
    timestamp = timezone.now().strftime("%Y-%m-%d %H:%M:%S %Z")
    from_email = settings.EMAIL_HOST_USER
    message = f'''
SECURITY ALERT - Unauthorized Transaction Attempt

Dear {user.get_full_name()},

We detected an attempt to perform a {transaction_name} from an IP address that is not whitelisted in your account.

🔒 **Security Details:**
- Account Number: {user.account_number}
- Account Holder: {user.get_full_name()}
- Attempted Transaction: {transaction_name}
- Blocked IP Address: {ip_address}
- Time: {timestamp}
- User Agent: {user_agent or 'Not available'}
- Status: ❌ AUTOMATICALLY BLOCKED

🛡️ **Security Status:**
The transaction was automatically blocked by our security system. No funds were transferred.

📋 **What You Should Do:**

✅ If this was YOU:
1. Login to your account
2. Go to "IP Whitelist" section
3. Add the IP address {ip_address} to your whitelist
4. Complete OTP verification
5. Retry your transaction

🚨 If this was NOT you:
1. Change your password immediately
2. Contact our security team
3. Review your account activity
4. Remove any unfamiliar IP addresses
5. Monitor your account for suspicious activity

📍 **Your Current Whitelisted IPs:**
{user.profile.whitelisted_ips or 'No IP addresses currently whitelisted'}

🔧 **Need Help?**
- Contact our 24/7 security team: security@yourbank.com
- Call our support line: 1-800-BANK-SECURE
- Visit your local branch

We take your security seriously. This alert is part of our multi-layered security approach.

Stay secure,
Banking App Security Team

---
This is an automated security alert. Please do not reply to this email.
'''

    try:
        # send_mail(
        #     subject,
        #     message,
        #     settings.DEFAULT_FROM_EMAIL,
        #     [user.email],
        #     fail_silently=False,
        # )
        mail = EmailMultiAlternatives(subject, message, from_email,[user.email], reply_to=[from_email] )
        mail.send()
        return True
    except Exception as e:
        print(f"Failed to send security email: {e}")
        return False


def forgot_password(request):
    """Handle forgot password request"""
    if request.method == 'POST':
        form = ForgotPasswordForm(request.POST)
        if form.is_valid():
            account_number = form.cleaned_data.get('account_number')
            email = form.cleaned_data.get('email')

            try:
                user = User.objects.get(account_number=account_number, email=email)

                # Generate password reset token
                reset_token = user.generate_password_reset_token()
                reset_url = f"https://bankshild.pythonanywhere.com/reset-password/{reset_token}/"
                from_email = settings.EMAIL_HOST_USER
                # Send password reset email
                subject = 'Password Reset Request - Banking App'
                message = f'''
Dear {user.get_full_name()},

We received a request to reset your password for your Banking App account.

🔐 **Password Reset:**
- Account Number: {user.account_number}
- Request Time: {timezone.now().strftime("%Y-%m-%d %H:%M:%S %Z")}

🔄 **Reset Your Password:**
Click the link below to reset your password:
{reset_url}

⏰ **Link Expiry:**
This password reset link will expire in 24 hours.

⚠️ **Security Notice:**
- If you didn't request this reset, please ignore this email
- Your account security is not compromised
- Contact support immediately if you suspect unauthorized activity

Stay secure,
Banking App Team

---
This is an automated password reset request. Please do not reply to this email.
'''
                try:
                    # send_mail(
                    #     subject,
                    #     message,
                    #     settings.DEFAULT_FROM_EMAIL,
                    #     [user.email],
                    #     fail_silently=False,
                    # )
                    mail = EmailMultiAlternatives(subject, message, from_email,[user.email], reply_to=[from_email] )
                    mail.send()
                    # Create security alert
                    create_security_alert(
                        user,
                        'PASSWORD_RESET_REQUEST',
                        request.META.get('REMOTE_ADDR'),
                        'Password reset request initiated',
                        request,
                        severity='MEDIUM'
                    )

                    messages.success(request, 'Password reset instructions have been sent to your email.')
                    return redirect('login')

                except Exception as e:
                    messages.error(request, 'Failed to send password reset email. Please try again.')

            except User.DoesNotExist:
                # Don't reveal whether account exists
                messages.success(request, 'If an account exists with this information, password reset instructions have been sent.')
                return redirect('login')
    else:
        form = ForgotPasswordForm()

    return render(request, 'accounts/forgot_password.html', {'form': form})

def reset_password(request, token):
    """Handle password reset with token"""
    try:
        user = User.objects.get(password_reset_token=token)

        if not user.is_password_reset_token_valid():
            messages.error(request, 'Password reset link has expired. Please request a new one.')
            return redirect('forgot_password')

        if request.method == 'POST':
            form = ResetPasswordForm(request.POST)
            if form.is_valid():
                new_password = form.cleaned_data.get('new_password')

                # Set new password
                user.set_password(new_password)
                user.clear_password_reset_token()
                user.save()

                # Create security alert
                create_security_alert(
                    user,
                    'PASSWORD_RESET_SUCCESS',
                    request.META.get('REMOTE_ADDR'),
                    'Password reset successfully',
                    request,
                    severity='MEDIUM'
                )

                messages.success(request, 'Password reset successfully! You can now login with your new password.')
                return redirect('login')
        else:
            form = ResetPasswordForm()

        return render(request, 'accounts/reset_password.html', {
            'form': form,
            'token': token,
            'user': user
        })

    except User.DoesNotExist:
        messages.error(request, 'Invalid password reset link.')
        return redirect('forgot_password')