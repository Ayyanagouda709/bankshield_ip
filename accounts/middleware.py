from django.http import HttpResponseForbidden
from django.utils.deprecation import MiddlewareMixin
from django.core.mail import send_mail, EmailMultiAlternatives
from django.conf import settings
from django.utils import timezone
from .models import SecurityAlert
from .ip_utils import ip_info_service

class IPWhitelistMiddleware(MiddlewareMixin):
    def process_request(self, request):
        # Skip for non-authenticated users
        if not request.user.is_authenticated:
            return None
        
        # Check for transaction endpoints (transfer and withdraw)
        transaction_paths = ['/transfer/', '/withdraw/']
        if any(request.path.startswith(path) for path in transaction_paths) and request.method == 'POST':
            try:
                # Check if email is verified (now on User model)
                if not request.user.email_verified:
                    # Create security alert for unverified email attempt
                    self.create_security_alert(
                        request.user,
                        'TRANSACTION_BLOCKED',
                        self.get_client_ip(request),
                        f'Transaction attempt with unverified email from {request.path}',
                        request,
                        severity='HIGH'
                    )
                    return HttpResponseForbidden(
                        "Email verification required for transactions. Please verify your email first."
                    )
                
                profile = request.user.profile
                client_ip = self.get_client_ip(request)
                
                # Check IP whitelist
                if profile.whitelisted_ips:
                    whitelisted_ips = [ip.strip() for ip in profile.whitelisted_ips.split(',')]
                    if client_ip not in whitelisted_ips:
                        # Get IP details for security alert
                        ip_details = ip_info_service.get_ip_details(client_ip)
                        ip_summary = ip_info_service.get_ip_summary(client_ip)
                        
                        # CREATE SECURITY ALERT IN DATABASE with IP details
                        self.create_security_alert(
                            request.user,
                            'UNAUTHORIZED_IP',
                            client_ip,
                            f'Unauthorized transaction attempt from non-whitelisted IP: {ip_summary} via {request.path}',
                            request,
                            severity='HIGH',
                            ip_details=ip_details
                        )
                        
                        # Send security alert email with IP details
                        self.send_security_alert_email(request.user, client_ip, request.path, ip_details)
                        
                        return HttpResponseForbidden(
                            f"Transaction blocked. IP {client_ip} not whitelisted. "
                            f"Location: {ip_details.get('city', 'Unknown')}, {ip_details.get('country_name', 'Unknown')}. "
                            "Please add your IP address to the whitelist."
                        )
                else:
                    # Get IP details for security alert
                    ip_details = ip_info_service.get_ip_details(client_ip)
                    ip_summary = ip_info_service.get_ip_summary(client_ip)
                    
                    # CREATE SECURITY ALERT IN DATABASE for no whitelisted IPs
                    self.create_security_alert(
                        request.user,
                        'UNAUTHORIZED_IP',
                        client_ip,
                        f'Transaction attempt with no whitelisted IPs from: {ip_summary} via {request.path}',
                        request,
                        severity='HIGH',
                        ip_details=ip_details
                    )
                    
                    # Send security alert email with IP details
                    self.send_security_alert_email(request.user, client_ip, request.path, ip_details)
                    
                    return HttpResponseForbidden(
                        "No IP addresses whitelisted. Please add your IP address first."
                    )
                    
            except Exception as e:
                # CREATE SECURITY ALERT IN DATABASE for middleware errors
                self.create_security_alert(
                    request.user,
                    'TRANSACTION_BLOCKED',
                    self.get_client_ip(request),
                    f'Middleware error during transaction: {str(e)}',
                    request,
                    severity='CRITICAL'
                )
                return HttpResponseForbidden("Error verifying transaction permissions.")
        
        return None
    
    def get_client_ip(self, request):
        """Extract client IP address from request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            return x_forwarded_for.split(',')[0]
        else:
            return request.META.get('REMOTE_ADDR')
    
    def create_security_alert(self, user, alert_type, ip_address, description, request=None, severity='MEDIUM', **additional_data):
        """Create security alert in database"""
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
        
        print(f"Security alert created: {alert_type} for user {user.account_number}")
        return alert
    
    def send_security_alert_email(self, user, ip_address, transaction_type, ip_details=None):
        """Send security alert email for unauthorized attempts with IP details"""
        subject = '🚨 Security Alert: Unauthorized Transaction Attempt - Banking App'
        
        transaction_name = "Transfer" if '/transfer/' in transaction_type else "Withdrawal"
        timestamp = timezone.now().strftime("%Y-%m-%d %H:%M:%S %Z")
        # user_agent = self.get_user_agent(self.request)
        user_agent = "Agent Name"
        
        # Build IP details section
        if ip_details and not ip_details.get('error'):
            ip_info_section = f"""
🌍 **IP Address Details:**
- IP Address: {ip_details.get('ip', ip_address)}
- Location: {ip_details.get('city', 'Unknown')}, {ip_details.get('region', 'Unknown')}, {ip_details.get('country_name', 'Unknown')}
- ISP/Organization: {ip_details.get('org', 'Unknown')}
- Timezone: {ip_details.get('timezone', 'Unknown')}
- Coordinates: {ip_details.get('coordinates', 'Unknown')}
- IP Type: {'Private/Internal Network' if ip_details.get('is_private') else 'Public'} {', Bogon IP' if ip_details.get('is_bogon') else ''}
"""
        else:
            ip_info_section = f"""
🌍 **IP Address Details:**
- IP Address: {ip_address}
- Location: Details unavailable
- Note: Could not fetch detailed geolocation information
"""
        
        message = f'''
SECURITY ALERT - Unauthorized Transaction Attempt

Dear {user.get_full_name()},

We detected an attempt to perform a {transaction_name} from an unauthorized IP address.

🔒 **Security Details:**
- Account Number: {user.account_number}
- Account Holder: {user.get_full_name()}
- Attempted Transaction: {transaction_name}
- Time: {timestamp}
- User Agent: {user_agent or 'Not available'}
- Status: ❌ AUTOMATICALLY BLOCKED

{ip_info_section}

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

We take your security seriously. This alert is part of our multi-layered security approach.

Stay secure,
Banking App Security Team

---
This is an automated security alert. Please do not reply to this email.
'''
        from_email = settings.EMAIL_HOST_USER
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
            print(f"Security email sent to {user.email}")
            return True
        except Exception as e:
            print(f"Failed to send security email: {e}")
            return False
    
    def get_user_agent(self, request):
        """Extract user agent information"""
        user_agent = request.META.get('HTTP_USER_AGENT', 'Unknown')
        if len(user_agent) > 200:
            user_agent = user_agent[:200] + '...'
        return user_agent