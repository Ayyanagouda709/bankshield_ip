from django.shortcuts import render

def home(request):
    """Home page view"""
    context = {
        'title': 'Secure Banking Application',
        'description': 'A Django-based secure banking system with advanced security features including IP whitelisting, OTP verification, and real-time security alerts.',
        'features': [
            '🔐 Account Number based authentication',
            '🛡️ IP Address whitelisting for transactions',
            '📧 Email verification system',
            '🔒 OTP verification for sensitive operations',
            '🚨 Real-time security alerts',
            '💸 Secure money transfer system',
            '💰 Withdrawal protection',
            '🌍 IP geolocation tracking'
        ]
    }
    return render(request, 'web/home.html', context)

def about(request):
    """About page view"""
    return render(request, 'web/about.html')
