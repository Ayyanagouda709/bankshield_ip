from django.urls import path
from . import views

urlpatterns = [
    path('login/', views.user_login, name='login'),
    path('logout/', views.user_logout, name='logout'),
    path('verify-email/<uuid:token>/', views.verify_email, name='verify_email'),
    
    # Password reset URLs
    path('forgot-password/', views.forgot_password, name='forgot_password'),
    path('reset-password/<uuid:token>/', views.reset_password, name='reset_password'),
    
    path('dashboard/', views.dashboard, name='dashboard'),
    path('transfer/', views.transfer_money, name='transfer'),
    path('withdraw/', views.withdraw_money, name='withdraw'),
    path('ip-whitelist/', views.ip_whitelist, name='ip_whitelist'),
    path('verify-ip-otp/', views.verify_ip_otp, name='verify_ip_otp'),
    path('resend-otp/', views.resend_otp, name='resend_otp'),
    path('remove-ip/<str:ip_address>/', views.remove_ip, name='remove_ip'),
    path('security-alerts/', views.security_alerts, name='security_alerts'),
    path('profile-settings/', views.profile_settings, name='profile_settings'),
    path('change-password/', views.change_password, name='change_password'),
]