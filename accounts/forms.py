from django import forms
from django.contrib.auth.forms import UserCreationForm, AuthenticationForm
from django.contrib.auth import get_user_model
from django.core.validators import validate_email
from .models import Account, Transaction, UserProfile

User = get_user_model()

class UserRegistrationForm(UserCreationForm):
    email = forms.EmailField(required=True)
    first_name = forms.CharField(max_length=30, required=True)
    last_name = forms.CharField(max_length=30, required=True)
    phone = forms.CharField(max_length=15, required=False)
    
    class Meta:
        model = User
        fields = ('account_number', 'email', 'first_name', 'last_name', 'phone', 'password1', 'password2')
    
    def clean_account_number(self):
        account_number = self.cleaned_data.get('account_number')
        if User.objects.filter(account_number=account_number).exists():
            raise forms.ValidationError("This account number is already registered.")
        return account_number

class UserLoginForm(AuthenticationForm):
    username = forms.CharField(label="Account Number")

class TransferForm(forms.Form):
    to_account_number = forms.CharField(max_length=20, label="Recipient Account Number")
    amount = forms.DecimalField(max_digits=10, decimal_places=2, min_value=0.01)
    description = forms.CharField(max_length=255, required=False, widget=forms.TextInput(attrs={'placeholder': 'Optional description'}))
    
    def clean_to_account_number(self):
        account_number = self.cleaned_data.get('to_account_number')
        try:
            Account.objects.get(account_number=account_number, is_active=True)
        except Account.DoesNotExist:
            raise forms.ValidationError("Recipient account not found or inactive.")
        return account_number

class WithdrawForm(forms.Form):
    amount = forms.DecimalField(
        max_digits=10, 
        decimal_places=2, 
        min_value=0.01,
        help_text="Enter the amount you want to withdraw"
    )
    description = forms.CharField(
        max_length=255, 
        required=False, 
        widget=forms.TextInput(attrs={'placeholder': 'e.g., Cash withdrawal'})
    )
    
    def __init__(self, *args, **kwargs):
        self.user = kwargs.pop('user', None)
        super(WithdrawForm, self).__init__(*args, **kwargs)
    
    def clean_amount(self):
        amount = self.cleaned_data.get('amount')
        if self.user:
            try:
                account = Account.objects.get(user=self.user, is_active=True)
                if amount > account.balance:
                    raise forms.ValidationError(f"Insufficient funds. Your current balance is ₹{account.balance}.")
            except Account.DoesNotExist:
                raise forms.ValidationError("No active account found.")
        return amount

class IPWhitelistForm(forms.Form):
    new_ip = forms.GenericIPAddressField(
        required=True, 
        label="IP Address to Whitelist",
        help_text="Enter the IP address you want to add to your whitelist"
    )

class OTPVerificationForm(forms.Form):
    otp = forms.CharField(
        max_length=6,
        min_length=6,
        widget=forms.TextInput(attrs={
            'placeholder': 'Enter 6-digit OTP',
            'class': 'form-control text-center',
            'style': 'font-size: 1.5rem; letter-spacing: 0.5em;'
        }),
        help_text="Check your email for the verification code"
    )

class ForgotPasswordForm(forms.Form):
    account_number = forms.CharField(
        max_length=20,
        label="Account Number",
        widget=forms.TextInput(attrs={'placeholder': 'Enter your account number'})
    )
    email = forms.EmailField(
        label="Registered Email",
        widget=forms.EmailInput(attrs={'placeholder': 'Enter your registered email'})
    )
    
    def clean(self):
        cleaned_data = super().clean()
        account_number = cleaned_data.get('account_number')
        email = cleaned_data.get('email')
        
        if account_number and email:
            try:
                user = User.objects.get(account_number=account_number, email=email)
                if not user.email_verified:
                    raise forms.ValidationError("Please verify your email before resetting password.")
            except User.DoesNotExist:
                raise forms.ValidationError("No account found with this account number and email combination.")
        
        return cleaned_data

class ResetPasswordForm(forms.Form):
    new_password = forms.CharField(
        widget=forms.PasswordInput(attrs={
            'placeholder': 'Enter new password',
            'class': 'form-control'
        }),
        min_length=8,
        label="New Password"
    )
    confirm_password = forms.CharField(
        widget=forms.PasswordInput(attrs={
            'placeholder': 'Confirm new password',
            'class': 'form-control'
        }),
        min_length=8,
        label="Confirm Password"
    )
    
    def clean(self):
        cleaned_data = super().clean()
        new_password = cleaned_data.get('new_password')
        confirm_password = cleaned_data.get('confirm_password')
        
        if new_password and confirm_password and new_password != confirm_password:
            raise forms.ValidationError("Passwords do not match.")
        
        return cleaned_data