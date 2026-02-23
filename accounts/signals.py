from django.db.models.signals import post_save
from django.dispatch import receiver
from django.contrib.auth import get_user_model
from .models import UserProfile, Account, SecurityAlert

User = get_user_model()

@receiver(post_save, sender=User)
def create_user_profile_and_account(sender, instance, created, **kwargs):
    """Automatically create UserProfile and Account when a User is created"""
    if created:
        # Create UserProfile
        UserProfile.objects.create(user=instance)
        
        # Create initial Account
        Account.objects.create(
            user=instance,
            account_number=instance.account_number,
            account_type='SAVINGS',
            balance=0.00
        )
        
        print(f"Created UserProfile and Account for user: {instance.account_number}")

@receiver(post_save, sender=User)
def save_user_profile(sender, instance, **kwargs):
    """Automatically save UserProfile when User is saved"""
    try:
        instance.profile.save()
    except UserProfile.DoesNotExist:
        UserProfile.objects.create(user=instance)
        print(f"Created missing UserProfile for user: {instance.account_number}")