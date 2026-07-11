from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone
import datetime
import random

class OTPVerification(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='otp_verification')
    otp_code = models.CharField(max_length=6)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()

    def is_expired(self):
        return timezone.now() > self.expires_at

    def generate_new_otp(self):
        self.otp_code = f"{random.randint(100000, 999999)}"
        self.created_at = timezone.now()
        self.expires_at = timezone.now() + datetime.timedelta(minutes=10)
        self.save()

    def __str__(self):
        return f"{self.user.username} - {self.otp_code}"

