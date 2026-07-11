from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login as auth_login, logout as auth_logout
from django.contrib.auth.models import User
from django.contrib import messages
from django.core.mail import send_mail
from django.conf import settings
from django.db import transaction
from django.utils import timezone
import datetime
import random
from .models import OTPVerification

# Email sending helper
def send_otp_email(email, otp_code):
    subject = "SaaSAuth - Verify your Email Address"
    message = f"""Hello,

Thank you for registering with SaaSAuth! 

Please use the following 6-digit One-Time Password (OTP) to verify your account and complete the registration process:

{otp_code}

This code is valid for 10 minutes. If you did not request this code, please ignore this email.

Best regards,
The SaaSAuth Team"""
    send_mail(
        subject,
        message,
        settings.DEFAULT_FROM_EMAIL,
        [email],
        fail_silently=False,
    )

# Home / Index View
def index(request):
    return render(request, 'index.html')

# User Login View
def login_view(request):
    if request.user.is_authenticated:
        return redirect('index')
        
    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '').strip()

        if not username or not password:
            messages.error(request, "Both username and password are required.")
            return render(request, 'login.html')

        # Check if the user is inactive but password is correct
        try:
            db_user = User.objects.get(username=username)
            if not db_user.is_active and db_user.check_password(password):
                # The credentials are correct but user is inactive!
                request.session['pre_verification_user_id'] = db_user.id
                
                # Generate new OTP and send
                otp_ver, created = OTPVerification.objects.get_or_create(
                    user=db_user,
                    defaults={'expires_at': timezone.now()}
                )
                otp_ver.generate_new_otp()
                send_otp_email(db_user.email, otp_ver.otp_code)
                
                messages.warning(request, "Your account is not verified yet. A new OTP has been sent to your email. Please verify.")
                return redirect('verify_otp')
        except User.DoesNotExist:
            pass

        user = authenticate(request, username=username, password=password)
        if user is not None:
            auth_login(request, user)
            messages.success(request, f"Welcome back, {username}! You have successfully logged in.")
            return redirect('index')
        else:
            messages.error(request, "Invalid username or password. Please try again.")
            return render(request, 'login.html')

    return render(request, 'login.html')

# User Registration View
def register_view(request):
    if request.user.is_authenticated:
        return redirect('index')

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        email = request.POST.get('email', '').strip()
        password = request.POST.get('password', '').strip()
        confirm_password = request.POST.get('confirm_password', '').strip()

        # Basic validations
        if not username or not email or not password or not confirm_password:
            messages.error(request, "All fields are required.")
            return render(request, 'register.html')

        if password != confirm_password:
            messages.error(request, "Passwords do not match.")
            return render(request, 'register.html')

        # Check duplicate username
        if User.objects.filter(username=username).exists():
            messages.error(request, "Username is already taken.")
            return render(request, 'register.html')

        # Check duplicate email
        if User.objects.filter(email=email).exists():
            messages.error(request, "Email address is already registered.")
            return render(request, 'register.html')

        # Create user as inactive and generate OTP
        try:
            with transaction.atomic():
                user = User.objects.create_user(username=username, email=email, password=password)
                user.is_active = False
                user.save()

                otp_ver = OTPVerification(user=user, expires_at=timezone.now())
                otp_ver.generate_new_otp()
                
                # Send email inside atomic block so failure rolls back DB creation
                send_otp_email(user.email, otp_ver.otp_code)

            # Store ID in session
            request.session['pre_verification_user_id'] = user.id
            messages.info(request, "A 6-digit verification code has been sent to your email. Please enter it below.")
            return redirect('verify_otp')
        except Exception as e:
            messages.error(request, f"An error occurred: {str(e)}")
            return render(request, 'register.html')

    return render(request, 'register.html')

# User Logout View
def logout_view(request):
    if request.user.is_authenticated:
        username = request.user.username
        auth_logout(request)
        messages.info(request, f"Goodbye, {username}! You have logged out successfully.")
    return redirect('index')

# Verify OTP View
def verify_otp_view(request):
    user_id = request.session.get('pre_verification_user_id')
    if not user_id:
        messages.error(request, "No verification session found. Please register or login first.")
        return redirect('register')

    try:
        user = User.objects.get(id=user_id)
    except User.DoesNotExist:
        messages.error(request, "User not found. Please register again.")
        return redirect('register')

    if user.is_active:
        messages.info(request, "Your account is already verified. Please login.")
        return redirect('login')

    if request.method == 'POST':
        otp_entered = request.POST.get('otp', '').strip()
        
        if not otp_entered:
            messages.error(request, "OTP is required.")
            return render(request, 'verify_otp.html', {'user_email': user.email})

        try:
            otp_ver = OTPVerification.objects.get(user=user)
            if otp_ver.is_expired():
                messages.error(request, "OTP has expired. Please request a new one.")
                return render(request, 'verify_otp.html', {'user_email': user.email})

            if otp_ver.otp_code == otp_entered:
                user.is_active = True
                user.save()
                # Clean up session
                del request.session['pre_verification_user_id']
                # Log the user in
                auth_login(request, user)
                messages.success(request, f"Email verified successfully! Welcome, {user.username}.")
                return redirect('index')
            else:
                messages.error(request, "Invalid OTP. Please try again.")
                return render(request, 'verify_otp.html', {'user_email': user.email})
        except OTPVerification.DoesNotExist:
            messages.error(request, "No OTP found. Please click resend.")
            return render(request, 'verify_otp.html', {'user_email': user.email})

    return render(request, 'verify_otp.html', {'user_email': user.email})

# Resend OTP View
def resend_otp_view(request):
    user_id = request.session.get('pre_verification_user_id')
    if not user_id:
        messages.error(request, "No verification session found. Please register or login first.")
        return redirect('register')

    try:
        user = User.objects.get(id=user_id)
    except User.DoesNotExist:
        messages.error(request, "User not found. Please register again.")
        return redirect('register')

    if user.is_active:
        messages.info(request, "Your account is already verified. Please login.")
        return redirect('login')

    try:
        otp_ver, created = OTPVerification.objects.get_or_create(
            user=user,
            defaults={'expires_at': timezone.now()}
        )
        otp_ver.generate_new_otp()
        send_otp_email(user.email, otp_ver.otp_code)
        messages.success(request, "A new OTP has been sent to your email.")
    except Exception as e:
        messages.error(request, f"Failed to send OTP: {str(e)}")

    return redirect('verify_otp')

