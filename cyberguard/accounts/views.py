from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login as auth_login, logout as auth_logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.contrib.auth.hashers import make_password
from django.contrib.auth import update_session_auth_hash
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.urls import reverse

from .forms import RegisterForm, LoginForm, OTPForm, ForgotPasswordForm, ResetPasswordForm
from .models import UserProfile, OTPVerification, LoginHistory
from .utils import get_client_ip, get_user_agent, send_otp_email, send_security_alert_email, password_strength_score
from logs_app.models import ActivityLog
from threats.engine import analyze_login


# ---------------------------------------------------------------------------
# REGISTRATION
# ---------------------------------------------------------------------------
def register_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard:home")

    if request.method == "POST":
        form = RegisterForm(request.POST)
        if form.is_valid():
            data = form.cleaned_data
            names = data["full_name"].split(" ", 1)
            first_name = names[0]
            last_name = names[1] if len(names) > 1 else ""

            user = User.objects.create(
                username=data["username"],
                email=data["email"],
                first_name=first_name,
                last_name=last_name,
                password=make_password(data["password1"]),
                is_active=True,
            )
            # The post_save signal on User already created a UserProfile - update it.
            profile, _ = UserProfile.objects.get_or_create(user=user)
            profile.security_score = password_strength_score(data["password1"])
            profile.save(update_fields=["security_score"])
            ActivityLog.record(user, "registration", "New account created.", request)

            # Generate & send OTP for email verification
            otp = OTPVerification.objects.create(user=user, code=OTPVerification.generate_code(), purpose="signup")
            send_otp_email(user, otp.code, purpose="signup")

            request.session["pending_verification_user_id"] = user.id
            messages.success(request, "Account created! Please check your email for the verification code.")
            return redirect("accounts:verify_otp")
    else:
        form = RegisterForm()

    return render(request, "accounts/register.html", {"form": form})


# ---------------------------------------------------------------------------
# OTP VERIFICATION
# ---------------------------------------------------------------------------
def verify_otp_view(request):
    user_id = request.session.get("pending_verification_user_id")
    if not user_id:
        messages.error(request, "No pending verification found. Please register or log in again.")
        return redirect("accounts:login")

    user = get_object_or_404(User, id=user_id)

    if request.method == "POST":
        form = OTPForm(request.POST)
        if form.is_valid():
            code = form.cleaned_data["code"]
            otp = OTPVerification.objects.filter(user=user, code=code, purpose="signup").order_by("-created_at").first()

            if otp and otp.is_valid():
                otp.is_used = True
                otp.save(update_fields=["is_used"])

                profile, _ = UserProfile.objects.get_or_create(user=user)
                profile.email_verified = True
                profile.save(update_fields=["email_verified"])

                ActivityLog.record(user, "otp_verify", "Email verified successfully via OTP.", request)
                del request.session["pending_verification_user_id"]

                messages.success(request, "Email verified successfully! You can now log in.")
                return redirect("accounts:login")
            else:
                messages.error(request, "Invalid or expired OTP code. Please try again.")
    else:
        form = OTPForm()

    return render(request, "accounts/verify_otp.html", {"form": form, "email": user.email})


def resend_otp_view(request):
    user_id = request.session.get("pending_verification_user_id")
    if not user_id:
        return redirect("accounts:login")
    user = get_object_or_404(User, id=user_id)
    otp = OTPVerification.objects.create(user=user, code=OTPVerification.generate_code(), purpose="signup")
    send_otp_email(user, otp.code, purpose="signup")
    messages.info(request, "A new verification code has been sent to your email.")
    return redirect("accounts:verify_otp")


# ---------------------------------------------------------------------------
# LOGIN / LOGOUT
# ---------------------------------------------------------------------------
def login_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard:home")

    if request.method == "POST":
        form = LoginForm(request.POST)
        if form.is_valid():
            identifier = form.cleaned_data["username"]
            password = form.cleaned_data["password"]
            ip_address = get_client_ip(request)
            user_agent = get_user_agent(request)

            # Allow login via username OR email
            try:
                user_obj = User.objects.get(email=identifier) if "@" in identifier else User.objects.get(username=identifier)
            except User.DoesNotExist:
                user_obj = None

            if user_obj is not None:
                profile, _ = UserProfile.objects.get_or_create(user=user_obj)
                profile.check_and_auto_unlock()

                if profile.is_locked:
                    messages.error(request, "Your account is locked due to multiple failed login attempts. "
                                             "Please try again later or reset your password.")
                    ActivityLog.record(user_obj, "failed_login", "Login attempt on locked account.", request)
                    return render(request, "accounts/login.html", {"form": form})

            user = authenticate(request, username=user_obj.username if user_obj else identifier, password=password)

            if user is not None:
                profile, _ = UserProfile.objects.get_or_create(user=user)

                # Successful login
                auth_login(request, user)
                request.session["last_activity_ts"] = timezone.now().timestamp()

                profile.failed_login_attempts = 0
                profile.last_login_ip = ip_address
                profile.save(update_fields=["failed_login_attempts", "last_login_ip"])

                LoginHistory.objects.create(user=user, ip_address=ip_address, user_agent=user_agent,
                                             was_successful=True)
                ActivityLog.record(user, "login", "User logged in successfully.", request)

                # Run threat detection rules on this login event
                alerts = analyze_login(user, request, ip_address, user_agent, True)
                if alerts:
                    send_security_alert_email(
                        user, "Suspicious Login Activity Detected",
                        "We detected unusual activity on your account during your last login. "
                        "If this wasn't you, please change your password immediately."
                    )

                send_security_alert_email(
                    user, "New Login to Your Account",
                    f"A new login was detected from IP {ip_address} at {timezone.now():%Y-%m-%d %H:%M}."
                )

                messages.success(request, f"Welcome back, {user.first_name or user.username}!")
                return redirect("dashboard:home")
            else:
                if user_obj is not None:
                    profile, _ = UserProfile.objects.get_or_create(user=user_obj)
                    profile.failed_login_attempts += 1
                    profile.save(update_fields=["failed_login_attempts"])

                    LoginHistory.objects.create(user=user_obj, ip_address=ip_address, user_agent=user_agent,
                                                 was_successful=False)
                    ActivityLog.record(user_obj, "failed_login", "Incorrect password entered.", request)

                    analyze_login(user_obj, request, ip_address, user_agent, False)

                    max_attempts = settings.MAX_FAILED_LOGIN_ATTEMPTS
                    if profile.failed_login_attempts >= max_attempts:
                        profile.lock_account(minutes=settings.ACCOUNT_LOCKOUT_DURATION_MINUTES)
                        ActivityLog.record(user_obj, "account_locked",
                                           f"Account locked after {max_attempts} failed attempts.", request)
                        send_security_alert_email(
                            user_obj, "Account Locked",
                            f"Your account was locked after {max_attempts} consecutive failed login attempts. "
                            f"It will unlock automatically in {settings.ACCOUNT_LOCKOUT_DURATION_MINUTES} minutes."
                        )
                        messages.error(request, "Too many failed attempts. Your account has been locked temporarily.")
                    else:
                        remaining = max_attempts - profile.failed_login_attempts
                        messages.error(request, f"Invalid credentials. {remaining} attempt(s) remaining before lockout.")
                else:
                    messages.error(request, "Invalid credentials. Please check your username/email and password.")
    else:
        form = LoginForm()

    return render(request, "accounts/login.html", {"form": form})


@login_required
def logout_view(request):
    ActivityLog.record(request.user, "logout", "User logged out.", request)
    auth_logout(request)
    messages.info(request, "You have been logged out successfully.")
    return redirect("core:landing")


# ---------------------------------------------------------------------------
# FORGOT / RESET PASSWORD
# ---------------------------------------------------------------------------
def forgot_password_view(request):
    if request.method == "POST":
        form = ForgotPasswordForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data["email"]
            try:
                user = User.objects.get(email=email)
                otp = OTPVerification.objects.create(user=user, code=OTPVerification.generate_code(), purpose="reset")
                send_otp_email(user, otp.code, purpose="reset")
                request.session["password_reset_user_id"] = user.id
                messages.success(request, "A password reset code has been sent to your email.")
                return redirect("accounts:reset_password")
            except User.DoesNotExist:
                # Do not reveal whether the email exists - generic message
                messages.success(request, "If that email exists in our system, a reset code has been sent.")
                return redirect("accounts:forgot_password")
    else:
        form = ForgotPasswordForm()

    return render(request, "accounts/forgot_password.html", {"form": form})


def reset_password_view(request):
    user_id = request.session.get("password_reset_user_id")
    if not user_id:
        messages.error(request, "Please request a password reset code first.")
        return redirect("accounts:forgot_password")

    user = get_object_or_404(User, id=user_id)

    if request.method == "POST":
        otp_form = OTPForm(request.POST)
        pwd_form = ResetPasswordForm(request.POST)
        if otp_form.is_valid() and pwd_form.is_valid():
            code = otp_form.cleaned_data["code"]
            otp = OTPVerification.objects.filter(user=user, code=code, purpose="reset").order_by("-created_at").first()

            if otp and otp.is_valid():
                otp.is_used = True
                otp.save(update_fields=["is_used"])

                user.set_password(pwd_form.cleaned_data["password1"])
                user.save()

                profile, _ = UserProfile.objects.get_or_create(user=user)
                profile.unlock_account()
                profile.security_score = password_strength_score(pwd_form.cleaned_data["password1"])
                profile.save(update_fields=["security_score"])

                ActivityLog.record(user, "password_reset", "Password reset successfully via OTP.", request)
                send_security_alert_email(
                    user, "Password Reset Successful",
                    "Your account password was just reset. If you did not perform this action, contact support immediately."
                )

                del request.session["password_reset_user_id"]
                messages.success(request, "Password reset successful! Please log in with your new password.")
                return redirect("accounts:login")
            else:
                messages.error(request, "Invalid or expired OTP code.")
    else:
        otp_form = OTPForm()
        pwd_form = ResetPasswordForm()

    return render(request, "accounts/reset_password.html",
                  {"otp_form": otp_form, "pwd_form": pwd_form, "email": user.email})


@login_required
def change_password_view(request):
    if request.method == "POST":
        pwd_form = ResetPasswordForm(request.POST)
        if pwd_form.is_valid():
            request.user.set_password(pwd_form.cleaned_data["password1"])
            request.user.save()
            update_session_auth_hash(request, request.user)

            profile, _ = UserProfile.objects.get_or_create(user=request.user)
            profile.security_score = password_strength_score(pwd_form.cleaned_data["password1"])
            profile.save(update_fields=["security_score"])

            ActivityLog.record(request.user, "password_change", "Password changed by user.", request)
            send_security_alert_email(
                request.user, "Password Changed",
                "Your account password was just changed. If this wasn't you, reset your password immediately."
            )
            messages.success(request, "Password changed successfully.")
            return redirect("dashboard:home")
    else:
        pwd_form = ResetPasswordForm()

    return render(request, "accounts/change_password.html", {"pwd_form": pwd_form})
