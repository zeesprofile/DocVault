"""Routes for registration, login and logout."""

from urllib.parse import urlparse

from flask import flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from app.blueprints.auth import auth_bp
from app.blueprints.auth.forms import LOGIN_ERROR, LoginForm, RegistrationForm
from app.extensions import db, limiter
from app.models import User

# Used so that logging in with an unknown email takes about as long as
# logging in with a real one (prevents guessing emails from response time).
_DUMMY_HASH = generate_password_hash("docvault-timing-placeholder")


def is_safe_redirect_url(target):
    """Allow only local paths such as '/dashboard' (blocks open redirects)."""
    if not target or not isinstance(target, str):
        return False
    if "\\" in target or any(ord(char) < 32 for char in target):
        return False
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc:
        return False
    return target.startswith("/") and not target.startswith("//")


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute;20 per hour", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data)
        user.set_password(form.password.data)
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            # Two sign-ups raced, or a database rule was hit.
            db.session.rollback()
            flash("That username or email is already in use.", "error")
            return render_template("auth/register.html", form=form)

        flash("Account created. You can now sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute;50 per hour", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = db.session.scalar(select(User).where(User.email == email))

        if user is None:
            check_password_hash(_DUMMY_HASH, form.password.data)  # timing guard
            password_ok = False
        else:
            password_ok = user.check_password(form.password.data)

        if password_ok and user.is_active:
            session.clear()  # drop any data from before login
            login_user(user)
            flash(f"Welcome back, {user.username}.", "success")

            next_url = request.args.get("next")
            if is_safe_redirect_url(next_url):
                return redirect(next_url)
            return redirect(url_for("dashboard.index"))

        # Same message for wrong password, unknown email and disabled account.
        flash(LOGIN_ERROR, "error")

    return render_template("auth/login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("main.index"))