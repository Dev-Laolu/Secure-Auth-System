from datetime import datetime, timedelta, timezone
from html import escape
from http import cookies
from http.server import BaseHTTPRequestHandler, HTTPServer
import hashlib
import hmac
import json
import os
from pathlib import Path
from urllib.parse import parse_qs, quote_plus


HOST = "127.0.0.1"
PORT = 8000
BASE_DIR = Path(__file__).parent
STYLE_PATH = BASE_DIR / "static" / "styles.css"
USERS_PATH = BASE_DIR / "users.json"

SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-secret-key")
ADMINS = {
    os.environ.get("ADMIN_USERNAME_1", "admin"): os.environ.get("ADMIN_PASSWORD_1", "admin"),
    os.environ.get("ADMIN_USERNAME_2", "devlaolu"): os.environ.get("ADMIN_PASSWORD_2", "adebambo"),
}


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return now_utc().isoformat()


def parse_iso(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def current_reset_bucket() -> int:
    return int(now_utc().timestamp() // 300)


def build_session_token(role: str, username: str) -> str:
    payload = f"{role}:{username}"
    signature = hmac.new(
        SECRET_KEY.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{role}:{username}:{signature}"


def validate_session_token(token: str | None) -> dict[str, str] | None:
    if not token:
        return None

    parts = token.split(":", 2)
    if len(parts) != 3:
        return None

    role, username, signature = parts
    expected = hmac.new(
        SECRET_KEY.encode("utf-8"),
        f"{role}:{username}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None

    if role == "admin" and username in ADMINS:
        return {"role": role, "username": username}

    if role == "user" and find_user(username):
        return {"role": role, "username": username}

    return None


def ensure_user_store() -> None:
    if not USERS_PATH.exists():
        USERS_PATH.write_text("[]\n", encoding="utf-8")


def normalize_user_record(user: dict) -> dict[str, object]:
    login_timestamps = user.get("login_timestamps", [])
    if not isinstance(login_timestamps, list):
        login_timestamps = []

    return {
        "full_name": str(user.get("full_name", "")).strip(),
        "username": str(user.get("username", "")).strip(),
        "email": str(user.get("email", "")).strip(),
        "password_hash": str(user.get("password_hash", "")).strip(),
        "password_salt": str(user.get("password_salt", "")).strip(),
        "created_at": str(user.get("created_at", "")).strip(),
        "login_timestamps": [str(item) for item in login_timestamps],
        "reset_enabled_until": str(user.get("reset_enabled_until", "")).strip(),
    }


def load_users() -> list[dict[str, object]]:
    ensure_user_store()
    try:
        raw_data = json.loads(USERS_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []

    if not isinstance(raw_data, list):
        return []

    return [normalize_user_record(item) for item in raw_data if isinstance(item, dict)]


def save_users(users: list[dict[str, object]]) -> None:
    USERS_PATH.write_text(json.dumps(users, indent=2) + "\n", encoding="utf-8")


def hash_password(password: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()


def username_exists(username: str) -> bool:
    normalized = username.strip().lower()
    return any(str(user.get("username", "")).lower() == normalized for user in load_users())


def find_user(username: str) -> dict[str, object] | None:
    normalized = username.strip().lower()
    for user in load_users():
        if str(user.get("username", "")).lower() == normalized:
            return user
    return None


def validate_user_credentials(username: str, password: str) -> dict[str, object] | None:
    user = find_user(username)
    if not user:
        return None

    supplied_hash = hash_password(password, str(user.get("password_salt", "")))
    if hmac.compare_digest(str(user.get("password_hash", "")), supplied_hash):
        return user
    return None


def update_user_record(updated_user: dict[str, object]) -> None:
    users = load_users()
    updated_username = str(updated_user.get("username", "")).lower()
    for index, user in enumerate(users):
        if str(user.get("username", "")).lower() == updated_username:
            users[index] = updated_user
            save_users(users)
            return


def delete_user(username: str) -> bool:
    users = load_users()
    filtered_users = [user for user in users if str(user.get("username", "")).lower() != username.strip().lower()]
    if len(filtered_users) == len(users):
        return False
    save_users(filtered_users)
    return True


def record_user_login(username: str) -> dict[str, object] | None:
    user = find_user(username)
    if not user:
        return None

    timestamps = list(user.get("login_timestamps", []))
    timestamps.insert(0, now_iso())
    user["login_timestamps"] = timestamps[:20]
    update_user_record(user)
    return user


def create_user(full_name: str, username: str, email: str, password: str) -> tuple[bool, str]:
    if username_exists(username):
        return False, "That username is already registered."

    salt = os.urandom(16).hex()
    users = load_users()
    users.append(
        {
            "full_name": full_name.strip(),
            "username": username.strip(),
            "email": email.strip(),
            "password_hash": hash_password(password, salt),
            "password_salt": salt,
            "created_at": now_iso(),
            "login_timestamps": [],
            "reset_enabled_until": "",
        }
    )
    save_users(users)
    return True, "Account created successfully."


def generate_reset_token(username: str) -> str:
    bucket = current_reset_bucket()
    payload = f"reset:{username.lower()}:{bucket}"
    digest = hmac.new(
        SECRET_KEY.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    digits = str(int(digest[:12], 16)).zfill(12)
    return digits[-6:]


def enable_reset_for_user(username: str) -> tuple[bool, str]:
    user = find_user(username)
    if not user:
        return False, "User not found."

    user["reset_enabled_until"] = (now_utc() + timedelta(minutes=5)).isoformat()
    update_user_record(user)
    return True, generate_reset_token(str(user.get("username", "")))


def reset_is_enabled(user: dict[str, object]) -> bool:
    expires_at = parse_iso(str(user.get("reset_enabled_until", "")))
    return bool(expires_at and expires_at > now_utc())


def update_user_password(username: str, new_password: str) -> bool:
    user = find_user(username)
    if not user:
        return False

    new_salt = os.urandom(16).hex()
    user["password_salt"] = new_salt
    user["password_hash"] = hash_password(new_password, new_salt)
    user["reset_enabled_until"] = ""
    update_user_record(user)
    return True


def page_template(title: str, content: str, flash_html: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>{title}</title>
    <link rel="stylesheet" href="/static/styles.css" />
  </head>
  <body>
    <main class="page-shell">
      {flash_html}
      {content}
    </main>
  </body>
</html>
"""


def flash_markup(kind: str | None, message: str | None) -> str:
    if not kind or not message:
        return ""
    return (
        '<section class="flash-stack" aria-live="polite">'
        f'<div class="flash flash-{escape(kind)}">{escape(message)}</div>'
        "</section>"
    )


def auth_nav(active_page: str) -> str:
    login_class = "nav-link active" if active_page == "login" else "nav-link"
    register_class = "nav-link active" if active_page == "register" else "nav-link"
    reset_class = "nav-link active" if active_page == "reset" else "nav-link"
    return f"""
<nav class="auth-nav">
  <a class="{login_class}" href="/login">Login</a>
  <a class="{register_class}" href="/register">Create Account</a>
  <a class="{reset_class}" href="/reset-password">Reset Password</a>
</nav>
"""


def login_page(kind: str | None = None, message: str | None = None) -> str:
    content = f"""
<section class="card auth-card">
  {auth_nav("login")}
  <div class="eyebrow">Welcome Back</div>
  <h1>General Login</h1>
  <p class="lead">Use the same form for both admin and registered user accounts. Admins go to the dashboard, and users go to their own profile page.</p>

  <form class="auth-form" method="post" action="/login">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" placeholder="Enter username" required />

    <label for="password">Password</label>
    <input id="password" name="password" type="password" placeholder="Enter password" required />

    <button type="submit">Log In</button>
  </form>

  <div class="hint-box">
    <strong>Shared login flow</strong>
    <span>Admin credentials open the admin dashboard.</span>
    <span>User credentials open that user's profile and login history.</span>
  </div>
</section>
"""
    return page_template("Login", content, flash_markup(kind, message))


def register_page(kind: str | None = None, message: str | None = None) -> str:
    content = f"""
<section class="card auth-card">
  {auth_nav("register")}
  <div class="eyebrow">New User</div>
  <h1>Create Account</h1>
  <p class="lead">Create a user account, then sign in from the general login page to see your own profile and login timestamps.</p>

  <form class="auth-form" method="post" action="/register">
    <label for="full_name">Full Name</label>
    <input id="full_name" name="full_name" type="text" placeholder="Enter full name" required />

    <label for="username">Username</label>
    <input id="username" name="username" type="text" placeholder="Choose a username" required />

    <label for="email">Email</label>
    <input id="email" name="email" type="email" placeholder="Enter email address" required />

    <label for="password">Password</label>
    <input id="password" name="password" type="password" placeholder="Create a password" required />

    <button type="submit">Create Account</button>
  </form>
</section>
"""
    return page_template("Create Account", content, flash_markup(kind, message))


def reset_password_page(kind: str | None = None, message: str | None = None) -> str:
    content = f"""
<section class="card auth-card">
  {auth_nav("reset")}
  <div class="eyebrow">Password Help</div>
  <h1>Reset Password</h1>
  <p class="lead">Ask the admin to generate a reset token for your account. The token is numeric and changes every five minutes.</p>

  <form class="auth-form" method="post" action="/reset-password">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" placeholder="Enter your username" required />

    <label for="token">Reset Token</label>
    <input id="token" name="token" type="text" inputmode="numeric" placeholder="Enter the 6-digit token" required />

    <label for="new_password">New Password</label>
    <input id="new_password" name="new_password" type="password" placeholder="Create a new password" required />

    <button type="submit">Update Password</button>
  </form>
</section>
"""
    return page_template("Reset Password", content, flash_markup(kind, message))


def users_table_markup(users: list[dict[str, object]]) -> str:
    if not users:
        return '<div class="empty-state">No user accounts have been created yet.</div>'

    rows = []
    for user in users:
        username = str(user.get("username", ""))
        login_count = len(list(user.get("login_timestamps", [])))
        reset_active = "Active" if reset_is_enabled(user) else "Inactive"
        rows.append(
            f"""
<tr>
  <td>{escape(str(user.get("full_name", "")))}</td>
  <td>{escape(username)}</td>
  <td>{escape(str(user.get("email", "")))}</td>
  <td class="hash-cell">{escape(str(user.get("password_hash", "")))}</td>
  <td>{escape(str(user.get("created_at", "")))}</td>
  <td>{login_count}</td>
  <td>{reset_active}</td>
  <td>
    <div class="action-stack">
      <form method="post" action="/admin/user-action">
        <input type="hidden" name="action" value="reset" />
        <input type="hidden" name="username" value="{escape(username)}" />
        <button class="small-button" type="submit">Generate Token</button>
      </form>
      <form method="post" action="/admin/user-action">
        <input type="hidden" name="action" value="delete" />
        <input type="hidden" name="username" value="{escape(username)}" />
        <button class="small-button danger-button" type="submit">Delete User</button>
      </form>
    </div>
  </td>
</tr>
"""
        )

    return f"""
<div class="table-wrap">
  <table class="user-table">
    <thead>
      <tr>
        <th>Full Name</th>
        <th>Username</th>
        <th>Email</th>
        <th>Password Hash</th>
        <th>Created At</th>
        <th>Logins</th>
        <th>Reset Access</th>
        <th>Actions</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows)}
    </tbody>
  </table>
</div>
"""


def dashboard_page(
    username: str,
    users: list[dict[str, object]],
    kind: str | None = None,
    message: str | None = None,
) -> str:
    content = f"""
<section class="card dashboard-card">
  <div class="dashboard-header">
    <div>
      <div class="eyebrow">Admin Area</div>
      <h1>Welcome back, {escape(username)}</h1>
      <p class="lead">You are signed in as admin and can manage all registered accounts below.</p>
    </div>

    <form method="post" action="/logout">
      <button class="secondary-button" type="submit">Log Out</button>
    </form>
  </div>

  <div class="dashboard-grid">
    <article class="info-panel">
      <h2>Session Status</h2>
      <p>Authenticated</p>
    </article>
    <article class="info-panel">
      <h2>Role</h2>
      <p>Administrator</p>
    </article>
    <article class="info-panel">
      <h2>Registered Users</h2>
      <p>{len(users)}</p>
    </article>
  </div>

  <section class="users-section">
    <div class="section-heading">
      <h2>User Accounts</h2>
      <p>Admin can delete users and generate five-minute password reset tokens. Passwords remain stored safely as hashes, not plain text.</p>
    </div>
    {users_table_markup(users)}
  </section>
</section>
"""
    return page_template("Admin Dashboard", content, flash_markup(kind, message))


def login_history_markup(timestamps: list[str]) -> str:
    if not timestamps:
        return '<div class="empty-state">No previous login timestamps yet. Your next sign-in will appear here.</div>'

    items = [f'<li class="timeline-item">{escape(timestamp)}</li>' for timestamp in timestamps]
    return f'<ol class="timeline">{"".join(items)}</ol>'


def user_profile_page(
    user: dict[str, object],
    kind: str | None = None,
    message: str | None = None,
) -> str:
    full_name = str(user.get("full_name", "User"))
    username = str(user.get("username", ""))
    email = str(user.get("email", ""))
    created_at = str(user.get("created_at", ""))
    login_timestamps = list(user.get("login_timestamps", []))

    content = f"""
<section class="card dashboard-card">
  <div class="dashboard-header">
    <div>
      <div class="eyebrow">User Profile</div>
      <h1>Welcome back, {escape(full_name)}</h1>
      <p class="lead">This is your personal profile. Only your own login timestamps are shown here.</p>
    </div>

    <form method="post" action="/logout">
      <button class="secondary-button" type="submit">Log Out</button>
    </form>
  </div>

  <div class="dashboard-grid">
    <article class="info-panel">
      <h2>Username</h2>
      <p>{escape(username)}</p>
    </article>
    <article class="info-panel">
      <h2>Email</h2>
      <p>{escape(email)}</p>
    </article>
    <article class="info-panel">
      <h2>Account Created</h2>
      <p>{escape(created_at)}</p>
    </article>
  </div>

  <section class="users-section">
    <div class="section-heading">
      <h2>Your Login Timestamps</h2>
      <p>Each time you sign in, a fresh timestamp is added at the top of your history.</p>
    </div>
    {login_history_markup(login_timestamps)}
  </section>
</section>
"""
    return page_template("User Profile", content, flash_markup(kind, message))


class AdminLoginHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        path, _, query_string = self.path.partition("?")
        params = parse_qs(query_string)
        kind = params.get("flash", [None])[0]
        message = params.get("message", [None])[0]
        session = self.get_session()

        if path == "/":
            if session and session["role"] == "admin":
                self.redirect("/dashboard")
            elif session and session["role"] == "user":
                self.redirect("/profile")
            else:
                self.redirect("/login")
            return

        if path == "/static/styles.css":
            self.serve_stylesheet()
            return

        if path == "/login":
            self.send_html(login_page(kind, message))
            return

        if path == "/register":
            self.send_html(register_page(kind, message))
            return

        if path == "/reset-password":
            self.send_html(reset_password_page(kind, message))
            return

        if path == "/dashboard":
            if not session or session["role"] != "admin":
                self.redirect_with_flash("/login", "error", "Please log in as an admin to continue.")
                return
            self.send_html(dashboard_page(session["username"], load_users(), kind, message))
            return

        if path == "/profile":
            if not session or session["role"] != "user":
                self.redirect_with_flash("/login", "error", "Please log in with your user account to continue.")
                return
            user = find_user(session["username"])
            if not user:
                self.clear_session_and_redirect("/login", "Your account could not be found.")
                return
            self.send_html(user_profile_page(user, kind, message))
            return

        self.send_error(404, "Page not found")

    def do_POST(self) -> None:
        if self.path == "/login":
            self.handle_login()
            return

        if self.path == "/register":
            self.handle_register()
            return

        if self.path == "/reset-password":
            self.handle_reset_password()
            return

        if self.path == "/admin/user-action":
            self.handle_admin_user_action()
            return

        if self.path == "/logout":
            self.handle_logout()
            return

        self.send_error(404, "Page not found")

    def handle_login(self) -> None:
        form_data = self.read_form_data()
        username = form_data.get("username", [""])[0].strip()
        password = form_data.get("password", [""])[0]

        if username in ADMINS and password == ADMINS[username]:
            self.start_session("admin", username, "/dashboard", "Welcome back, admin.")
            return

        user = validate_user_credentials(username, password)
        if user:
            updated_user = record_user_login(str(user.get("username", "")))
            if not updated_user:
                self.redirect_with_flash("/login", "error", "Unable to load your profile right now.")
                return
            self.start_session(
                "user",
                str(updated_user.get("username", "")),
                "/profile",
                f"Welcome back, {str(updated_user.get('full_name', 'user'))}.",
            )
            return

        self.redirect_with_flash("/login", "error", "Invalid username or password.")

    def handle_register(self) -> None:
        form_data = self.read_form_data()
        full_name = form_data.get("full_name", [""])[0].strip()
        username = form_data.get("username", [""])[0].strip()
        email = form_data.get("email", [""])[0].strip()
        password = form_data.get("password", [""])[0]

        if not full_name or not username or not email or not password:
            self.redirect_with_flash("/register", "error", "All fields are required.")
            return

        if len(password) < 6:
            self.redirect_with_flash("/register", "error", "Password must be at least 6 characters long.")
            return

        created, message = create_user(full_name, username, email, password)
        if created:
            self.redirect_with_flash("/login", "success", "Account created successfully. Please log in.")
            return

        self.redirect_with_flash("/register", "error", message)

    def handle_reset_password(self) -> None:
        form_data = self.read_form_data()
        username = form_data.get("username", [""])[0].strip()
        token = form_data.get("token", [""])[0].strip()
        new_password = form_data.get("new_password", [""])[0]

        user = find_user(username)
        if not user:
            self.redirect_with_flash("/reset-password", "error", "User not found.")
            return

        if len(new_password) < 6:
            self.redirect_with_flash("/reset-password", "error", "New password must be at least 6 characters long.")
            return

        if not reset_is_enabled(user):
            self.redirect_with_flash("/reset-password", "error", "Reset access is not active. Ask the admin for a new token.")
            return

        expected_token = generate_reset_token(username)
        if token != expected_token:
            self.redirect_with_flash("/reset-password", "error", "Invalid or expired reset token.")
            return

        update_user_password(username, new_password)
        self.redirect_with_flash("/login", "success", "Password updated successfully. Please log in.")

    def handle_admin_user_action(self) -> None:
        session = self.get_session()
        if not session or session["role"] != "admin":
            self.redirect_with_flash("/login", "error", "Please Login to continue.")
            return

        form_data = self.read_form_data()
        action = form_data.get("action", [""])[0].strip()
        username = form_data.get("username", [""])[0].strip()

        if not username:
            self.redirect_with_flash("/dashboard", "error", "No user was selected.")
            return

        if action == "delete":
            deleted = delete_user(username)
            if deleted:
                self.redirect_with_flash("/dashboard", "success", f"Deleted user account: {username}.")
                return
            self.redirect_with_flash("/dashboard", "error", "User not found.")
            return

        if action == "reset":
            enabled, result = enable_reset_for_user(username)
            if enabled:
                self.redirect_with_flash(
                    "/dashboard",
                    "success",
                    f"Reset token for {username}: {result}. It stays active for five minutes.",
                )
                return
            self.redirect_with_flash("/dashboard", "error", result)
            return

        self.redirect_with_flash("/dashboard", "error", "Unknown admin action.")

    def handle_logout(self) -> None:
        self.send_response(303)
        self.send_header("Location", "/login?flash=success&message=You+have+been+logged+out.")
        self.send_header(
            "Set-Cookie",
            "session=; expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Path=/; SameSite=Lax",
        )
        self.end_headers()

    def start_session(self, role: str, username: str, location: str, message: str) -> None:
        session_token = build_session_token(role, username)
        self.send_response(303)
        self.send_header("Location", f"{location}?flash=success&message={quote_plus(message)}")
        self.send_header(
            "Set-Cookie",
            f"session={session_token}; HttpOnly; Path=/; SameSite=Lax",
        )
        self.end_headers()

    def clear_session_and_redirect(self, location: str, message: str) -> None:
        self.send_response(303)
        self.send_header("Location", f"{location}?flash=error&message={quote_plus(message)}")
        self.send_header(
            "Set-Cookie",
            "session=; expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Path=/; SameSite=Lax",
        )
        self.end_headers()

    def serve_stylesheet(self) -> None:
        css = STYLE_PATH.read_text(encoding="utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/css; charset=utf-8")
        self.end_headers()
        self.wfile.write(css.encode("utf-8"))

    def get_session(self) -> dict[str, str] | None:
        cookie_header = self.headers.get("Cookie")
        if not cookie_header:
            return None

        jar = cookies.SimpleCookie()
        jar.load(cookie_header)
        session_cookie = jar.get("session")
        if not session_cookie:
            return None

        return validate_session_token(session_cookie.value)

    def read_form_data(self) -> dict[str, list[str]]:
        content_length = int(self.headers.get("Content-Length", "0"))
        payload = self.rfile.read(content_length).decode("utf-8")
        return parse_qs(payload)

    def send_html(self, html: str) -> None:
        encoded = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def redirect(self, location: str) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.end_headers()

    def redirect_with_flash(self, path: str, kind: str, message: str) -> None:
        self.redirect(f"{path}?flash={quote_plus(kind)}&message={quote_plus(message)}")

    def log_message(self, format: str, *args) -> None:
        return


if __name__ == "__main__":
    ensure_user_store()
    server = HTTPServer((HOST, PORT), AdminLoginHandler)
    print(f"Server running at http://{HOST}:{PORT}")
    server.serve_forever()
