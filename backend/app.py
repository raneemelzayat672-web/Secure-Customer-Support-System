import os
from datetime import datetime, timezone
from pathlib import Path
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template_string,
    request,
    send_file,
    url_for,
)
from flask_login import (
    LoginManager,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from sqlalchemy import or_

from models import db, User, Ticket, SecurityLog
from validators import (
    ALLOWED_CATEGORIES,
    ALLOWED_PRIORITIES,
    ALLOWED_STATUSES,
    validate_email,
    validate_password_strength,
    validate_ticket_data,
    validate_username,
)
from security_auth import (
    decrypt_sensitive_text,
    encrypt_sensitive_text,
    generate_mfa_qr_base64,
    generate_mfa_secret,
    hash_password,
    is_account_locked,
    register_failed_login,
    reset_login_attempts,
    roles_required,
    verify_mfa_code,
    verify_password,
)
from file_security import resolve_safe_upload_path, validate_uploaded_file
from web_protection import (
    apply_security_headers,
    csrf_protect,
    generate_csrf_token,
    rate_limit_endpoint,
    safe_text,
)
from resource_integrity import compute_file_sha256, safe_parse_json_payload

BASE_DIR = Path(__file__).resolve().parent.parent
DB_DIR = BASE_DIR / "database"
UPLOAD_DIR = BASE_DIR / "uploads"

DB_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("APP_SECRET_KEY", "dev-only-change-in-production-987654321")
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{(DB_DIR / 'support_system.db').as_posix()}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False
app.config["PERMANENT_SESSION_LIFETIME"] = 1800

db.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "يرجى تسجيل الدخول للمتابعة"


@login_manager.user_loader
def load_user(user_id):
    if not user_id or not str(user_id).isdigit():
        return None
    return db.session.get(User, int(user_id))


def log_security_event(event_type, details, username=None):
    ip = request.remote_addr or "local"
    actor = username or (current_user.username if current_user.is_authenticated else "guest")
    entry = SecurityLog(
        event_type=event_type[:50],
        username=str(actor)[:50],
        ip_address=str(ip)[:45],
        details=str(details)[:1000],
    )
    db.session.add(entry)
    db.session.commit()


@app.after_request
def after_request_security(response):
    return apply_security_headers(response)


@app.context_processor
def inject_helpers():
    return {
        "csrf_token": generate_csrf_token,
        "safe_text": safe_text,
    }


@app.errorhandler(400)
def bad_request_error(error):
    return render_template_string("<h3>طلب غير صالح</h3><p>تعذر معالجة البيانات المرسلة.</p>"), 400


@app.errorhandler(403)
def forbidden_error(error):
    return render_template_string("<h3>وصول مرفوض</h3><p>غير مسموح بتنفيذ هذا الطلب.</p>"), 403


@app.errorhandler(404)
def not_found_error(error):
    return render_template_string("<h3>الصفحة غير موجودة</h3><p>الرابط المطلوب غير متاح.</p>"), 404


@app.errorhandler(413)
def file_too_large_error(error):
    flash("حجم الملف أو الطلب أكبر من الحد المسموح به", "danger")
    return redirect(request.referrer or url_for("dashboard"))


@app.errorhandler(429)
def too_many_requests_error(error):
    return render_template_string("<h3>تم تجاوز الحد المسموح للطلبات</h3><p>يرجى الانتظار قليلاً ثم المحاولة مرة أخرى.</p>"), 429


@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return render_template_string("<h3>حدث خطأ داخلي</h3><p>يرجى المحاولة لاحقاً.</p>"), 500


BASE_PAGE = """
<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8">
  <title>{{ title }}</title>
  <style>
    body { font-family: Tahoma, Arial, sans-serif; margin: 24px; background: #f5f7fa; color: #1f2937; }
    nav { background: #1e293b; padding: 12px 18px; border-radius: 8px; margin-bottom: 20px; }
    nav a, nav button { color: #fff; margin-left: 14px; text-decoration: none; background: none; border: none; cursor: pointer; font-size: 14px; }
    .card { background: #fff; padding: 18px; border-radius: 8px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); margin-bottom: 18px; }
    input, select, textarea { width: 100%; padding: 8px; margin: 6px 0 12px; border: 1px solid #cbd5e1; border-radius: 6px; box-sizing: border-box; }
    button.btn { background: #0f766e; color: #fff; padding: 9px 16px; border: none; border-radius: 6px; cursor: pointer; }
    button.btn-danger { background: #b91c1c; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; }
    th, td { border: 1px solid #e2e8f0; padding: 8px; text-align: right; font-size: 13px; }
    th { background: #f1f5f9; }
    .flash { padding: 10px 14px; border-radius: 6px; margin-bottom: 12px; background: #e0f2fe; }
  </style>
</head>
<body>
  <nav>
    <a href="{{ url_for('dashboard') }}">لوحة التحكم</a>
    {% if current_user.is_authenticated %}
      <a href="{{ url_for('setup_mfa') }}">التحقق بخطوتين</a>
      {% if current_user.role == 'admin' %}
        <a href="{{ url_for('admin_panel') }}">لوحة المدير</a>
      {% endif %}
      <form method="post" action="{{ url_for('logout') }}" style="display:inline;">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button type="submit">تسجيل الخروج ({{ safe_text(current_user.username) }})</button>
      </form>
    {% else %}
      <a href="{{ url_for('login') }}">تسجيل الدخول</a>
      <a href="{{ url_for('register') }}">إنشاء حساب</a>
    {% endif %}
  </nav>

  {% with messages = get_flashed_messages(with_categories=true) %}
    {% if messages %}
      {% for cat, msg in messages %}
        <div class="flash">{{ safe_text(msg) }}</div>
      {% endfor %}
    {% endif %}
  {% endwith %}

  {{ content|safe }}
</body>
</html>
"""


def render_page(title, content_html):
    return render_template_string(BASE_PAGE, title=title, content=content_html)


@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
@csrf_protect
@rate_limit_endpoint(max_requests=20, window_seconds=60)
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        ok_u, res_u = validate_username(request.form.get("username", ""))
        ok_e, res_e = validate_email(request.form.get("email", ""))
        ok_p, res_p = validate_password_strength(request.form.get("password", ""))

        if not (ok_u and ok_e and ok_p):
            err_msg = res_u if not ok_u else (res_e if not ok_e else res_p)
            flash(err_msg, "danger")
            return redirect(url_for("register"))

        existing = User.query.filter(or_(User.username == res_u, User.email == res_e)).first()
        if existing:
            flash("اسم المستخدم أو البريد الإلكتروني مسجل بالفعل", "danger")
            return redirect(url_for("register"))

        new_user = User(
            username=res_u,
            email=res_e,
            password_hash=hash_password(res_p),
            role="user",
            mfa_secret=generate_mfa_secret(),
            mfa_enabled=False,
        )
        db.session.add(new_user)
        db.session.commit()
        log_security_event("USER_REGISTERED", f"تم إنشاء حساب جديد للمستخدم {res_u}", username=res_u)
        flash("تم إنشاء الحساب بنجاح، يمكنك الآن تسجيل الدخول", "success")
        return redirect(url_for("login"))

    form_html = f"""
    <div class="card">
      <h2>إنشاء حساب جديد</h2>
      <form method="post">
        <input type="hidden" name="csrf_token" value="{generate_csrf_token()}">
        <label>اسم المستخدم</label>
        <input type="text" name="username" required maxlength="30">
        <label>البريد الإلكتروني</label>
        <input type="email" name="email" required maxlength="120">
        <label>كلمة المرور (8 أحرف على الأقل، حرف كبير وصغير ورقم ورمز خاص)</label>
        <input type="password" name="password" required minlength="8" maxlength="128">
        <button class="btn" type="submit">تسجيل الحساب</button>
      </form>
    </div>
    """
    return render_page("إنشاء حساب", form_html)


@app.route("/login", methods=["GET", "POST"])
@csrf_protect
@rate_limit_endpoint(max_requests=30, window_seconds=60)
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username_input = (request.form.get("username") or "").strip()
        password_input = request.form.get("password") or ""
        mfa_code_input = (request.form.get("mfa_code") or "").strip()

        user = User.query.filter_by(username=username_input).first()
        if not user:
            log_security_event("LOGIN_FAILED", f"محاولة دخول باسم مستخدم غير موجود: {username_input}", username=username_input)
            flash("بيانات الدخول غير صحيحة", "danger")
            return redirect(url_for("login"))

        if is_account_locked(user):
            db.session.commit()
            log_security_event("ACCOUNT_LOCKED_ATTEMPT", "محاولة دخول على حساب مقفل مؤقتاً", username=user.username)
            flash("تم قفل الحساب مؤقتاً بسبب تكرار المحاولات الفاشلة", "danger")
            return redirect(url_for("login"))

        if not verify_password(password_input, user.password_hash):
            register_failed_login(user)
            db.session.commit()
            log_security_event("LOGIN_FAILED", "كلمة مرور غير صحيحة", username=user.username)
            flash("بيانات الدخول غير صحيحة", "danger")
            return redirect(url_for("login"))

        if user.mfa_enabled:
            if not verify_mfa_code(user.mfa_secret, mfa_code_input):
                register_failed_login(user)
                db.session.commit()
                log_security_event("MFA_FAILED", "رمز التحقق بخطوتين غير صحيح", username=user.username)
                flash("رمز التحقق بخطوتين غير صحيح", "danger")
                return redirect(url_for("login"))

        reset_login_attempts(user)
        db.session.commit()
        login_user(user, remember=False)
        log_security_event("LOGIN_SUCCESS", "تم تسجيل الدخول بنجاح", username=user.username)
        return redirect(url_for("dashboard"))

    form_html = f"""
    <div class="card">
      <h2>تسجيل الدخول</h2>
      <form method="post">
        <input type="hidden" name="csrf_token" value="{generate_csrf_token()}">
        <label>اسم المستخدم</label>
        <input type="text" name="username" required>
        <label>كلمة المرور</label>
        <input type="password" name="password" required>
        <label>رمز التحقق بخطوتين (إن كان مفعلاً على الحساب)</label>
        <input type="text" name="mfa_code" maxlength="6" placeholder="123456">
        <button class="btn" type="submit">دخول</button>
      </form>
    </div>
    """
    return render_page("تسجيل الدخول", form_html)


@app.route("/logout", methods=["POST"])
@csrf_protect
@login_required
def logout():
    uname = current_user.username
    logout_user()
    log_security_event("LOGOUT", "تم تسجيل الخروج من النظام", username=uname)
    flash("تم تسجيل الخروج بنجاح", "info")
    return redirect(url_for("login"))


@app.route("/mfa", methods=["GET", "POST"])
@csrf_protect
@login_required
def setup_mfa():
    if not current_user.mfa_secret:
        current_user.mfa_secret = generate_mfa_secret()
        db.session.commit()

    if request.method == "POST":
        action = request.form.get("action")
        if action == "enable":
            code = (request.form.get("code") or "").strip()
            if verify_mfa_code(current_user.mfa_secret, code):
                current_user.mfa_enabled = True
                db.session.commit()
                log_security_event("MFA_ENABLED", "تم تفعيل التحقق بخطوتين")
                flash("تم تفعيل التحقق بخطوتين بنجاح", "success")
            else:
                flash("الرمز غير صحيح، حاول مرة أخرى", "danger")
        elif action == "disable":
            current_user.mfa_enabled = False
            db.session.commit()
            log_security_event("MFA_DISABLED", "تم إيقاف التحقق بخطوتين")
            flash("تم إيقاف التحقق بخطوتين", "info")
        return redirect(url_for("setup_mfa"))

    qr_b64 = generate_mfa_qr_base64(current_user.username, current_user.mfa_secret)
    status_label = "مفعل" if current_user.mfa_enabled else "غير مفعل"

    html = f"""
    <div class="card">
      <h2>إعداد التحقق بخطوتين</h2>
      <p>الحالة الحالية: <strong>{status_label}</strong></p>
      <p>المفتاح السري للتطبيق: <code>{safe_text(current_user.mfa_secret)}</code></p>
      <img src="data:image/png;base64,{qr_b64}" alt="QR Code" width="180">
      <form method="post">
        <input type="hidden" name="csrf_token" value="{generate_csrf_token()}">
        <input type="hidden" name="action" value="enable">
        <label>أدخل الرمز المكون من 6 أرقام لتأكيد التفعيل</label>
        <input type="text" name="code" maxlength="6" required>
        <button class="btn" type="submit">تفعيل التحقق بخطوتين</button>
      </form>
      <form method="post" style="margin-top:10px;">
        <input type="hidden" name="csrf_token" value="{generate_csrf_token()}">
        <input type="hidden" name="action" value="disable">
        <button class="btn btn-danger" type="submit">إيقاف التحقق بخطوتين</button>
      </form>
    </div>
    """
    return render_page("التحقق بخطوتين", html)


@app.route("/dashboard", methods=["GET", "POST"])
@csrf_protect
@login_required
def dashboard():
    if request.method == "POST":
        ok, payload = validate_ticket_data(
            request.form.get("title", ""),
            request.form.get("description", ""),
            request.form.get("category", ""),
            request.form.get("priority", ""),
        )
        if not ok:
            log_security_event("INVALID_TICKET_INPUT", f"رفض إنشاء تذكرة بسبب: {payload}")
            flash(payload, "danger")
            return redirect(url_for("dashboard"))

        attachment_stored = None
        attachment_original = None
        uploaded = request.files.get("attachment")
        if uploaded and uploaded.filename:
            ok_file, file_info = validate_uploaded_file(uploaded)
            if not ok_file:
                log_security_event("FILE_UPLOAD_REJECTED", f"رفض ملف مرفق: {file_info}")
                flash(file_info, "danger")
                return redirect(url_for("dashboard"))

            dest_path = UPLOAD_DIR / file_info["stored_name"]
            uploaded.save(str(dest_path))
            file_hash = compute_file_sha256(str(dest_path))
            attachment_stored = file_info["stored_name"]
            attachment_original = file_info["original_name"]
            log_security_event("FILE_UPLOADED", f"تم رفع الملف {attachment_original} ببصمة {file_hash[:16]}...")

        secret_note = (request.form.get("secret_note") or "").strip()
        encrypted_note = encrypt_sensitive_text(secret_note, app.config["SECRET_KEY"]) if secret_note else None

        ticket = Ticket(
            title=payload["title"],
            description=payload["description"],
            category=payload["category"],
            priority=payload["priority"],
            status="open",
            encrypted_notes=encrypted_note,
            attachment_stored_name=attachment_stored,
            attachment_original_name=attachment_original,
            user_id=current_user.id,
        )
        db.session.add(ticket)
        db.session.commit()
        log_security_event("TICKET_CREATED", f"تم إنشاء تذكرة جديدة بعنوان: {ticket.title}")
        flash("تم إنشاء التذكرة بنجاح", "success")
        return redirect(url_for("dashboard"))

    search_q = (request.args.get("q") or "").strip()
    if current_user.role == "admin":
        query = Ticket.query
    else:
        query = Ticket.query.filter_by(user_id=current_user.id)

    if search_q:
        like_pattern = f"%{search_q}%"
        query = query.filter(or_(Ticket.title.ilike(like_pattern), Ticket.description.ilike(like_pattern)))

    tickets = query.order_by(Ticket.id.desc()).all()

    rows_html = ""
    for t in tickets:
        decrypted_note = decrypt_sensitive_text(t.encrypted_notes, app.config["SECRET_KEY"]) if t.encrypted_notes else "-"
        if t.attachment_stored_name:
            file_link = f'<a href="{url_for("download_attachment", ticket_id=t.id)}">{safe_text(t.attachment_original_name)}</a>'
        else:
            file_link = "لا يوجد"

        rows_html += f"""
        <tr>
          <td>{t.id}</td>
          <td>{safe_text(t.title)}</td>
          <td>{safe_text(t.category)}</td>
          <td>{safe_text(t.priority)}</td>
          <td>{safe_text(t.status)}</td>
          <td>{safe_text(decrypted_note)}</td>
          <td>{file_link}</td>
        </tr>
        """

    html = f"""
    <div class="card">
      <h2>إضافة تذكرة دعم فني جديدة</h2>
      <form method="post" enctype="multipart/form-data">
        <input type="hidden" name="csrf_token" value="{generate_csrf_token()}">
        <label>عنوان التذكرة</label>
        <input type="text" name="title" required maxlength="150">
        <label>وصف المشكلة</label>
        <textarea name="description" rows="3" required maxlength="2000"></textarea>
        <label>التصنيف</label>
        <select name="category">
          <option value="network">network</option>
          <option value="account">account</option>
          <option value="software">software</option>
          <option value="hardware">hardware</option>
          <option value="security">security</option>
        </select>
        <label>الأهمية</label>
        <select name="priority">
          <option value="low">low</option>
          <option value="medium" selected>medium</option>
          <option value="high">high</option>
          <option value="critical">critical</option>
        </select>
        <label>ملاحظة حساسة مشفرة (اختياري)</label>
        <input type="text" name="secret_note" maxlength="300">
        <label>مرفق (pdf, png, jpg, jpeg, txt, log - بحد أقصى 5 ميجابايت)</label>
        <input type="file" name="attachment">
        <button class="btn" type="submit">إرسال التذكرة</button>
      </form>
    </div>

    <div class="card">
      <h2>التذاكر والبحث</h2>
      <form method="get">
        <input type="text" name="q" value="{safe_text(search_q)}" placeholder="ابحث في العنوان أو الوصف">
        <button class="btn" type="submit">بحث</button>
      </form>
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>العنوان</th>
            <th>التصنيف</th>
            <th>الأهمية</th>
            <th>الحالة</th>
            <th>الملاحظة المشفرة</th>
            <th>المرفق</th>
          </tr>
        </thead>
        <tbody>
          {rows_html if rows_html else '<tr><td colspan="7">لا توجد تذاكر مطابقة</td></tr>'}
        </tbody>
      </table>
    </div>
    """
    return render_page("لوحة التحكم", html)


@app.route("/download/<int:ticket_id>")
@login_required
def download_attachment(ticket_id):
    ticket = db.session.get(Ticket, ticket_id)
    if not ticket or not ticket.attachment_stored_name:
        abort(404)

    if current_user.role != "admin" and ticket.user_id != current_user.id:
        log_security_event("UNAUTHORIZED_FILE_ACCESS", f"محاولة تحميل مرفق للتذكرة {ticket_id} بدون صلاحية")
        abort(403)

    safe_path = resolve_safe_upload_path(UPLOAD_DIR, ticket.attachment_stored_name)
    if not safe_path:
        abort(404)

    log_security_event("FILE_DOWNLOADED", f"تم تحميل المرفق الخاص بالتذكرة {ticket_id}")
    return send_file(safe_path, as_attachment=True, download_name=ticket.attachment_original_name)


@app.route("/admin", methods=["GET", "POST"])
@csrf_protect
@login_required
@roles_required("admin")
def admin_panel():
    if request.method == "POST":
        ticket_id_raw = request.form.get("ticket_id", "")
        new_status = request.form.get("status", "")
        if not ticket_id_raw.isdigit() or new_status not in ALLOWED_STATUSES:
            flash("بيانات تحديث الحالة غير صالحة", "danger")
            return redirect(url_for("admin_panel"))

        ticket = db.session.get(Ticket, int(ticket_id_raw))
        if not ticket:
            flash("التذكرة غير موجودة", "danger")
            return redirect(url_for("admin_panel"))

        ticket.status = new_status
        db.session.commit()
        log_security_event("TICKET_STATUS_UPDATED", f"تم تغيير حالة التذكرة {ticket.id} إلى {new_status}")
        flash("تم تحديث حالة التذكرة", "success")
        return redirect(url_for("admin_panel"))

    all_tickets = Ticket.query.order_by(Ticket.id.desc()).all()
    logs = SecurityLog.query.order_by(SecurityLog.id.desc()).limit(50).all()

    tickets_rows = ""
    for t in all_tickets:
        tickets_rows += f"""
        <tr>
          <td>{t.id}</td>
          <td>{safe_text(t.title)}</td>
          <td>{safe_text(t.status)}</td>
          <td>
            <form method="post" style="display:flex; gap:6px; align-items:center;">
              <input type="hidden" name="csrf_token" value="{generate_csrf_token()}">
              <input type="hidden" name="ticket_id" value="{t.id}">
              <select name="status" style="width:auto; margin:0;">
                <option value="open" {"selected" if t.status == "open" else ""}>open</option>
                <option value="in_progress" {"selected" if t.status == "in_progress" else ""}>in_progress</option>
                <option value="resolved" {"selected" if t.status == "resolved" else ""}>resolved</option>
                <option value="closed" {"selected" if t.status == "closed" else ""}>closed</option>
              </select>
              <button class="btn" type="submit">تحديث</button>
            </form>
          </td>
        </tr>
        """

    logs_rows = ""
    for lg in logs:
        logs_rows += f"""
        <tr>
          <td>{lg.id}</td>
          <td>{safe_text(lg.event_type)}</td>
          <td>{safe_text(lg.username)}</td>
          <td>{safe_text(lg.ip_address)}</td>
          <td>{safe_text(lg.details)}</td>
          <td>{lg.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</td>
        </tr>
        """

    html = f"""
    <div class="card">
      <h2>إدارة التذاكر (صلاحية المدير)</h2>
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>العنوان</th>
            <th>الحالة الحالية</th>
            <th>تغيير الحالة</th>
          </tr>
        </thead>
        <tbody>
          {tickets_rows if tickets_rows else '<tr><td colspan="4">لا توجد تذاكر</td></tr>'}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>سجل الأحداث الأمنية (آخر 50 حدثاً)</h2>
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>نوع الحدث</th>
            <th>المستخدم</th>
            <th>العنوان</th>
            <th>التفاصيل</th>
            <th>الوقت</th>
          </tr>
        </thead>
        <tbody>
          {logs_rows if logs_rows else '<tr><td colspan="6">لا توجد أحداث مسجلة</td></tr>'}
        </tbody>
      </table>
    </div>
    """
    return render_page("لوحة المدير", html)


@app.route("/api/health-check", methods=["POST"])
@rate_limit_endpoint(max_requests=30, window_seconds=60)
def api_health_check():
    ok, data = safe_parse_json_payload(request.get_data())
    if not ok:
        return {"status": "error", "message": data}, 400
    return {"status": "ok", "received_keys": len(data) if isinstance(data, dict) else 1}, 200


def seed_initial_data():
    db.create_all()
    if not User.query.filter_by(username="admin").first():
        admin_user = User(
            username="admin",
            email="admin@securesupport.local",
            password_hash=hash_password("Admin@12345"),
            role="admin",
            mfa_secret=generate_mfa_secret(),
            mfa_enabled=False,
        )
        db.session.add(admin_user)
    if not User.query.filter_by(username="demo_user").first():
        normal_user = User(
            username="demo_user",
            email="demo@securesupport.local",
            password_hash=hash_password("User@12345"),
            role="user",
            mfa_secret=generate_mfa_secret(),
            mfa_enabled=False,
        )
        db.session.add(normal_user)

    db.session.commit()


if __name__ == "__main__":
    with app.app_context():
        seed_initial_data()
    app.run(host="127.0.0.1", port=5000, debug=False)