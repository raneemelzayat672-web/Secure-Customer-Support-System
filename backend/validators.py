import re

ALLOWED_CATEGORIES = {"network", "account", "software", "hardware", "security"}
ALLOWED_PRIORITIES = {"low", "medium", "high", "critical"}
ALLOWED_STATUSES = {"open", "in_progress", "resolved", "closed"}

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_]{3,30}$")
EMAIL_PATTERN = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
DANGEROUS_PATTERNS = re.compile(r"(<script|javascript:|onerror=|onload=|union\s+select|--|;|\||`)", re.IGNORECASE)


def validate_username(username):
    if not isinstance(username, str):
        return False, "اسم المستخدم غير صالح"
    cleaned = username.strip()
    if not USERNAME_PATTERN.match(cleaned):
        return False, "اسم المستخدم يجب أن يكون من 3 إلى 30 حرفاً أو رقماً أو شرطة سفلية فقط"
    return True, cleaned


def validate_email(email):
    if not isinstance(email, str):
        return False, "البريد الإلكتروني غير صالح"
    cleaned = email.strip().lower()
    if len(cleaned) > 120 or not EMAIL_PATTERN.match(cleaned):
        return False, "صيغة البريد الإلكتروني غير صحيحة"
    return True, cleaned


def validate_password_strength(password):
    if not isinstance(password, str):
        return False, "كلمة المرور غير صالحة"
    if len(password) < 8 or len(password) > 128:
        return False, "كلمة المرور يجب أن تكون من 8 إلى 128 حرفاً"
    if not re.search(r"[A-Z]", password):
        return False, "كلمة المرور يجب أن تحتوي على حرف كبير واحد على الأقل"
    if not re.search(r"[a-z]", password):
        return False, "كلمة المرور يجب أن تحتوي على حرف صغير واحد على الأقل"
    if not re.search(r"[0-9]", password):
        return False, "كلمة المرور يجب أن تحتوي على رقم واحد على الأقل"
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "كلمة المرور يجب أن تحتوي على رمز خاص واحد على الأقل"
    return True, password


def validate_ticket_data(title, description, category, priority):
    if not isinstance(title, str) or not isinstance(description, str):
        return False, "العنوان أو الوصف غير صالح"

    clean_title = title.strip()
    clean_description = description.strip()

    if len(clean_title) < 3 or len(clean_title) > 150:
        return False, "عنوان التذكرة يجب أن يكون بين 3 و 150 حرفاً"
    if len(clean_description) < 10 or len(clean_description) > 2000:
        return False, "وصف التذكرة يجب أن يكون بين 10 و 2000 حرف"
    if category not in ALLOWED_CATEGORIES:
        return False, "التصنيف المختار غير مسموح به"
    if priority not in ALLOWED_PRIORITIES:
        return False, "درجة الأهمية المختارة غير مسموحة"
    if DANGEROUS_PATTERNS.search(clean_title) or DANGEROUS_PATTERNS.search(clean_description):
        return False, "تم اكتشاف مدخلات غير مسموحة أو أنماط خطيرة"

    return True, {
        "title": clean_title,
        "description": clean_description,
        "category": category,
        "priority": priority,
    }
