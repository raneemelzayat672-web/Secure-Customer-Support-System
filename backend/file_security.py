import os
import uuid
from pathlib import Path
from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "txt", "log"}
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024


def is_allowed_filename(filename):
    if not filename or not isinstance(filename, str):
        return False
    cleaned = secure_filename(filename)
    if not cleaned or "." not in cleaned:
        return False
    parts = cleaned.rsplit(".", 1)
    ext = parts[1].lower()
    return ext in ALLOWED_EXTENSIONS


def validate_uploaded_file(file_storage):
    if file_storage is None or not file_storage.filename:
        return False, "لم يتم اختيار ملف صالح"

    if not is_allowed_filename(file_storage.filename):
        return False, "نوع أو امتداد الملف غير مسموح به"

    file_storage.stream.seek(0, os.SEEK_END)
    file_size = file_storage.stream.tell()
    file_storage.stream.seek(0)

    if file_size <= 0:
        return False, "الملف فارغ وغير صالح"

    if file_size > MAX_FILE_SIZE_BYTES:
        return False, "حجم الملف يتجاوز الحد الأقصى المسموح وهو 5 ميجابايت"

    safe_original_name = secure_filename(file_storage.filename)
    ext = safe_original_name.rsplit(".", 1)[1].lower()
    stored_name = f"{uuid.uuid4().hex}.{ext}"

    return True, {
        "stored_name": stored_name,
        "original_name": safe_original_name,
        "size": file_size,
    }


def resolve_safe_upload_path(upload_folder, stored_name):
    base_dir = Path(upload_folder).resolve()
    safe_name = secure_filename(stored_name)
    if not safe_name or safe_name != stored_name:
        return None
    target_path = (base_dir / safe_name).resolve()
    if base_dir not in target_path.parents:
        return None
    if not target_path.exists() or not target_path.is_file():
        return None
    return str(target_path)