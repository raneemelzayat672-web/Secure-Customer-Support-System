import hashlib
import json
import signal
from contextlib import contextmanager

MAX_JSON_DEPTH = 5
MAX_JSON_KEYS = 50
MAX_REQUEST_BODY_BYTES = 1 * 1024 * 1024


def compute_file_sha256(file_path):
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_file_integrity(file_path, expected_sha256):
    if not file_path or not expected_sha256:
        return False
    actual_hash = compute_file_sha256(file_path)
    return actual_hash.lower() == expected_sha256.strip().lower()


def _check_json_structure(obj, current_depth=0):
    if current_depth > MAX_JSON_DEPTH:
        raise ValueError("تعمق البيانات المتداخلة يتجاوز الحد المسموح")
    if isinstance(obj, dict):
        if len(obj) > MAX_JSON_KEYS:
            raise ValueError("عدد المفاتيح في البيانات يتجاوز الحد المسموح")
        for _, v in obj.items():
            _check_json_structure(v, current_depth + 1)
    elif isinstance(obj, list):
        if len(obj) > MAX_JSON_KEYS:
            raise ValueError("عدد العناصر في القائمة يتجاوز الحد المسموح")
        for item in obj:
            _check_json_structure(item, current_depth + 1)


def safe_parse_json_payload(raw_bytes):
    if raw_bytes is None:
        return False, "لا توجد بيانات للتحليل"
    if len(raw_bytes) > MAX_REQUEST_BODY_BYTES:
        return False, "حجم البيانات المرسلة يتجاوز الحد المسموح"
    try:
        decoded_text = raw_bytes.decode("utf-8")
        parsed = json.loads(decoded_text)
        _check_json_structure(parsed, current_depth=0)
        return True, parsed
    except Exception:
        return False, "تعذر تحليل البيانات بشكل آمن"


@contextmanager
def execution_timeout_guard(seconds=5):
    if hasattr(signal, "SIGALRM"):
        def _timeout_handler(signum, frame):
            raise TimeoutError("تجاوزت العملية الحد الزمني المسموح")
        previous_handler = signal.signal(signal.SIGALRM, _timeout_handler)
        signal.alarm(seconds)
        try:
            yield
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous_handler)
    else:
        yield