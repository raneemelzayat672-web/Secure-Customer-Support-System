# CSS404_Secure_Support — Security Requirements & Test Report

## 1. Project Overview
A Flask-based secure support system (`app.py`) developed for **CSS404**, implementing security controls across Lectures 3–9:
- Input validation and safe payload handling (`validators.py`, `web_protection.py`)
- Authentication, session security, RBAC, and MFA (`security_auth.py`, `models.py`)
- Cryptographic integrity and file upload/download protection (`resource_integrity.py`, `file_security.py`)
- Resource limits, error handling (`400`/`413`), and security audit logging (`SecurityLog`)

## 2. Security Test Cases Summary (Lectures 3–9)
Evidence screenshots are stored in the `security_tests/` directory.

| Test ID | Lecture / Domain | Test Description & Control Verified | Status | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **TC-L3-01** | Lecture 3: Input & Validation | Validate required fields and reject malformed/invalid inputs | Passed | `security_tests/TC-L3-01.png` |
| **TC-L3-02** | Lecture 3: Input & Validation | Enforce field length, type, and format constraints | Passed | `security_tests/TC-L3-02.png` |
| **TC-L3-03** | Lecture 3: Input & Validation | Verify safe handling of boundary/edge-case values | Passed | `security_tests/TC-L3-03.png` |
| **TC-L4-01** | Lecture 4: Auth & Session | Verify login authentication and password verification | Passed | `security_tests/TC-L4-01.png` |
| **TC-L4-02** | Lecture 4: Auth & Session | Verify session protection and logout invalidation | Passed | `security_tests/TC-L4-02.png` |
| **TC-L4-03** | Lecture 4: Auth & Session | Verify brute-force / failed-login protection controls | Passed | `security_tests/TC-L4-03.png` |
| **TC-L5-01** | Lecture 5: Access Control & MFA | Verify Multi-Factor Authentication (MFA) enforcement | Passed | `security_tests/TC-L5-01.png` |
| **TC-L5-02** | Lecture 5: Access Control & MFA | Verify Role-Based Access Control (`admin` vs standard user) | Passed | `security_tests/TC-L5-02.png` |
| **TC-L5-03** | Lecture 5: Access Control & MFA | Verify unauthorized privilege escalation is blocked | Passed | `security_tests/TC-L5-03.png` |
| **TC-L6-01** | Lecture 6: Crypto & Integrity | Verify sensitive data protection and hashing/integrity checks | Passed | `security_tests/TC-L6-01.png` |
| **TC-L6-02** | Lecture 6: Crypto & Integrity | Verify data integrity validation (`resource_integrity.py`) | Passed | `security_tests/TC-L6-02.png` |
| **TC-L6-03** | Lecture 6: Crypto & Integrity | Verify tamper detection and audit log recording | Passed | `security_tests/TC-L6-03.png` |
| **TC-L7-01** | Lecture 7: Access Control | Block unauthorized access to restricted routes/resources | Passed | `security_tests/TC-L7-01.png` |
| **TC-L7-02** | Lecture 7: File Security | Enforce safe file path resolution and prevent path traversal | Passed | `security_tests/TC-L7-02.png` |
| **TC-L7-03** | Lecture 7: Authorization | Restrict ticket/record access by ownership or `admin` role | Passed | `security_tests/TC-L7-03.png` |
| **TC-L8-01** | Lecture 8: XSS & Input Defense | Reject dangerous/script payloads and sanitize output | Passed | `security_tests/TC-L8-01.png` |
| **TC-L8-02** | Lecture 8: SQLi Prevention | Test search with `' OR '1'='1` without SQL injection or data leak | Passed | `security_tests/TC-L8-02.png` |
| **TC-L8-03** | Lecture 8: API Validation | Reject invalid JSON payload on `/api/health-check` safely (`400`) | Passed | `security_tests/TC-L8-03.png` |
| **TC-L9-01** | Lecture 9: Malware / Upload Policy | Test disallowed file upload against attachment validation policy | Reviewed | `security_tests/TC-L9-01.png` |
| **TC-L9-02** | Lecture 9: Resource Limits | Send oversized payload (`7 MB`) and verify server stability | Passed | `security_tests/TC-L9-02.png` |
| **TC-L9-03** | Lecture 9: File Integrity & Logging | Upload permitted file, compute SHA-256, and record `SecurityLog` | Passed | `security_tests/TC-L9-03.png` |

## 3. How to Run the Application
1. Navigate to `D:\node_simulation.py\CSS404_Secure_Support`
2. Activate virtual environment: `.\venv\Scripts\Activate.ps1`
3. Run server: `python backend/app.py`
4. Open `http://127.0.0.1:5000`

## 4. Notes
- All screenshots (`TC-L3-01.png` to `TC-L9-03.png`) and `sdlc_threat_model.md` are inside `security_tests/`.
- Oversized payloads (`7 MB`) and malformed JSON (`400`) are safely handled without crashing the server.