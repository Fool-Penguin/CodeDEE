"""Python example demonstrating VULN-AUTH-001 (CWE-798: Hard-coded Credentials)."""
import os

# VULNERABLE: plaintext API key and database password hard-coded in source
API_KEY = "sk-live-9f8e7d6c5b4a3210"
DB_PASSWORD = "prod_db_password_123!"

# SAFE: loaded from environment variables (not flagged)
SAFE_API_KEY = os.getenv("API_KEY")
SAFE_DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
