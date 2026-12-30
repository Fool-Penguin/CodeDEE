"""Paired vulnerable vs. safe tests for CST Pattern Scanner (FR-SEC-04 / T-17)."""
import pytest

from codedee.security.catalog import load_catalog
from codedee.security.pattern_scanner import scan_source

CATALOG = load_catalog()


def _cwes(filename: str, code: str) -> list[str]:
    return [f.cwe_id for f in scan_source(filename, code, catalog=CATALOG)]


# ---------------------------------------------------------------------------
# 1. CWE-798 — Hard-coded Credentials
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "auth.py",
            'API_KEY = "sk-live-1234567890"\n',
            'import os\nAPI_KEY = os.getenv("API_KEY")\nEMPTY_PASSWORD = ""\n',
        ),
        (
            "auth.js",
            'const dbPassword = "super-secret-password";\n',
            'const dbPassword = process.env.DB_PASSWORD;\nconst emptySecret = "";\n',
        ),
        (
            "auth.ts",
            'const cfg = { jwtSecret: "hardcoded-jwt-secret" };\n',
            'const cfg = { jwtSecret: process.env.JWT_SECRET ?? "" };\n',
        ),
    ],
)
def test_cwe_798_hardcoded_credentials(filename, vuln_code, safe_code):
    assert "CWE-798" in _cwes(filename, vuln_code)
    assert "CWE-798" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 2. CWE-327 — Broken or Risky Cryptographic Algorithm
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "crypto_util.py",
            "from Crypto.Cipher import AES\ncipher = AES.new(key, AES.MODE_ECB)\n",
            "from Crypto.Cipher import AES\ncipher = AES.new(key, AES.MODE_GCM)\n",
        ),
        (
            "crypto_util.js",
            "const c = crypto.createCipheriv('des-ede3', key, iv);\n",
            "const c = crypto.createCipheriv('aes-256-gcm', key, iv);\n",
        ),
        (
            "crypto_util.ts",
            "const c = crypto.createCipheriv('aes-128-ecb', key, null);\n",
            "const c = crypto.createCipheriv('aes-256-gcm', key, iv);\n",
        ),
    ],
)
def test_cwe_327_weak_crypto(filename, vuln_code, safe_code):
    assert "CWE-327" in _cwes(filename, vuln_code)
    assert "CWE-327" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 3. CWE-328 — Weak Hash Algorithm
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "hasher.py",
            "import hashlib\nd = hashlib.md5(b'data').hexdigest()\n",
            "import hashlib\nd = hashlib.sha256(b'data').hexdigest()\n",
        ),
        (
            "hasher.js",
            "const h = crypto.createHash('sha1').update(data).digest('hex');\n",
            "const h = crypto.createHash('sha256').update(data).digest('hex');\n",
        ),
        (
            "hasher.ts",
            "const h = crypto.createHash('md5').update(data).digest('hex');\n",
            "const h = crypto.createHash('sha512').update(data).digest('hex');\n",
        ),
    ],
)
def test_cwe_328_weak_hash(filename, vuln_code, safe_code):
    assert "CWE-328" in _cwes(filename, vuln_code)
    assert "CWE-328" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 4. CWE-338 — Weak PRNG for Security Tokens
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "tokens.py",
            "import random\ndef create_reset_token():\n    return str(random.randint(100000, 999999))\n",
            "import random, secrets\ndef create_reset_token():\n    return secrets.token_urlsafe(32)\ndef roll_dice():\n    return random.randint(1, 6)\n",
        ),
        (
            "tokens.js",
            "function generateSessionToken() { return Math.random().toString(36).slice(2); }\n",
            "function generateSessionToken() { return crypto.randomUUID(); }\nfunction rollDice() { return Math.floor(Math.random() * 6); }\n",
        ),
        (
            "tokens.ts",
            "const csrfToken: string = Math.random().toString(36);\n",
            "const csrfToken: string = crypto.randomBytes(32).toString('hex');\nconst jitter: number = Math.random();\n",
        ),
    ],
)
def test_cwe_338_weak_prng(filename, vuln_code, safe_code):
    assert "CWE-338" in _cwes(filename, vuln_code)
    assert "CWE-338" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 5. CWE-347 — JWT Signature Verification Bypass
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "jwt_auth.py",
            'payload = jwt.decode(token, options={"verify_signature": False})\n',
            'payload = jwt.decode(token, pub_key, algorithms=["RS256"])\n',
        ),
        (
            "jwt_auth.js",
            "const payload = jwt.decode(token);\n",
            "const payload = jwt.verify(token, pubKey, { algorithms: ['RS256'] });\n",
        ),
        (
            "jwt_auth.ts",
            "const payload = jwt.verify(token, secret, { algorithms: ['none'] });\n",
            "const payload = jwt.verify(token, secret, { algorithms: ['HS256'] });\n",
        ),
    ],
)
def test_cwe_347_jwt_bypass(filename, vuln_code, safe_code):
    assert "CWE-347" in _cwes(filename, vuln_code)
    assert "CWE-347" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 6. CWE-862 — Missing Authorization Decorator / Route Guard
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "routes.py",
            '@app.route("/admin/users")\ndef list_users():\n    return get_all_users()\n',
            '@app.route("/admin/users")\n@login_required\ndef list_users():\n    return get_all_users()\n',
        ),
        (
            "routes.js",
            "app.delete('/admin/users/:id', (req, res) => res.sendStatus(204));\n",
            "app.delete('/admin/users/:id', requireAdmin, (req, res) => res.sendStatus(204));\n",
        ),
        (
            "routes.ts",
            "router.post('/admin/config', updateConfig);\n",
            "router.post('/admin/config', authMiddleware, updateConfig);\n",
        ),
    ],
)
def test_cwe_862_missing_auth_guard(filename, vuln_code, safe_code):
    assert "CWE-862" in _cwes(filename, vuln_code)
    assert "CWE-862" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 7. CWE-352 — Cross-Site Request Forgery (CSRF)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "views.py",
            "@csrf_exempt\ndef transfer(request):\n    return ok()\n",
            "@csrf_protect\ndef transfer(request):\n    return ok()\n",
        ),
        (
            "server.js",
            "const securityConfig = { csrf: false };\n",
            "const securityConfig = { csrf: true };\n",
        ),
        (
            "server.ts",
            "const opts = { csrfProtection: false };\n",
            "const opts = { csrfProtection: true };\n",
        ),
    ],
)
def test_cwe_352_csrf(filename, vuln_code, safe_code):
    assert "CWE-352" in _cwes(filename, vuln_code)
    assert "CWE-352" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 8. CWE-611 — XML External Entity (XXE) Injection
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "xml_loader.py",
            "parser = lxml.etree.XMLParser(resolve_entities=True)\n",
            "parser = lxml.etree.XMLParser(resolve_entities=False, no_network=True)\n",
        ),
        (
            "xml_loader.js",
            "const doc = libxmljs.parseXml(xmlStr, { noent: true });\n",
            "const doc = libxmljs.parseXml(xmlStr, { noent: false });\n",
        ),
        (
            "xml_loader.ts",
            "const doc = libxmljs.parseXmlString(xmlStr, { dtdload: true });\n",
            "const doc = libxmljs.parseXmlString(xmlStr, { dtdload: false });\n",
        ),
    ],
)
def test_cwe_611_xxe(filename, vuln_code, safe_code):
    assert "CWE-611" in _cwes(filename, vuln_code)
    assert "CWE-611" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 9. CWE-1333 — Regular Expression Denial of Service (ReDoS)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "validators.py",
            'import re\nBAD = re.compile(r"^([a-zA-Z]+)+$")\n',
            'import re\nGOOD = re.compile(r"^[a-zA-Z]+$")\n',
        ),
        (
            "validators.js",
            "const bad = /^(a+)+$/;\n",
            "const good = /^[a-z0-9_-]+$/;\n",
        ),
        (
            "validators.ts",
            'const bad = new RegExp("([a-z]+)*$");\n',
            'const good = new RegExp("^[a-z]+$");\n',
        ),
    ],
)
def test_cwe_1333_redos(filename, vuln_code, safe_code):
    assert "CWE-1333" in _cwes(filename, vuln_code)
    assert "CWE-1333" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# 10. CWE-209 — Debug Mode Active / Verbose Error Stack Exposure
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,vuln_code,safe_code",
    [
        (
            "settings.py",
            "DEBUG = True\n",
            "DEBUG = False\n",
        ),
        (
            "handler.js",
            "app.use((err, req, res, next) => res.status(500).send(err.stack));\n",
            "app.use((err, req, res, next) => res.status(500).json({ error: 'Internal error' }));\n",
        ),
        (
            "handler.ts",
            "const serverCfg = { debug: true };\n",
            "const serverCfg = { debug: false };\n",
        ),
    ],
)
def test_cwe_209_debug_and_error_exposure(filename, vuln_code, safe_code):
    assert "CWE-209" in _cwes(filename, vuln_code)
    assert "CWE-209" not in _cwes(filename, safe_code)


# ---------------------------------------------------------------------------
# NFR-REL-01 — Half-typed / broken syntax never crashes the scanner
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename,broken_code,expected_cwe",
    [
        (
            "broken.py",
            "DEBUG = True\ndef incomplete(a, b\n",
            "CWE-209",
        ),
        (
            "broken.js",
            "function halfTyped( { \nconst h = crypto.createHash('md5');\n",
            "CWE-328",
        ),
        (
            "broken.tsx",
            "const payload = jwt.decode(tok);\nexport const App = () => { return <div \n",
            "CWE-347",
        ),
    ],
)
def test_broken_syntax_tolerance(filename, broken_code, expected_cwe):
    from tree_sitter_language_pack import get_parser
    from codedee.security.pattern_scanner import detect_language

    _, grammar = detect_language(filename)
    assert get_parser(grammar).parse(broken_code.encode()).root_node.has_error
    findings = scan_source(filename, broken_code, catalog=CATALOG)
    assert expected_cwe in [f.cwe_id for f in findings]


# ---------------------------------------------------------------------------
# FR-SEC-06 / T-19 — Finding payload contract
# ---------------------------------------------------------------------------
def test_finding_payload_contract():
    findings = scan_source("app.py", "DEBUG = True\n", catalog=CATALOG)
    assert len(findings) == 1
    payload = findings[0].to_dict()
    assert payload["status"] == "symbolic_unverified"
    assert payload["catalogue_id"] == "VULN-CONFIG-001"
    assert payload["cwe_id"] == "CWE-209"
    assert payload["owasp_web"] == "A10:2025"
    assert payload["start_line"] == 1
    assert payload["taint_path"] == []
