"""Backend Flask: registro + login con contrasena (scrypt) y codigo al telefono (SMS simulado).
Contrato JSON (el frontend solo tiene que llamar a estas rutas):
  POST /api/register     {phone, password}  -> 201 y se envia codigo de verificacion
  POST /api/verify-phone {phone, code}      -> 200 telefono verificado
  POST /api/login        {phone, password}  -> 200 y se envia codigo (2o factor)
  POST /api/login/verify {phone, code}      -> 200 sesion iniciada (cookie)
  POST /api/send-code    {phone}            -> reenviar codigo
  GET  /api/me                              -> 200 si hay sesion, 401 si no
  POST /api/logout
Errores: JSON {"error": "..."} con 400/401/409/423/429.
"""
import hashlib, hmac, os, re, secrets, sqlite3, time
from flask import Flask, jsonify, request, session, render_template

TTL, MAX_TRIES, RESEND_WAIT = 300, 3, 30
DB = os.environ.get("DB_PATH", "users.db")
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)  # en produccion: variable de entorno
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
PHONE_RE = re.compile(r"^\+?\d{9,15}$")

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def init_db():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(phone TEXT PRIMARY KEY, salt BLOB, pwhash BLOB, verified INT DEFAULT 0)")
        c.execute("CREATE TABLE IF NOT EXISTS codes(phone TEXT PRIMARY KEY, salt BLOB, h BLOB, exp REAL, tries INT, sent REAL, purpose TEXT)")

def hash_pw(pw, salt): return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
def hash_code(code, salt): return hashlib.sha256(salt + code.encode()).digest()

def send_sms(phone, code):  # aqui iria el proveedor real (Twilio, etc.)
    print(f"[SMS simulado a {phone}] {code}", flush=True)

def err(msg, status): return jsonify(error=msg), status

def issue_code(phone, purpose):
    with db() as c:
        r = c.execute("SELECT sent FROM codes WHERE phone=?", (phone,)).fetchone()
        if r and time.time() - r["sent"] < RESEND_WAIT:
            return False
        code = f"{secrets.randbelow(10**6):06d}"; salt = secrets.token_bytes(16)
        c.execute("REPLACE INTO codes VALUES(?,?,?,?,0,?,?)", (phone, salt, hash_code(code, salt), time.time() + TTL, time.time(), purpose))
    send_sms(phone, code)  # nunca se devuelve en la respuesta HTTP
    return True

def check_code(phone, code, purpose):
    with db() as c:
        r = c.execute("SELECT * FROM codes WHERE phone=?", (phone,)).fetchone()
        if not r or r["purpose"] != purpose: return False
        if time.time() > r["exp"] or r["tries"] >= MAX_TRIES:
            c.execute("DELETE FROM codes WHERE phone=?", (phone,)); return False
        c.execute("UPDATE codes SET tries=tries+1 WHERE phone=?", (phone,))
        if hmac.compare_digest(r["h"], hash_code(code, r["salt"])):
            c.execute("DELETE FROM codes WHERE phone=?", (phone,))  # un solo uso
            return True
        return False

def body():
    d = request.get_json(silent=True) or {}
    return {k: (v.strip() if isinstance(v, str) else "") for k, v in d.items()} | {"_": 1}

@app.after_request
def headers(r):
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["Cache-Control"] = "no-store"
    return r

@app.post("/api/register")
def register():
    j = request.get_json(silent=True) or {}
    phone, pw = str(j.get("phone", "")).strip(), str(j.get("password", ""))
    if not PHONE_RE.match(phone): return err("Telefono no valido", 400)
    if len(pw) < 10 or not re.search(r"\d", pw) or not re.search(r"[A-Za-z]", pw):
        return err("La contrasena debe tener 10+ caracteres con letras y numeros", 400)
    salt = secrets.token_bytes(16)
    try:
        with db() as c: c.execute("INSERT INTO users(phone,salt,pwhash) VALUES(?,?,?)", (phone, salt, hash_pw(pw, salt)))
    except sqlite3.IntegrityError:
        return err("Telefono ya registrado", 409)
    issue_code(phone, "verify")
    return jsonify(ok=True, next="verify-phone"), 201

@app.post("/api/send-code")
def send_code():
    phone = body().get("phone", "")
    with db() as c: u = c.execute("SELECT verified FROM users WHERE phone=?", (phone,)).fetchone()
    if u and not issue_code(phone, "verify" if not u["verified"] else "login"):
        return err("Espera unos segundos antes de pedir otro codigo", 429)
    return jsonify(ok=True)  # misma respuesta exista o no el telefono

@app.post("/api/verify-phone")
def verify_phone():
    d = body(); phone = d.get("phone", "")
    if not check_code(phone, d.get("code", ""), "verify"): return err("Codigo incorrecto o caducado", 400)
    with db() as c: c.execute("UPDATE users SET verified=1 WHERE phone=?", (phone,))
    return jsonify(ok=True)

@app.post("/api/login")
def login():
    j = request.get_json(silent=True) or {}
    phone, pw = str(j.get("phone", "")).strip(), str(j.get("password", ""))
    with db() as c: u = c.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
    salt = u["salt"] if u else b"\0" * 16
    ok = hmac.compare_digest(hash_pw(pw, salt), u["pwhash"] if u else b"\0" * 32) and u is not None
    if not ok: return err("Telefono o contrasena incorrectos", 401)
    if not u["verified"]: return err("Telefono sin verificar", 423)
    if not issue_code(phone, "login"): return err("Espera unos segundos antes de pedir otro codigo", 429)
    return jsonify(ok=True, next="login-verify")

@app.post("/api/login/verify")
def login_verify():
    d = body(); phone = d.get("phone", "")
    if not check_code(phone, d.get("code", ""), "login"): return err("Codigo incorrecto o caducado", 400)
    session.clear(); session["phone"] = phone
    return jsonify(ok=True)

@app.get("/api/me")
def me():
    if "phone" not in session: return err("No autenticado", 401)
    return jsonify(phone=session["phone"])

@app.post("/api/logout")
def logout():
    session.clear(); return jsonify(ok=True)

@app.get("/")
def test_page():  # SOLO para probar el backend; sustituir por vuestro frontend
    return render_template("auth.html")

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, ssl_context=("cert.pem", "key.pem"))
