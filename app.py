import re

from flask import Flask, render_template, request, jsonify
import bcrypt, sqlite3, time

# La carpeta "styles" se sirve en /styles para que funcione <link href="styles/style.css">
app = Flask(__name__, static_folder="styles", static_url_path="/styles")

PHONE_RE = re.compile(r"\+[1-9][0-9]{7,14}")
PASSWORD_RE = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9\s])\S{12,128}")
NAME_ALLOWED = set(" '.-")

def validate_phone(phone):
    print("[validate_phone] llamada")
    return bool(PHONE_RE.fullmatch(phone))


def validate_password(password):
    print("[validate_password] llamada")
    return bool(PASSWORD_RE.fullmatch(password))


def validate_name(name):
    print("[validate_name] llamada")
    if not 2 <= len(name) <= 60:
        return False
    if not name[0].isalpha():
        return False
    return all(c.isalpha() or c in NAME_ALLOWED for c in name)

@app.route("/", methods=["GET"])
def index():
    print("[index] GET / -> mostrando menu")
    return render_template("index.html")

@app.route("/login", methods=["GET"])
def login_page():
    print("[login_page] GET /login -> mostrando formulario")
    return render_template("login.html")


@app.route("/login", methods=["POST"])
def login():
    print("[login] POST /login -> formulario recibido")

    db = sqlite3.connect("users.db")
    cur = db.cursor()
  
    phone = request.form.get("phone", "").strip()
    tel = phone[3:]

    cur.execute("SELECT * FROM users WHERE phone = ?", (tel,))
    obj = cur.fetchone()
    if not obj:
        raise Exception("Fuck you")

    password = request.form.get("password", "")
    pw_bytes = password.encode("utf-8")

    res = bcrypt.checkpw(pw_bytes, obj[2])

    if not res:
        raise Exception("Screw you")

    return jsonify(ok=True, message="Login recibido")

@app.route("/register", methods=["GET"])
def register_page():
    print("[register_page] GET /register -> mostrando formulario")
    return render_template("register.html")


@app.route("/register", methods=["POST"])
def sign_in():
    print("[sign_in] POST / -> formulario recibido")

    db = sqlite3.connect("users.db")
    cur = db.cursor()
    
    salt = bcrypt.gensalt()

    phone = request.form.get("phone", "").strip()
    cur.execute("SELECT * FROM users WHERE phone = ?", (phone,))
    obj = cur.fetchone()
    if obj:
        raise Exception(" error")

    prefix, tel = phone[0:3], phone[3:]
    password = request.form.get("password", "")
    pw_bytes = password.encode("utf-8")
    hashed = bcrypt.hashpw(pw_bytes, salt)

    timestamp = int(time.time())

    cur.execute("INSERT INTO users VALUES(?,?,?,?)", (tel, prefix, hashed, timestamp))
    db.commit()

    name = request.form.get("name", "").strip()

    errors = {}
    if not validate_phone(phone):
        errors["phone"] = "Telefono no valido"
    if not validate_password(password):
        errors["password"] = "Contrasena no valida"
    if not validate_name(name):
        errors["name"] = "Nombre no valido"
    

    if errors:
        print("[sign_in] errores:", errors)
        return jsonify(ok=False, errors=errors), 400

    print(f"[sign_in] OK -> phone={phone}, name={name}")
    return jsonify(ok=True, message=f"Bienvenido, {name}")


if __name__ == "__main__":
    print("[main] arrancando servidor")
    db = sqlite3.connect("users.db")
    cur = db.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users(phone, prefix, hashpw, timestamp)")
    db.commit()
    app.run(debug=True)