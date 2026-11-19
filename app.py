import re

from flask import Flask, render_template, request, jsonify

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
    print("[index] GET / -> mostrando formulario")
    return render_template("template.html")


@app.route("/", methods=["POST"])
def sign_in():
    print("[sign_in] POST / -> formulario recibido")

    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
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
    app.run(debug=True)