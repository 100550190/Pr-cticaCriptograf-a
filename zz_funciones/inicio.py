"""
La primera simulación corresponde a la autenticación de usuarios: inicio de sesión
o registro de una nueva cuenta !!! SEPARAR!!!
"""

import bcrypt
import json
import os
import phonenumbers
import re
import sys
import time
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pathlib import Path
from flask import Flask, render_template, request, jsonify

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

public_channel = BASE_DIR / "public_channel"


from utils.cipher_entities.client import Client
from utils.cipher_entities.server import Server

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "utils" / "templates"),
    static_folder=str(BASE_DIR / "utils" / "styles"),
    static_url_path="/styles",
)

class Validator:
    PASSWORD_RE = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9\s])\S{12,128}")
    NAME_ALLOWED = set(" '.-")

    @classmethod
    def parse_phone(cls, raw):
        try:
            parsed = phonenumbers.parse(raw, None)
        except phonenumbers.NumberParseException:
            return None
        if not phonenumbers.is_valid_number(parsed):
            return None
        return str(parsed.country_code), str(parsed.national_number)

    @classmethod
    def validate_password(cls, password):
        return (len(password.encode("utf-8")) <= 72
                and bool(cls.PASSWORD_RE.fullmatch(password)))

    @classmethod
    def validate_name(cls, name):
        if not 2 <= len(name) <= 60 or not name[0].isalpha():
            return False
        return all(c.isalpha() or c in cls.NAME_ALLOWED for c in name)

@app.route("/", methods=["GET"])
def index():
    print("[index] GET / -> mostrando menu")
    return render_template("index.html")

@app.route("/login", methods=["GET"])
def login_page():
    print("[login_page] GET /login -> mostrando formulario")
    return render_template("login.html")

@app.route("/register", methods=["GET"])
def register_page():
    print("[register_page] GET /register -> mostrando formulario")
    return render_template("register.html")

@app.route("/login", methods=["POST"])
def login():
    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    server = Server()
    
    # ALICIA CREA UNA CLAVE DE SESIÓN, LA ENCRIPTA Y LA FIRMA
    session_key = alicia.session_key()
    encrypted_session_key = alicia.encrypt_session_key(session_key=session_key,
                                                       reciever_id=server.id_entity
                                                        )

    # ALICIA SE ENCUENTRA RELLENANDO EL FORMULARIO

    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")

    parsed = Validator.parse_phone(phone)
    if parsed is None:
        return jsonify(ok=False, error="Telefono no valido"), 400
    if not Validator.validate_password(password):
        return jsonify(ok=False, error="Contrasena no valida"), 400

    prefix, tel = parsed

    # CUANDO EL FORMULARIO ESTÁ LISTO, SE ENCRIPTA CON LA CLAVE DE SESIÓN Y SE FIRMA

    form = alicia.form_message_creation(password=password,
                                        name=alicia.name,
                                        prefix=prefix,
                                        tel=tel) 
    
    associated_data,nonce,encrypted_text = alicia.encrypt_message(session_key=session_key,
                                                                  id_receiver=server.id_entity,
                                                                  event=form)

    data = associated_data + encrypted_session_key + nonce + encrypted_text
    signature = alicia.sign_data(data)

    # ALICIA ENVÍA EL MENSAJE

    message_alicia = alicia.get_final_message(encrypted_session_key=encrypted_session_key,
                                              id_receiver=server.id_entity,
                                              nonce=nonce,
                                              encrypted_text=encrypted_text,
                                              signature=signature)

    server_channel = public_channel / f"{server.id_entity}.json"
    with open(server_channel, "w") as f:
        f.write(json.dumps(message_alicia))
    
    #### SERVER LEE EL MENSAJE CIFRADO ENVIADO POR EL CANAL PÚBLICO

    time.sleep(3)
    with open(server_channel,"r") as f:
        public_message = json.load(f)
    
    os.remove(server_channel)

    print("SERVER HA LEÍDO EL MENSAJE!")
    # SERVER VERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO

    mensaje_recibido = server.decrypt_message(public_message)
    
    # EL SERVIDOR AHORA CIFRARÁ EL MENSAJE DE VUELTA, PERO SOLO A TRAVÉS DE LA CLAVE DE SESIÓN!
    associated_data,nonce,encrypted_text = server.encrypt_message(session_key=session_key,
                                                                  id_receiver=alicia.id_entity,
                                                                  event=r'{"HTTPS": "RESPUESTA HTTPS EN FORMULARIO"}')

    data = associated_data + encrypted_session_key + nonce + encrypted_text
    signature_s = server.sign_data(data)

    final_ack = server.get_final_message(id_receiver=alicia.id_entity,
                                         encrypted_session_key=b" ",
                                         nonce=nonce,
                                         encrypted_text=encrypted_text,
                                         signature=signature_s)
    
    alicia_channel = public_channel / f"{alicia.id_entity}.json"
    with open(alicia_channel, "w") as f:
        f.write(json.dumps(final_ack))
    
    # SERVER LEE EL MENSAJE CIFRADO ENVIADO POR EL CANAL PÚBLICO

    time.sleep(3)
    with open(alicia_channel,"r") as f:
        public_message = json.load(f)
    
    os.remove(alicia_channel)

    print("ALICIA HA RECIBIDO EL MENSAJE")

    # LA RESPUESTA HTTPS SE MANIFIESTA ASÍ:
    msg = AESGCM(session_key).decrypt(nonce, encrypted_text, associated_data)
    print(msg)
    # EL SERVIDOR NO DA EL OK, NO INICIA SESIÓN Y ALICIA LO SABE
    obj = server.get_user_by_phone(prefix, tel)

    # EL SERVIDOR VERIFICA LA CONTRASEÑA. SI NO DA EL OK ALICIA LO SABE.
    if not obj or not bcrypt.checkpw(password.encode("utf-8"), obj[4]):
            return jsonify(ok=False, error="Teléfono o contrasena incorrectos"), 400

    return jsonify(ok=True, message=f"Sesión iniciada")

@app.route("/register", methods=["POST"])
def sign_in():
    
    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    server = Server()
    
    # ALICIA CREA UNA CLAVE DE SESIÓN, LA ENCRIPTA Y LA FIRMA
    session_key = alicia.session_key()
    encrypted_session_key = alicia.encrypt_session_key(session_key=session_key,
                                                       reciever_id=server.id_entity
                                                        )

    # ALICIA SE ENCUENTRA RELLENANDO EL FORMULARIO

    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
    name = request.form.get("name", "").strip()

    parsed = Validator.parse_phone(phone)
    if parsed is None:
        return jsonify(ok=False, error="Telefono no valido"), 400
    if not Validator.validate_password(password):
        return jsonify(ok=False, error="Contrasena no valida"), 400
    if not Validator.validate_name(name):
        return jsonify(ok=False, error="Nombre no valido"), 400

    prefix, tel = parsed

    # CUANDO EL FORMULARIO ESTÁ LISTO, SE ENCRIPTA CON LA CLAVE DE SESIÓN Y SE FIRMA

    form = alicia.form_message_creation(password=password,
                                        name=name,
                                        prefix=prefix,
                                        tel=tel) 
    
    associated_data,nonce,encrypted_text = alicia.encrypt_message(session_key=session_key,
                                                                  id_receiver=server.id_entity,
                                                                  event=form)

    data = associated_data + encrypted_session_key + nonce + encrypted_text
    signature = alicia.sign_data(data)

    # ALICIA ENVÍA EL MENSAJE

    message_alicia = alicia.get_final_message(encrypted_session_key=encrypted_session_key,
                                              id_receiver=server.id_entity,
                                              nonce=nonce,
                                              encrypted_text=encrypted_text,
                                              signature=signature)

    server_channel = public_channel / f"{server.id_entity}.json"
    with open(server_channel, "w") as f:
        f.write(json.dumps(message_alicia))
    
    #### SERVER LEE EL MENSAJE CIFRADO ENVIADO POR EL CANAL PÚBLICO

    time.sleep(3)
    with open(server_channel,"r") as f:
        public_message = json.load(f)
    
    os.remove(server_channel)

    print("SERVER HA LEÍDO EL MENSAJE!")
    # SERVER VERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO

    mensaje_recibido = server.decrypt_message(public_message)
    
    # EL SERVIDOR AHORA CIFRARÁ EL MENSAJE DE VUELTA, PERO SOLO A TRAVÉS DE LA CLAVE DE SESIÓN!
    associated_data,nonce,encrypted_text = server.encrypt_message(session_key=session_key,
                                                                  id_receiver=alicia.id_entity,
                                                                  event=r'{"HTTPS": "RESPUESTA HTTPS EN FORMULARIO"}')

    data = associated_data + encrypted_session_key + nonce + encrypted_text
    signature_s = server.sign_data(data)

    final_ack = server.get_final_message(id_receiver=alicia.id_entity,
                                         encrypted_session_key=b" ",
                                         nonce=nonce,
                                         encrypted_text=encrypted_text,
                                         signature=signature_s)
    
    alicia_channel = public_channel / f"{alicia.id_entity}.json"
    with open(alicia_channel, "w") as f:
        f.write(json.dumps(final_ack))
    
    # SERVER LEE EL MENSAJE CIFRADO ENVIADO POR EL CANAL PÚBLICO

    time.sleep(3)
    with open(alicia_channel,"r") as f:
        public_message = json.load(f)
    
    os.remove(alicia_channel)

    print("ALICIA HA RECIBIDO EL MENSAJE")

    # LA RESPUESTA HTTPS SE MANIFIESTA ASÍ:
    msg = AESGCM(session_key).decrypt(nonce, encrypted_text, associated_data)
    print(msg)
    # EL SERVIDOR NO DA EL OK, NO INSERTA Y ALICIA LO SABE
    if server.get_user_by_phone(prefix, tel):
        return jsonify(ok=False, error="No se ha podido completar el registro"), 400

    # EL SERVIDOR DA EL OK, INSERTA EL MENSAJE Y ALICIA HA RECIBIDO LA BIENVENIDA
    server.insert_user(mensaje_recibido)

    return jsonify(ok=True, message=f"Bienvenido, {name}")


if __name__ == "__main__":
    print("[main] arrancando servidor")
    app.run(debug=True)