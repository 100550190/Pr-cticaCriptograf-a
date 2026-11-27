"""
La primera simulación corresponde a la autenticación de usuarios: inicio de sesión
o registro de una nueva cuenta !!! SEPARAR!!!
"""

import bcrypt
import json
import os
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from utils.cipher_entities.server import Server
from utils.cipher_entities.client import Client
from utils.cipher_entities.certificate_authority import CertificateAuthority


from pathlib import Path
from flask import Flask, render_template, request, jsonify

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

public_channel = BASE_DIR / "public_channel"
certicate_authority = CertificateAuthority()



app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "utils" / "templates"),
    static_folder=str(BASE_DIR / "utils" / "styles"),
    static_url_path="/styles",
)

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

    alicia_csr = alicia.generate_csr(certicate_authority)
    server_csr = server.generate_csr(certicate_authority)

    if alicia_csr:
        alicia_cer = certicate_authority.issue_certificate(alicia_csr, alicia)
    if server_csr:
        server_cer = certicate_authority.issue_certificate(server_csr, server)

    alicia_channel = public_channel / f"{alicia.id_entity}.json"

    with open(alicia_channel, "w") as f:
        f.write(json.dumps(server.get_certificate_bytes(server.id_entity)))

    with open(alicia_channel, "r") as f:
        cer_bytes = json.load(f)
    server_cer = alicia.read_certificate_bytes(cer_bytes)

    try:
        if not alicia.validate_certificate(server_cer, certicate_authority, server.name, server.id_entity):
            raise ValueError("El certificado del servidor no es válido")
        else:
            print("El certificado del servidor es válido")
    except Exception as e:
        print(e)
        return

    server_public_key = server_cer.public_key()

    # ALICIA CREA UNA CLAVE DE SESIÓN, LA ENCRIPTA Y LA FIRMA
    session_key = alicia.session_key()
    encrypted_session_key = alicia.encrypt_session_key(session_key=session_key,
                                                       reciever_public_key=server_public_key)

    # ALICIA SE ENCUENTRA RELLENANDO EL FORMULARIO

    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")

    parsed = Server.parse_phone(phone)
    if parsed is None:
        return jsonify(ok=False, error="Telefono no valido"), 400
    if not Server.validate_password(password):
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
    message_alicia["certificate"] = alicia.get_certificate_bytes(alicia.id_entity)

    for k,v in message_alicia.items():
        print(f"message[{k}] = {v}")
        print(f"Type is: {type(v)}")
        print("\n")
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

    parsed = Server.parse_phone(phone)
    if parsed is None:
        return jsonify(ok=False, error="Telefono no valido"), 400
    if not Server.validate_password(password):
        return jsonify(ok=False, error="Contrasena no valida"), 400
    if not Server.validate_name(name):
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