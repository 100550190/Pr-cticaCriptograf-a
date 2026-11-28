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
RED = "\033[31m"
GREEN = "\033[32m"
YELL = "\033[33m"
BLUE = "\033[34m"
BOLD = "\033[1m"
RESET = "\033[0m"
sys.path.insert(0, str(BASE_DIR))

public_channel = BASE_DIR / "public_channel"
certicate_authority = CertificateAuthority()

# ES IMPORTANTE MENCIONAR QUE EN EL INTERCAMBIO TLS INICIAL, EL FORMULARIO HTTPS
# QUE ENVIÓ ALICIA AL SERVIDOR YA CONTENDRÍA EL NOMBRE Y EL ID. COMO NO SE ESTÁ
# SIMULANDO ESTE INTERCAMBIO PORQUE ESTÁ FUERA DE LOS REQUISITOS, SE PREGUNTA ANTES
# PARA QUÉ USUARIO DE LOS QUE EXISTEN (O NO) SE ESTÁ REALIZANDO LA SIMULACIÓN!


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
    USER,USER_ID = input("¿Simular para qué usuario? [NOMBRE,ID]: ").lower().split(",")
    # SE OBVIA EL INTERCAMBIO TLS NECESARIO INICIAL, PORQUE ESTÁ FUERA
    # DE LOS REQUISITOS DEL TRABAJO. LA INSTANCIACIÓN DE ALICIA REPRESENTA
    # UN CLIENTE QUE HA ACCEDIDO A LA WEB DE FORMA SEGURA (HTTPS)

    alicia = Client(USER, USER_ID)
    server = Server()
    
    # ALICIA SE ENCUENTRA RELLENANDO EL FORMULARIO

    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")

    parsed = Server.parse_phone(phone)
    if parsed is None:
        return jsonify(ok=False, error="Telefono no valido"), 400
    if not Server.validate_password(password):
        return jsonify(ok=False, error="Contrasena no valida"), 400

    prefix, tel = parsed

    # LO PRIMERO DEBERÁ SER VALIDAR LA IDENTIDAD DEL SERVIDOR Y DE ALICIA PARA LA COMUNICACIÓN.
    # AMBOS TIENEN SU PROPIO CERTIFICADO EMITIDO POR LA CA (DE NO TENER, SE EMITIRÁ CON UNA SOLICITUD).
    # ESTO PERMITE QUE ALICIA PUEDA ASEGURAR QUE SE ESTÁ COMUNICANDO DIRECTAMENTE CON EL 
    # SERVIDOR Y QUE ES EFECTIVAMENTE SU CLAVE PÚBLICA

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
    except Exception as e:
        print(e)
        return

    # CUANDO EL FORMULARIO ESTÁ LISTO Y LAS IDENTIDADES CONFIRMADAS, SE ENCRIPTA CON LA CLAVE DE SESIÓN Y SE FIRMA
    # ALICIA ANTES DEBE CREAR UNA CLAVE DE SESIÓN Y ENCRIPTARLA. UTILIZARÁ LA CLAVE
    # PÚBLICA OBTENIDA A TRAVÉS DEL CERTIFICADO VÁLIDO DEL SERVIDOR.
    

    server_public_key = server_cer.public_key()
    session_key = alicia.session_key()
    encrypted_session_key = alicia.encrypt_session_key(session_key=session_key,
                                                       reciever_public_key=server_public_key)

    # ADAPTACIÓN DEL FORMULARIO A UN JSON PARA ENVIARLO.
    form = alicia.form_message_creation(password=password,
                                        name=alicia.name,
                                        prefix=prefix,
                                        tel=tel) 

    # EL MENSAJE ENCRIPTADO DEVUELVE AAD, EL NONCE, EL TEXTO ENCRIPTADO Y EL ID DE SESIÓN DE ALICIA
    
    associated_data,nonce,encrypted_text,session_id_a = alicia.encrypt_message(session_key=session_key,
                                                                               id_receiver=server.id_entity,
                                                                               event=form)

    data = associated_data + encrypted_session_key + nonce + encrypted_text

    # SE FIRMA EL CONTENIDO ENTERO DEL MENSAJE PARA DETECTAR CUALQUIER TIPO DE MODIFICACIÓN A LOS DATOS

    signature = alicia.sign_data(data)

    # EL MENSAJE FINAL QUEDA LISTO, INCLUYENDO EL EVENTO Y TODA LA IFNORMACIÓN NECESARIA PARA DESCIFRAR
    # EL MENSAJE, ADEMÁS, SE AÑADE EL CERTIFICADO DE ALICIA PARA QUE EL SERVIDOR PUEDA COMPROBAR
    # QUE REALMENTE ES ELLA LA QUE ESTÁ INICIANDO LA COMUNICACIÓN Y NO ALGUIEN QUE LA SUPLANTA.

    message_alicia = alicia.get_final_message(encrypted_session_key=encrypted_session_key,
                                              session_id=session_id_a,
                                              id_receiver=server.id_entity,
                                              nonce=nonce,
                                              encrypted_text=encrypted_text,
                                              signature=signature)

    
    message_alicia["certificate"] = alicia.get_certificate_bytes(alicia.id_entity)

    # EL MENSAJE SE ENVÍA A TRAVÉS DE INTERNET Y SE ESCRIBE EN EL CANAL PÚBLICO DEL SERVIDOR (1), LISTO
    # PARA SER LEÍDO POR EL SERVIDOR (2)

    # (1)
    server_channel = public_channel / f"{server.id_entity}.json"
    with open(server_channel, "w") as f:
        f.write(json.dumps(message_alicia))

    # (2)
    time.sleep(2)
    with open(server_channel,"r") as f:
        public_message = json.load(f)
    
    os.remove(server_channel) # Para evitar una sobrecarga de archivos en las simulaciones de nuestro programa, estos canales se van borrando en cada comunicación

    print("SERVER HA LEÍDO EL MENSAJE!")
    # SERVER VERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO

    mensaje_recibido = server.decrypt_message(public_message)
    
    # EL SERVIDOR AHORA CIFRARÁ EL MENSAJE DE VUELTA, PERO SOLO A TRAVÉS DE LA CLAVE DE SESIÓN!
    associated_data_s,nonce_s,encrypted_text_s,session_id_s = server.encrypt_message(session_key=session_key,
                                                                              id_receiver=alicia.id_entity,
                                                                               event=r'{"HTTPS": "RESPUESTA HTTPS EN FORMULARIO"}')

    data = associated_data_s + nonce_s + encrypted_text_s
    signature_s = server.sign_data(data)

    event_session = {
                    "signature": server.b64e(signature_s),
                    "nonce": server.b64e(nonce_s),
                    "associated_data": server.b64e(associated_data_s),
                    "message": server.b64e(encrypted_text_s)
                }

    # EL MENSAJE SE ENVÍA A TRAVÉS DE INTERNET Y SE ESCRIBE EN EL CANAL PÚBLICO ALICIA (1), LISTO
    # PARA SER LEÍDO POR ALICIA (2)

    # (1)
    with open(alicia_channel, "w") as f:
        f.write(json.dumps(event_session))
    # (2)
    time.sleep(2)
    with open(alicia_channel,"r") as f:
        public_message = json.load(f)
    
    os.remove(alicia_channel) # Se elimina por el mismo motivo

    print(f"\n{BOLD}{GREEN}\n###### {USER} HA RECIBIDO EL MENSAJE ######\n{RESET}")


    # LA RESPUESTA HTTPS SE MANIFIESTA ASÍ:
    
    session_key, decrypted_msg_a = alicia.decrypt_session_message(s_message=public_message,
                                                                public_key=server_public_key,
                                                                session_key=session_key,
                                                                session_id=session_id_s
    )

    print(decrypted_msg_a)
    # EL SERVIDOR NO DA EL OK, NO INICIA SESIÓN Y ALICIA LO SABE
    obj = server.get_user_by_phone(prefix, tel)

    # EL SERVIDOR VERIFICA LA CONTRASEÑA. SI NO DA EL OK ALICIA LO SABE.
    if not obj or not bcrypt.checkpw(password.encode("utf-8"), obj[4]):
            return jsonify(ok=False, error="Error en los datos especificados. Vuelve a intentarlo más tarde."), 400

    return jsonify(ok=True, message=f"Sesión iniciada")

"Benito,d38b689d-eaff-42a8-8d11-0fdccba884f5"
@app.route("/register", methods=["POST"])
def sign_in():
    USER,USER_ID = input("¿Simular para qué usuario? [NOMBRE,ID]: ").lower().split(",")
    # SE OBVIA EL INTERCAMBIO TLS NECESARIO INICIAL, PORQUE ESTÁ FUERA
    # DE LOS REQUISITOS DEL TRABAJO. LA INSTANCIACIÓN DE ALICIA REPRESENTA
    # UN CLIENTE QUE HA ACCEDIDO A LA WEB DE FORMA SEGURA (HTTPS)

    user = Client(USER, USER_ID)
    server = Server()
    
    # LO PRIMERO DEBERÁ SER VALIDAR LA IDENTIDAD DEL SERVIDOR Y DE ALICIA PARA LA COMUNICACIÓN.
    # AMBOS TIENEN SU PROPIO CERTIFICADO EMITIDO POR LA CA (DE NO TENER, SE EMITIRÁ CON UNA SOLICITUD).
    # ESTO PERMITE QUE ALICIA PUEDA ASEGURAR QUE SE ESTÁ COMUNICANDO DIRECTAMENTE CON EL 
    # SERVIDOR Y QUE ES EFECTIVAMENTE SU CLAVE PÚBLICA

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

    # CUANDO EL FORMULARIO ESTÁ LISTO, EN PRIMER LUGAR ALICIA DEBE OBTENER LA CLAVE
    # PÚBLICA DEL SERVIDOR, PARA LO CUAL HARÁN USO DE SUS CERTIFICADOS

    user_csr = user.generate_csr(certicate_authority)
    server_csr = server.generate_csr(certicate_authority)

    if user_csr:
        user_cer = certicate_authority.issue_certificate(user_csr, user)
    if server_csr:
        server_cer = certicate_authority.issue_certificate(server_csr, server)

    user_channel = public_channel / f"{user.id_entity}.json"

    with open(user_channel, "w") as f:
        f.write(json.dumps(server.get_certificate_bytes(server.id_entity)))

    with open(user_channel, "r") as f:
        cer_bytes = json.load(f)
    server_cer = user.read_certificate_bytes(cer_bytes)

    try:
        if not user.validate_certificate(server_cer, certicate_authority, server.id_entity):
            raise ValueError("El certificado del servidor no es válido")
    except Exception as e:
        print(e)
        return jsonify(ok=False, error="No se ha podido completar el registro"), 400


    # AHORA SE PROCEDERÁ A CIFRAR EL MENSAJE CON LA CLAVE DE SESIÓN (QUE SE CIFRÓ CON LA CLAVE PÚBLICA), 
    # SE PREPARA EL MENSAJE EN UN FORMATO JSON PARA PODER ENVIARLO.


    session_key = user.session_key() # Clave robusta AES-GCM
    server_public_key = server_cer.public_key() # Clave pública del servidor
    encrypted_session_key = user.encrypt_session_key(session_key=session_key,
                                                       reciever_public_key=server_public_key)

    # MENSAJE A ENVIAR: CONTIENE TODA LA INFORMACIÓN PARA REGISTRAR AL USUARIO
    form = user.form_message_creation(password=password,
                                        name=name,
                                        prefix=prefix,
                                        tel=tel) 

    # SE CIFRA EL MENSAJE ENTERO UTILIZANDO LA CLAVE DE SESIÓN SIMÉTRICA (AES-GCM)
    associated_data_a,nonce_a,encrypted_text_a,session_id_a = user.encrypt_message(session_key=session_key,
                                                                             id_receiver=server.id_entity,
                                                                             event=form)

    data = associated_data_a + encrypted_session_key + nonce_a + encrypted_text_a # Información completa del mensaje

    # SE FIRMA EL MENSAJE CPOMPLETO PARA DETECTAR CUALQUIER MODIFICACIÓN
    signature = user.sign_data(data)

    # "ALICIA" ENVÍA EL MENSAJE FINAL, QUE CONTIENE LA FIRMA, EL AAD, EL NÚMERO ALEATORIO
    # LA INFORMACIÓN CIFRADA SIMÉTRICAMENTE Y LA CLAVE DE SESIÓN CIFRADA ASIMÉTRICAMENTE.

    message_user = user.get_final_message(encrypted_session_key=encrypted_session_key,
                                              session_id=session_id_a,
                                              id_receiver=server.id_entity,
                                              nonce=nonce_a,
                                              encrypted_text=encrypted_text_a,
                                              signature=signature)
    
    message_user["certificate"] = user.get_certificate_bytes(user.id_entity)

    # SE ESCRIBE EN EL CANAL PÚBLICO DEL SERVIDOR (SIMULA EL ENVÍO A TRAVÉS DE INTERNET) (1)
    # EL SERVIDOR PUEDE LEER EL MENSAJE (2)
    
    # (1)
    server_channel = public_channel / f"{server.id_entity}.json"
    with open(server_channel, "w") as f:
        f.write(json.dumps(message_user))
    
    # (2)
    time.sleep(2)
    with open(server_channel,"r") as f:
        public_message = json.load(f)
    
    os.remove(server_channel)

    print(f"{BOLD}{GREEN}\n###### EL SERVER HA RECIBIDO EL MENSAJE ######\n{RESET}")
    # SERVER VERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO

    mensaje_recibido = server.decrypt_message(public_message)

    # EL SERVIDOR AHORA CIFRARÁ EL MSENSAJE DE VUELTA, 
    # PERO SOLO A TRAVÉS DE LA CLAVE DE SESIÓN
    associated_data_s,nonce_s,encrypted_text_s,session_id_s = server.encrypt_message(session_key=session_key,
                                                                  id_receiver=user.id_entity,
                                                                  event=r'{"HTTPS": "RESPUESTA HTTPS EN FORMULARIO"}')

    # IMPORTANTE: AHORA LOS DATOS SON AAD, NONCE Y ENCRYPTED TEXT, YA NO HAY CLAVE SIMÉTRICA CIFRADA
    data = associated_data_s + nonce_s + encrypted_text_s
    signature_s = server.sign_data(data)

    event_session = {
                    "signature": server.b64e(signature_s),
                    "nonce": server.b64e(nonce_s),
                    "associated_data": server.b64e(associated_data_s),
                    "message": server.b64e(encrypted_text_s)
                }


    # AHORA EL SERVIDOR PUEDE ESCRIBIR EL MENSAJE EN EL CANAL PÚBLICO
    # DE ALICIA, ENVIÁNDOLO CIFRADO A TRAVÉS DE INTERNET (1) Y ALICIA LO PUEDE RECIBIR (2)

    # (1)
    alicia_channel = public_channel / f"{user.id_entity}.json"
    with open(alicia_channel, "w") as f:
        f.write(json.dumps(event_session))
    
    # (2)

    time.sleep(2)
    with open(alicia_channel,"r") as f:
        public_message = json.load(f)
    
    os.remove(alicia_channel) # Se eliminan canales repetidos para mejorar la legibilidad, ya que es una simulación

    print(f"{BOLD}{GREEN}\n###### {USER} HA RECIBIDO EL MENSAJE ######\n{RESET}")

    msg = user.decrypt_session_message(s_message=public_message,
                                         public_key=server_public_key,
                                         session_key=session_key,
                                         session_id=session_id_s)

    print(msg[1])
    # LA RESPUESTA HTTPS SE MUESTRA DE DOS MANERAS EN FUNCIÓN DE SI HA HABIDO ERRORES:
    if server.get_user_by_phone(prefix, tel):
        return jsonify(ok=False, error="No se ha podido completar el registro"), 400

    # EL SERVIDOR DA EL OK, INSERTA EL MENSAJE Y ALICIA HA RECIBIDO LA BIENVENIDA
    server.insert_user(mensaje_recibido)

    return jsonify(ok=True, message=f"Bienvenido, {name}")


if __name__ == "__main__":
    print("[main] arrancando servidor")
    Server().create_tables()
    app.run(debug=True, use_reloader=False)