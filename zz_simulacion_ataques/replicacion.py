
################## SIMULACIÓN 1: INTERCAMBIO INFO

from utils.cipher_entities.client import Client
from utils.cipher_entities.server import Server
from utils.cipher_entities.certificate_authority import CertificateAuthority
from utils.cipher_entities.cipher_entity import BASE_DIR

from pathlib import Path

import base64
import json
import os
import time

"""BASE_DIR = Path(__file__).resolve().parent"""
public_channel = BASE_DIR / "public_channel" / "messages"
public_channel.mkdir(parents=True, exist_ok=True)

autoridad_global = CertificateAuthority() # Hardcodeo de nombre e id por ahora

def simular_intercambio():

    # INSTANCIAMOS DOS CLIENTES QUE QUIEREN COMUNICARSE
    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    benito = Client("Benito", "d38b689d-eaff-42a8-8d11-0fdccba884f5")
    server = Server()

    alicia_channel = public_channel / f"{alicia.id_entity}.json"
    benito_channel = public_channel / f"{benito.id_entity}.json"
    server_channel = public_channel / f"{server.id_entity}.json"

    # INSTANCIAMOS LA CA Y CREAMOS LOS CERTIFICADOS DE CADA CLIENTE

    alicia_csr = alicia.generate_csr(autoridad_global)
    benito_csr = benito.generate_csr(autoridad_global)
    if alicia_csr:
        alicia_cert = autoridad_global.issue_certificate(alicia_csr, alicia)
    if benito_csr:
        benito_cert = autoridad_global.issue_certificate(benito_csr, benito)

    # BENITO LE ENVÍA EL CERTIFICADO A ALICIA ANTES DE COMENZAR
    with open(alicia_channel, "w") as f:
        f.write(json.dumps(benito.get_certificate_bytes(benito.id_entity)))

    # ANTES DE ENVIAR, ALICIA LO RECIBE Y LO COMPRUEBA

    with open(alicia_channel, "r") as f:
        benito_pem = json.load(f)
    benito_cert = alicia.read_certificate_bytes(benito_pem)
    try:
        if not alicia.validate_certificate(benito_cert, autoridad_global, benito.name, benito.id_entity):
            raise ValueError("El certificado de Benito no es bueno!")
        else:
            print("El certificado de Benito es válido")
    except Exception as e:
        print(e)
        os.remove(alicia_channel)
        os.remove(benito_channel)
        os.remove(server_channel)
        return
         

    benito_public_key = benito_cert.public_key()
    
    # ALICIA CREA UNA CLAVE DE SESIÓN, LA ENCRIPTA Y LA FIRMA
    session_key = alicia.session_key()
    encrypted_session_key = alicia.encrypt_session_key(session_key=session_key,
                                                       reciever_public_key=benito_public_key
                                                        )

    # ALICIA CREA EL EVENTO QUE QUIERE ENVIAR A BENITO, LO CIFRA CON LA CLAVE DE SESIÓN Y LO ENVÍA. DESPUÉS LE ENVÍA EL CERTIFICADO
    
    event = alicia.event_creation("A","2026-11-21 20:00", "Socorro PS") 
    associated_data,nonce,encrypted_text = alicia.encrypt_message(session_key=session_key,
                                                                                        id_receiver=benito.id_entity,
                                                                                        event=event)

    data = associated_data + encrypted_session_key + nonce + encrypted_text
    signature = alicia.sign_data(data)

    message_alicia = alicia.get_final_message(encrypted_session_key=encrypted_session_key,
                                       id_receiver=benito.id_entity,
                                       nonce=nonce,
                                       encrypted_text=encrypted_text,
                                       signature=signature)

    message_alicia["certificate"] = alicia.get_certificate_bytes(alicia.id_entity) ### TEMPORAL --> NO SE ME OCURRIA OTRA FORMA DE ENVIARLE EL CERTIFICADO A BENITO

    with open(server_channel, "w") as f:
        f.write(json.dumps(message_alicia))
    
    print("########## Mensaje en tránsito: ##########\n")

    ## EL SERVIDOR ESTÁ A LA ESPERA DE INTERCEPTAR UN MENSAJE EN EL CANAL PÚBLICO
    time.sleep(2)
    with open(server_channel, "r") as f:
        public_message = json.load(f)

    # EL SERVIDOR COMPRUEBA EL CERTIFICADO DE ALICIA SIN INTENTAR LEER EL MENSAJE PARA NO ENVIARLO SI NO ES VALIDO

    alicia_pem = public_message["certificate"]
    alicia_cert = server.read_certificate_bytes(alicia_pem)
    
    try:
        if not benito.validate_certificate(alicia_cert, autoridad_global, alicia.name, alicia.id_entity):
                raise ValueError("El certificado de Alicia no es válido")
        else:
            print("El certificado de Alicia es válido")
    except Exception as e:
        print(e)
        os.remove(alicia_channel)
        os.remove(benito_channel)
        os.remove(server_channel)
        return

    # SI ES BUENO EL SERVIDOR LE REENVÍA EL MENSAJE A BENITO

    with open(benito_channel, "w") as f:
            f.write(json.dumps(message_alicia))
    
    print("########## Mensaje en tránsito de Servidor a Benito: ##########\n")

    
    # BENITO ESTÁ A LA ESPERA DE RECIBIR UN MENSAJE EN EL CANAL PÚBLICO  
    
    time.sleep(2)

    print("########## Un atacante ha interceptado el mensaje ##########\n")

    time.sleep(2)
    with open(benito_channel,"r") as f:
        public_message = json.load(f)  

    print("########## El atacante se guarda el mensaje y lo reenvía a Benito ##########\n")

    time.sleep(2)
    with open(benito_channel,"r") as f:
        public_message = json.load(f) 

    # BENITO VeERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO

    alicia_pem = public_message["certificate"]
    alicia_cert = benito.read_certificate_bytes(alicia_pem)
    
    try:
        if not benito.validate_certificate(alicia_cert, autoridad_global, alicia.name, alicia.id_entity):
            raise ValueError("El certificado de Alicia no es válido")
        else:
            print("El certificado de Alicia es válido")
    except Exception as e:
        print(e)
        os.remove(alicia_channel)
        os.remove(benito_channel)
        os.remove(server_channel)
        return

    session_key_b,mensaje_recibido = benito.decrypt_message(public_message)

    # BENITO AHORA CIFRARÁ EL MENSAJE DE VUELTA 
    
    mensaje_a_enviar = r"{{ACK}}"
    associated_data,nonce,benito_encrypted = benito.encrypt_message(session_key=session_key_b,
                                                                  id_receiver=alicia.id_entity,
                                                                  event=mensaje_a_enviar)
    data = associated_data + nonce + benito_encrypted
    signature_b = benito.sign_data(data)

    event_session = {
            "signature": benito.b64e(signature_b),
            "nonce": benito.b64e(nonce),
            "associated_data": benito.b64e(associated_data),
            "message": benito.b64e(benito_encrypted),
          }

    name_evento = input("(input Benito) Decidiendo el nombre del evento: \n")
    with open(benito.private_path_app / f"{name_evento}.json" , "w") as f:
        f.write(json.dumps(event_session))

    print("########## ACK EN TRÁNSITO A SERVER: ##########\n")
    time.sleep(2)
    with open(server_channel, "w") as f:
        f.write(json.dumps(event_session))
    
    print("########## ACK EN TRÁNSITO A ALICIA: ##########\n")
    time.sleep(2)
    with open(alicia_channel, "w") as f:
        f.write(json.dumps(event_session))

    time.sleep(2)
    with open(alicia_channel,"r") as f:
        public_message = json.load(f) 

    session_key, msg = alicia.decrypt_session_message(s_message=public_message,
                                                      public_key=benito_cert.public_key(),
                                                      session_key=session_key_b)
    
    print(msg)
    
    name_evento = input("(input Alicia) Decidiendo el nombre del evento: \n")
    with open(alicia.private_path_app / f"{name_evento}.json" , "w") as f:
        f.write(json.dumps(message_alicia))

    print("########## El atacante vuelve a enviar el mensaje ##########\n")

    time.sleep(2)
    with open(benito_channel,"r") as f:
        public_message = json.load(f) 

    # BENITO VeERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO

    alicia_pem = public_message["certificate"]
    alicia_cert = benito.read_certificate_bytes(alicia_pem)
    
    try:
        if not benito.validate_certificate(alicia_cert, autoridad_global, alicia.name, alicia.id_entity):
            raise ValueError("El certificado de Alicia no es válido")
        else:
            print("El certificado de Alicia es válido")
    except Exception as e:
        print(e)
        os.remove(alicia_channel)
        os.remove(benito_channel)
        os.remove(server_channel)
        return

    session_key_b,mensaje_recibido = benito.decrypt_message(public_message)

    # BENITO AHORA CIFRARÁ EL MENSAJE DE VUELTA 
    
    mensaje_a_enviar = r"{{ACK}}"
    associated_data,nonce,benito_encrypted = benito.encrypt_message(session_key=session_key_b,
                                                                    id_receiver=alicia.id_entity,
                                                                    event=mensaje_a_enviar)
    data = associated_data + nonce + benito_encrypted
    signature_b = benito.sign_data(data)

    event_session = {
            "signature": benito.b64e(signature_b),
            "nonce": benito.b64e(nonce),
            "associated_data": benito.b64e(associated_data),
            "message": benito.b64e(benito_encrypted),
            }

    name_evento = input("(input Benito) Decidiendo el nombre del evento: \n")
    with open(benito.private_path_app / f"{name_evento}.json" , "w") as f:
        f.write(json.dumps(event_session))

    print("########## ACK EN TRÁNSITO A SERVER: ##########\n")
    time.sleep(2)
    with open(server_channel, "w") as f:
        f.write(json.dumps(event_session))
    
    print("########## ACK EN TRÁNSITO A ALICIA: ##########\n")
    time.sleep(2)
    with open(alicia_channel, "w") as f:
        f.write(json.dumps(event_session))

    time.sleep(2)
    with open(alicia_channel,"r") as f:
        public_message = json.load(f) 

    session_key, msg = alicia.decrypt_session_message(s_message=public_message,
                                                        public_key=benito_cert.public_key(),
                                                        session_key=session_key_b)
    
    print(msg)
    
    name_evento = input("(input Alicia) Decidiendo el nombre del evento: \n")
    with open(alicia.private_path_app / f"{name_evento}.json" , "w") as f:
        f.write(json.dumps(message_alicia))

    os.remove(alicia_channel)
    os.remove(benito_channel)
    os.remove(server_channel)
        
if __name__ == "__main__":
    simular_intercambio()