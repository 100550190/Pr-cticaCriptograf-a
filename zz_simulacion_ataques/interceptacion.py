
################## SIMULACIÓN 1: INTERCAMBIO INFO

from utils.cipher_entities.client import Client
from utils.cipher_entities.server import Server
from utils.cipher_entities.attacker import Attacker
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
    # LAS CLAVES POR DEFECTO DE CADA CLIENTE ES "PASSWORD" POR SIMPLICIDAD PERO SE PUEDE CAMBIAR
    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    benito = Client("Benito", "d38b689d-eaff-42a8-8d11-0fdccba884f5")
    server = Server()

    # INSTANCIAMOS AL CLIENTE FALSO (SE HACE PASAR POR BENITO)
    # EL CLIENTE NO SABE LA CONTRASEÑA DE BENITO (CLIENTE USA "password" y ATTACKER "password123")
    fake_client = Attacker("Fake_Benito", "d38b689d-eaff-42a8-8d11-0fdccba884f5")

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
    associated_data,nonce,encrypted_text, id_session = alicia.encrypt_message(session_key=session_key,
                                                                                        id_receiver=benito.id_entity,
                                                                                        event=event)

    data = associated_data + encrypted_session_key + nonce + encrypted_text
    signature = alicia.sign_data(data)

    message_alicia = alicia.get_final_message(encrypted_session_key=encrypted_session_key,
                                       id_receiver=benito.id_entity,
                                       session_id= id_session,
                                       nonce=nonce,
                                       encrypted_text=encrypted_text,
                                       signature=signature)

    message_alicia["certificate"] = alicia.get_certificate_bytes(alicia.id_entity) ### TEMPORAL --> NO SE ME OCURRIA OTRA FORMA DE ENVIARLE EL CERTIFICADO A BENITO

    with open(server_channel, "w") as f:
        f.write(json.dumps(message_alicia))
    
    print("########## Mensaje en tránsito: ##########\n")

    ## EL SERVIDOR ESTÁ A LA ESPERA DE INTERCEPTAR UN MENSAJE EN EL CANAL PÚBLICO

    time.sleep(2)

    ## ALGUIEN INTENTA INTERCERTAR EL MENSAJE
    with open(server_channel, "r") as f:
        public_message = json.load(f)

    alicia_cert = fake_client.read_certificate_bytes(public_message["certificate"])

    # VERIFICA EL MENSAJE POR SI ACASO

    try:
        if not benito.validate_certificate(alicia_cert, autoridad_global, alicia.name, alicia.id_entity):
            raise ValueError("El certificado de Alicia no es válido")
        else:
            print("El atacante ha verificado el certificado de Alicia y procede a intentar descifrar el mensaje")
            try:
                message = fake_client.decrypt_message(public_message)
                os.remove(server_channel)
                print("¡El atacante ha conseguido descifrar el mensaje!")
                return
            except Exception as e:
                print(e)
                print("El atacante no ha conseguido descifrar el mensaje")
                # SOLO PUEDE CONSEGUIR DESCRIFRARLO POR FUERZA BRUTA, ADIVINANDO LA CONTRASEÑA DE BENITO
                os.remove(server_channel)
                return
    except Exception as e:
        pass # SI NO ES VERÍDICO, AL ATACANTE LE DA IGUAL, LO VUELVE A ENVIAR Y SE OLVIDA

    with open(server_channel, "r") as f:
        public_message = json.load(f)

    with open(benito_channel, "w") as f:
        f.write(json.dumps(message_alicia))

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

    mensaje_recibido = benito.decrypt_message(public_message)

    # BENITO AHORA CIFRARÁ EL MENSAJE DE VUELTA 
    print(json.dumps(mensaje_recibido, indent=2))

    os.remove(alicia_channel)
    os.remove(benito_channel)
    os.remove(server_channel)

if __name__ == "__main__":
    simular_intercambio()