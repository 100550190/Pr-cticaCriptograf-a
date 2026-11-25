
################## SIMULACIÓN 1: INTERCAMBIO INFO

from utils.cipher_entities.client import Client
from utils.cipher_entities.certificate_authority import CertificateAuthority
from utils.cipher_entities.cipher_entity import BASE_DIR

from pathlib import Path

import base64
import json
import os
import time

"""BASE_DIR = Path(__file__).resolve().parent"""
public_channel = BASE_DIR / "zz - funciones" / "public_channel"

autoridad_global = CertificateAuthority() # Hardcodeo de nombre e id por ahora

def simular_intercambio():

    # INSTANCIAMOS DOS CLIENTES QUE QUIEREN COMUNICARSE
    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    benito = Client("Benito", "d38b689d-eaff-42a8-8d11-0fdccba884f5")

    # INSTANCIAMOS LA CA Y CREAMOS LOS CERTIFICADOS DE CADA CLIENTE

    alicia_csr = alicia.generate_csr()
    benito_csr = benito.generate_csr()

    alicia_cert = autoridad_global.issue_certificate(alicia_csr, alicia)
    benito_cert = autoridad_global.issue_certificate(benito_csr, benito)

    # ANTES DE ENVIAR, ALICIA COMPRUEBA EL CERTIFICADO DE BENITO

    if not alicia.validate_certificate(benito_cert, autoridad_global, benito.name, benito.id_entity):
        raise ValueError("El certificado de Benito no es bueno!")
    else:
        print("El certificado de Benito es bueno!!")
    
    # ALICIA CREA UNA CLAVE DE SESIÓN, LA ENCRIPTA Y LA FIRMA
    session_key = alicia.session_key()
    encrypted_session_key = alicia.encrypt_session_key(session_key=session_key,
                                                       reciever_id=benito.id_entity
                                                        )

    # ALICIA CREA EL EVENTO QUE QUIERE ENVIAR A BENITO, LO CIFRA CON LA CLAVE DE SESIÓN Y LO ENVÍA. DESPUÉS LE ENVÍA EL CERTIFICADO
    
    event = alicia.event_creation("A","2026-11-21 20:00", "Socorro PS") 
    associated_data,encrypted_session_key,nonce,encrypted_text = alicia.encrypt_message(session_key=session_key,
                                                                                        encrypted_session_key=encrypted_session_key, # Este daba error, tuve que añadirlo a la funcion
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

    public_channel.mkdir(parents=True, exist_ok=True)

    benito_channel = public_channel / f"{benito.id_entity}.json"
    with open(benito_channel, "w") as f:
        f.write(json.dumps(message_alicia))
    
    print("########## Mensaje en tránsito: ##########\n")

    
    # BENITO ESTÁ A LA ESPERA DE RECIBIR UN MENSAJE EN EL CANAL PÚBLICO  
    
    time.sleep(2)
    with open(benito_channel,"r") as f:
        public_message = json.load(f)  


    os.remove(benito_channel)
    # BENITO VeERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO

    alicia_pem = public_message["certificate"]
    alicia_cert = benito.read_certificate_bytes(alicia_pem)

    if not benito.validate_certificate(alicia_cert, autoridad_global, alicia.name, alicia.id_entity):
        raise ValueError("El certificado de Alicia no es bueno!!")
    else:
        print("El certificado de Alicia es bueno!!!")

    mensaje_recibido = benito.decrypt_message(public_message)

    # BENITO AHORA CIFRARÁ EL MENSAJE DE VUELTA 
    print(json.dumps(mensaje_recibido, indent=2))

if __name__ == "__main__":
    simular_intercambio()