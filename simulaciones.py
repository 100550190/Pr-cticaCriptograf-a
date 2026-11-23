
################## SIMULACIÓN 1: INTERCAMBIO INFO

from utils.cipher_entities.client import Client
from utils.cipher_entities.certificate_authority import CA

from pathlib import Path

import base64
import json
import os
import time

BASE_DIR = Path(__file__).resolve().parent
public_channel = BASE_DIR / "public_channel"

autoridad_global = CA()

def simular_intercambio():

    # INSTANCIAMOS DOS CLIENTES QUE QUIEREN COMUNICARSE
    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    benito = Client("Benito", "d38b689d-eaff-42a8-8d11-0fdccba884f5")
    
    # ALICIA CREA UNA CLAVE DE SESIÓN, LA ENCRIPTA Y LA FIRMA
    session_key = alicia.session_key()
    encrypted_session_key = alicia.encrypt_session_key(session_key=session_key,
                                                       reciever_id=benito.id_client
                                                        )

    # ALICIA CREA EL EVENTO QUE QUIERE ENVIAR A BENITO, LO CIFRA CON LA CLAVE DE SESIÓN Y LO ENVÍA
    
    event = alicia.event_creation("Alicia Oh Oh Kirky Pork","2026-11-21 20:00", "Socorro PS") 
    associated_data,encrypted_session_key,nonce,encrypted_text = alicia.encrypt_message(session_key=session_key,
                                                                                        encrypted_session_key=encrypted_session_key,
                                                                                        id_receiver=benito.id_client,
                                                                                        event=event)

    data = associated_data + encrypted_session_key + nonce + encrypted_text
    signature = alicia.sign_data(data)

    message_alicia = alicia.get_final_message(encrypted_session_key=encrypted_session_key,
                                       id_receiver=benito.id_client,
                                       nonce=nonce,
                                       encrypted_text=encrypted_text,
                                       signature=signature)

    benito_channel = public_channel / f"{benito.id_client}.json"
    with open(benito_channel, "w") as f:
        f.write(json.dumps(message_alicia))
    
    print("########## Mensaje en tránsito: ##########\n")

    
    # BENITO ESTÁ A LA ESPERA DE RECIBIR UN MENSAJE EN EL CANAL PÚBLICO  
    
    time.sleep(2)
    with open(benito_channel,"r") as f:
        public_message = json.load(f)

    os.remove(benito_channel)
    # BENITO VeERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO
    mensaje_recibido = benito.decrypt_message(public_message)

    # BENITO AHORA CIFRARÁ EL MENSAJE DE VUELTA 
    print(json.dumps(mensaje_recibido, indent=2))

    

if __name__ == "__main__":
    simular_intercambio()