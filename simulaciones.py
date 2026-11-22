
################## SIMULACIÓN 1: INTERCAMBIO INFO
from client import Client
import json
def simular_intercambio():

    # INSTANCIAMOS DOS CLIENTES QUE QUIEREN COMUNICARSE
    alicia = Client("f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    benito = Client("d38b689d-eaff-42a8-8d11-0fdccba884f5")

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

    message = alicia.get_final_message(encrypted_session_key=encrypted_session_key,
                                       id_receiver=benito.id_client,
                                       nonce=nonce,
                                       encrypted_text=encrypted_text,
                                       signature=signature)
    
    print("########## Mensaje en tránsito: ##########\n")


    # BENITO VERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO
    recibido = benito.decrypt_message(message)
    print(json.dumps(recibido, indent=2))

    

if __name__ == "__main__":
    simular_intercambio()