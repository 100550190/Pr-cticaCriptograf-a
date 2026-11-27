
################## SIMULACIÓN 1: INTERCAMBIO INFO

from utils.cipher_entities.client import Client
from utils.cipher_entities.server import Server
from utils.cipher_entities.certificate_authority import CertificateAuthority
from utils.cipher_entities.cipher_entity import BASE_DIR
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
import datetime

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

    # INSTANCIAMOS A LOS CLIENTES REALES
    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    benito = Client("Benito", "d38b689d-eaff-42a8-8d11-0fdccba884f5")
    server = Server()

    # INSTANCIAMOS AL ATACANTE
    fake_client = Client("Fake", "d38b932d-eaff-42a8-8d11-0fdccba884f5")

    alicia_channel = public_channel / f"{fake_client.id_entity}.json"
    benito_channel = public_channel / f"{benito.id_entity}.json"
    server_channel = public_channel / f"{server.id_entity}.json"

    # CREAMOS EL CERTIFICADO DE LOS CLIENTES REALES
    
    alicia_csr = alicia.generate_csr()
    benito_csr = benito.generate_csr()

    alicia_cert = autoridad_global.issue_certificate(alicia_csr, alicia)
    benito_cert = autoridad_global.issue_certificate(benito_csr, benito)

    # EL ATACANTE QUIERE ENVIARLE UN MENSAJE A BENITO HACIENDOSE PASAR POR ALICIA
    # CREA UN CERTIFICADO FALSO (NO TIENE LA FIRMA DE LA CA)

    now = datetime.datetime.now(datetime.timezone.utc)

    fake_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Alicia"),])
    ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Trusted CA"),]) # SE HACE PASAR POR LA CA

    fake_client_cert = x509.CertificateBuilder(
            ).subject_name(fake_name).issuer_name(ca_name).public_key(alicia.get_public_key()
            ).serial_number(x509.random_serial_number()).not_valid_before(now
            ).not_valid_after(now + datetime.timedelta(days=365)
            ).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True
            ).add_extension(x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,), critical= True
            ).sign(fake_client.get_own_key(), hashes.SHA256())

    # BENITO LE ENVÍA EL CERTIFICADO A "ALICIA" ANTES DE COMENZAR
    with open(alicia_channel, "w") as f:
        f.write(json.dumps(benito.get_certificate_bytes(benito.id_entity)))

    # ANTES DE ENVIAR, "ALICIA" LO RECIBE Y LO COMPRUEBA

    with open(alicia_channel, "r") as f:
        benito_pem = json.load(f)
    benito_cert = fake_client.read_certificate_bytes(benito_pem)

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
    
    # "ALICIA" CREA UNA CLAVE DE SESIÓN, LA ENCRIPTA Y LA FIRMA
    session_key = fake_client.session_key()
    encrypted_session_key = fake_client.encrypt_session_key(session_key=session_key,
                                                       reciever_public_key=benito_public_key)

    # "ALICIA" CREA EL EVENTO QUE QUIERE ENVIAR A BENITO, LO CIFRA CON LA CLAVE DE SESIÓN Y LO ENVÍA. DESPUÉS LE ENVÍA EL CERTIFICADO
    
    event = fake_client.event_creation("A","2026-11-21 20:00", "Socorro PS") 
    associated_data,nonce,encrypted_text = fake_client.encrypt_message(session_key=session_key,
                                                                                        id_receiver=benito.id_entity,
                                                                                        event=event)

    data = associated_data + encrypted_session_key + nonce + encrypted_text
    signature = fake_client.sign_data(data)

    message_fake = fake_client.get_final_message(encrypted_session_key=encrypted_session_key,
                                       id_receiver=benito.id_entity,
                                       nonce=nonce,
                                       encrypted_text=encrypted_text,
                                       signature=signature)

    message_fake["certificate"] = fake_client_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    with open(server_channel, "w") as f:
        f.write(json.dumps(message_fake))

    ### ESTO SE ES POSIBLE PORQUE LOS ALGORITMOS QUE USA EL PROGRAMA NO SON PRIVADOS 
    
    print("########## Mensaje en tránsito: ##########\n")

    ## EL SERVIDOR ESTÁ A LA ESPERA DE INTERCEPTAR UN MENSAJE EN EL CANAL PÚBLICO
    time.sleep(2)
    with open(server_channel, "r") as f:
        public_message = json.load(f)

    with open(benito_channel, "w") as f:
        f.write(json.dumps(message_fake))

    # EL SERVIDOR COMPRUEBA EL CERTIFICADO DE ALICIA SIN INTENTAR LEER EL MENSAJE PARA NO ENVIARLO SI NO ES VALIDO

    alicia_pem = public_message["certificate"]
    alicia_cert = server.read_certificate_bytes(alicia_pem)

    try: 
        if not benito.validate_certificate(alicia_cert, autoridad_global, alicia.name, alicia.id_entity):
                raise ValueError("El certificado de Alicia no es bueno!!")
        else:
            print("El certificado de Alicia es bueno!!!")
    except ValueError as e:
        print(e)
        os.remove(alicia_channel)
        os.remove(benito_channel)
        os.remove(server_channel)
        return

    # SI ES BUENO EL SERVIDOR LE REENVÍA EL MENSAJE A BENITO

    with open(benito_channel, "w") as f:
            f.write(json.dumps(message_fake))
    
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