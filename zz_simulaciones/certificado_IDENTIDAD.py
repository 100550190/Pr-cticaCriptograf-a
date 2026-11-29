
"""
Esta simulación pretende demostrar que el programa es capaz
de detectar si un certificado es o no verídico. Para ello un
atacante crea un certificado falso a nombre de un cliente real
y se hace pasar por dicho cliente. Sin embargo, el servidor
detecta que la firma del certificado no es válida y lo rechaza.

Comprobación: verificación de certificado válido.
"""
from utils.cipher_entities.client import Client
from utils.cipher_entities.server import Server
from utils.cipher_entities.certificate_authority import CertificateAuthority
from utils.cipher_entities.cipher_entity import BASE_DIR
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime

from pathlib import Path

import base64
import json
import os
import time

public_channel = BASE_DIR / "public_channel" / "messages"
public_channel.mkdir(parents=True, exist_ok=True)

autoridad_global = CertificateAuthority() # Hardcodeo de nombre e id por ahora

def simular_intercambio():

    # INSTANCIAMOS A LOS CLIENTES REALES
    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    benito = Client("Benito", "d38b689d-eaff-42a8-8d11-0fdccba884f5")
    server = Server()

    alicia_channel = public_channel / f"{alicia.id_entity}.json"
    benito_channel = public_channel / f"{benito.id_entity}.json"
    server_channel = public_channel / f"{server.id_entity}.json"

    # CREAMOS EL CERTIFICADO DE LOS CLIENTES REALES
    
    alicia_csr = alicia.generate_csr(autoridad_global)
    benito_csr = benito.generate_csr(autoridad_global)

    if alicia_csr:
        alicia_cert = autoridad_global.issue_certificate(alicia_csr, alicia)
    if benito_csr:
        benito_cert = autoridad_global.issue_certificate(benito_csr, benito)

    # EL ATACANTE QUIERE ENVIARLE UN MENSAJE A BENITO HACIENDOSE PASAR POR ALICIA
    # CREA UN CERTIFICADO FALSO (NO TIENE LA FIRMA DE LA CA)

    now = datetime.datetime.now(datetime.timezone.utc)

    fake_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, '"Alicia"'),])
    ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, '"Trusted CA"'),]) # SE HACE PASAR POR LA CA

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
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
            ).sign(private_key, hashes.SHA256())

    ### EL ATACANTE ENVÍA DIRECTAMENTE LA COMUNICACIÓN

    cert_pem = fake_client_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    message = { # Preparar la informacion para el receptor
                    "sender": "cosasalazar",
                    "receiver": "cosas al azar",
                    "encrypted_key": "cosas al azar",
                    "nonce": "cosas cosas al azar",
                    "encrypted_text": "cosas cosas al azar",
                    "signature": "cosas cosas al azar",
                    "certificate": cert_pem
                }

    with open(server_channel, "w") as f:
        f.write(json.dumps(message))

    ### ESTO SE ES POSIBLE PORQUE LOS ALGORITMOS QUE USA EL PROGRAMA NO SON PRIVADOS 
    
    print("########## Mensaje en tránsito: ##########\n")

    ## EL SERVIDOR ESTÁ A LA ESPERA DE INTERCEPTAR UN MENSAJE EN EL CANAL PÚBLICO
    time.sleep(2)
    with open(server_channel, "r") as f:
        public_message = json.load(f)

    # EL SERVIDOR COMPRUEBA EL CERTIFICADO DE ALICIA SIN INTENTAR LEER EL MENSAJE PARA NO ENVIARLO SI NO ES VALIDO

    alicia_pem = public_message["certificate"] ## SE CARGA EL CERTIFICADO COMO SI FUERA EL DE ALICIA
    alicia_cert = server.read_certificate_bytes(alicia_pem)

    #### AQUÍ ES DONDE BENITO INTENTA VERIFICAR EL CERTIFICADO DE ALICIA, PERO EN REALIDAD NO ES EL DE ALICIA,
    #### SINO QUE ES EL DEL ATACANTE

    try: 
        if not benito.validate_certificate(alicia_cert, autoridad_global, alicia.id_entity):
            raise ValueError("El certificado de Alicia no es bueno!!")
        else:
            print("El certificado de Alicia es bueno!!!")
    except ValueError as e:
        ### FALLA PORQUE EL CERTIFICADO ES FALSO
        print(e)
        os.remove(server_channel)
        return

    # SI ES BUENO EL SERVIDOR LE REENVÍA EL MENSAJE A BENITO

    with open(benito_channel, "w") as f:
            f.write(json.dumps(message))
    
    print("########## Mensaje en tránsito de Servidor a Benito: ##########\n")

    
    # BENITO ESTÁ A LA ESPERA DE RECIBIR UN MENSAJE EN EL CANAL PÚBLICO  
    
    time.sleep(2)
    with open(benito_channel,"r") as f:
        public_message = json.load(f)  

    # BENITO VeERIFICA LA FIRMA, OTROS CAMPOS ÚTILES Y DESCIFRA EL TEXTO

    alicia_pem = public_message["certificate"]
    alicia_cert = benito.read_certificate_bytes(alicia_pem)

    try:
        if not benito.validate_certificate(alicia_cert, autoridad_global, alicia.id_entity):
                raise ValueError("El certificado de Alicia no es válido")
        else:
            print("El certificado de Alicia es válido")
    except Exception as e:
        print(f"\n{e}")
        os.remove(alicia_channel)
        os.remove(benito_channel)
        os.remove(server_channel)
        return

    print("\n ###### FALLO NO DETECTADO: PRUEBA FALLIDA #####")

if __name__ == "__main__":
    simular_intercambio()