"""
ALICIA QUIERE TENER UN INTERCAMBIO DE INFORMACIÓN ENTRE ELLA Y BENITO, POR LO QUE LE PIDE A BENITO
SU CERTIFICADO. SIN EMBARGO, CARLOS DECIDE QUE QUIERE SUPLANTAR LA IDENTIDAD DE BENITO, INTERCEPTA
LA COMUNICACIÓN Y LE DA SU PROPIO CERTIFICADO PARA SER ÉL EL DESTINATARIO. ALICIA COMPRUEBA EL CE-
TIFICADO DE "BENITO", PERO LA VERIFICACIÓN FALLA PORQUE:
A) EL NÚMERO DE SERIE DEL CERTIFICADO DE CARLOS NO ES EL MISMO QUE EL DE BENITO
B) EL COMMON NAME Y EL UUID DEL SAN NO CORRESPONDEN CON LOS DE LA ENTIDAD BENITO
"""
import json
import os
import time
from utils.cipher_entities.client import Client
from utils.cipher_entities.server import Server
from utils.cipher_entities.certificate_authority import CertificateAuthority
from utils.cipher_entities.cipher_entity import BASE_DIR
from pathlib import Path

public_channel = BASE_DIR / "public_channel" / "messages"
public_channel.mkdir(parents=True, exist_ok=True)
autoridad_global = CertificateAuthority() # Simula una CA real y confiable como en el mundo real.

def simular_intercambio():
    # SE IGNORA EL PROCESO DE CREACIÓN DEL EVENTO Y SE ASUME QUE ALICIA YA HA PREPARADO
    # EL FORMULARIO A ENVIAR. LA INSTANCIACIÓN DE LOS CLIENTES CORRESPONDE A LOS USUARIOS
    # QUE TIENEN UNA SESIÓN INICIADA EN LA APLICACIÓN.

    alicia = Client("Alicia", "f3309cf6-04b0-4df0-9d6d-29fd016560a4")
    benito = Client("Benito", "d38b689d-eaff-42a8-8d11-0fdccba884f5")
    carlos = Client("Carlos", "e583b6d4-08c2-4b5a-aa95-7f991ad630cf")
    server = Server() 

    # RUTAS PÚBLICAS, SIMULANDO SU UBICACIÓN A TRAVÉS DEL INTERNET PARA ENVIAR LA INFORMACIÓN 

    alicia_channel = public_channel / f"{alicia.id_entity}.json"
    benito_channel = public_channel / f"{benito.id_entity}.json"
    server_channel = public_channel / f"{server.id_entity}.json"

    # INSTANCIAMOS LA CA Y CREAMOS LOS CERTIFICADOS DE CADA CLIENTE
    # ESTE APARTADO ES UN DEBUG, EN CASO DE QUE SEA EL PRIMER MÓDULO QUE SE EJECUTA.
    # EL SERVIDOR O LA APP NO CREAN LOS CERTIFICADOS, SOLO SE HACE POR SI LA CARPETA
    # ESTÁ INICIALMENTE VACÍA, EN CUYO CASO TANTO ALICIA COMO BENITO DEBEN TENER SUS CERTIFICADOS

    alicia_csr = alicia.generate_csr(autoridad_global)
    benito_csr = benito.generate_csr(autoridad_global)
    carlos_csr = carlos.generate_csr(autoridad_global)
    if alicia_csr:
        alicia_cert = autoridad_global.issue_certificate(alicia_csr, alicia)
    if benito_csr:
        benito_cert = autoridad_global.issue_certificate(benito_csr, benito)
    if carlos_csr:
        carlos_csr = autoridad_global.issue_certificate(carlos_csr, carlos)

    # BENITO LE ENVÍA EL CERTIFICADO A ALICIA ANTES DE COMENZAR

    with open(alicia_channel, "w") as f:
        f.write(json.dumps(benito.get_certificate_bytes(benito.id_entity)))

    # CARLOS LO INTERCEPTA Y LO CAMBIA POR EL SUYO

    with open(alicia_channel, "w") as f:
        f.write(json.dumps(carlos.get_certificate_bytes(carlos.id_entity)))

    # ANTES DE ENVIAR, ALICIA LO RECIBE Y LO COMPRUEBA

    with open(alicia_channel, "r") as f:
        benito_pem = json.load(f)
    benito_cert = alicia.read_certificate_bytes(benito_pem)
    try:
        if not alicia.validate_certificate(benito_cert, autoridad_global, benito.id_entity):
            raise ValueError("El certificado de Benito no es bueno!")
    except Exception as e:
        print(e)
        os.remove(alicia_channel)
        return
         
    print("\n ###### CORRUPCIÓN NO DETECTADA: PRUEBA FALLIDA #####")

if __name__ == "__main__":
    simular_intercambio()