import base64
import json
import os
import uuid

from pathlib import Path

from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography import x509


BASE_DIR = Path(__file__).resolve().parent.parent.parent


class CipherEntity:
    """
    Clase padre para las distintas posibles entidades: cliente, servidor y entidad
    certificadora. Alivia la carga en cada una de estas clases por la cantidad de métodos
    que teóricamente podrían repetirse
    """
    def __init__(self, id_entity, name):
        self.id_entity = id_entity
        self.name = name 
        self.private_path_keys = BASE_DIR / "private_channel" / self.name / "private_keys"
        self.private_path_certificate = BASE_DIR / "private_channel" / self.name / "certificates"
        self.public_path_keys = BASE_DIR / "public_channel" / "public_keys"

    # MÉTODOS GENERALES
    def b64e(self,data):
        """Permite pasar de texto a bytes"""
        return base64.b64encode(data).decode()
    
    def b64d(self, data): 
        """Permite pasar de bytes a texto"""
        return base64.b64decode(data)

    def set_up(self, id_entity):
        """
        Para la primera instanciación de una entidad. Ayuda
        a crear sus directorios que luego van a representar sus canales privados
        y la información en el canal público
        """
        if Path.is_dir(self.private_path_keys): # Este usuario ya tiene sus clave
            return

        os.mkdir(self.private_path_keys)
        os.mkdir(self.private_path_certificate)
        
        self.generate_keys(id_entity)
        # self.generate_certificate !!! AQUÍ!!!

    def generate_keys(self, id_entity) -> None:
        """
        Simula la creación de claves públicas y privadas. No lo hace la aplicación,
        es cada usuario o entidad la que la crea desde su sistema operativo.
        """

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            ### cambiar password por una contraseña mucho más robusta
            encryption_algorithm=serialization.BestAvailableEncryption(b"password"),
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        with open(f"{self.public_path_keys}/{id_entity}.pem", "wb") as f:
            f.write(public_pem)
        with open(self.private_path_keys / f"{id_entity}.pem", "wb") as f:
            f.write(private_pem)

        return id_entity

    # OBTENCIÓN DE INFORMACIÓN

    def get_receiver_key(self, public_info):
        """
        Busca en el canal público la clave pública del destinatario
        """

        with open(self.public_path_keys / f"{public_info}.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
        return public_key

    def get_certificate(self, name, id_entity):
        """
        Busca en el canal privado el certificado de una entidad
        """
        with open(self.private_path_certificate / name / f"{id_entity}.pem", "rb") as f:
            certificate = x509.load_pem_x509_certificate(f.read())
        return certificate

    def get_own_key(self):
        """
        La entidad carga su propia clave privada
        """
        with open(self.private_path_keys / f"{self.id_entity}.pem", "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), b"password")
        return private_key

    
    def session_key(self):
        """
        Una clave robusta de 256 bits que emplea el algoritmo
        AES con GCM como modo de operación.

        IMPORTANTE: justificar por qué hemos escogido esto, es seguro??
        es aleatorio??

        """
        return AESGCM.generate_key(256) # Clave de Algoritmo AES

    def encrypt_message(self, 
                        session_key, 
                        id_receiver, 
                        event) -> str:
        """
        Devuelve el mensaje encriptado en forma de string.

        En primer lugar, el mensaje será encriptado utilizando AESGCM, un método de cifrado
        simétrico seguro que utilizará la clave simétrica de sesión recién generada. Para ello, se requieren:

            1. Un número pseudoaleatorio (os.urandom cumple esta función).
            2. El texto a cifrar.
            3. AAD.

        IMPORTANTE: c) ¿Por qué no debe reutilizarse un nonce con la misma clave? Compare
        brevemente AES-GCM con CBC y con Fernet.
        """

        nonce = os.urandom(12)
        associated_data = f"{self.id_entity}|{id_receiver}".encode("utf-8") # Identificacion de quien y a quien
        encrypted_text = AESGCM(session_key).encrypt(nonce, json.dumps(event).encode("utf-8"), associated_data)

        return associated_data,nonce,encrypted_text

    # MÉTODOS DE FIRMA: FIRMAR Y VERIFICAR

    def sign_data(self, data):
        """
        Firmar un dato utilizando la clave privada.
        """
        client_private_k = self.get_own_key()
        secure_padding = padding.PSS(padding.MGF1(hashes.SHA256()),padding.PSS.MAX_LENGTH)
        hashed = hashes.SHA256()

        signed = client_private_k.sign(data,secure_padding,hashed)

        return signed

    def verify(self, id, data, signature) -> bool:
        """
        Verifica con la clave pública, devuelve falso si falla al 
        captar una excepción
        """
        try: # Verifica con la clave publica, excepcion si falla
            padd = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH)
            self.get_receiver_key(id).verify(signature, data,padd, hashes.SHA256())
            return True
        except InvalidSignature:
            return False

if __name__ == "__main__":
    cipher = CipherEntity()
    print(cipher.public_path)