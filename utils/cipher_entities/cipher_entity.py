import base64
import os
import uuid

from pathlib import Path

from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography import x509
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent


class CipherEntity:
    """
    Clase padre para las distintas posibles entidades: cliente, servidor y entidad
    certificadora. Alivia la carga en cada una de estas clases por la cantidad de métodos
    que teóricamente podrían repetirse
    """
    def __init__(self):
        self.private_path_keys = BASE_DIR / "private_channel" / "private_keys"
        self.private_path_certificate = BASE_DIR / "private_channel" / "certificates"
        self.public_path_keys = BASE_DIR / "public_channel" / "public_keys"

        self.database_path = BASE_DIR / "users.db"

    def b64e(self,data):
        """Permite pasar de texto a bytes"""
        return base64.b64encode(data).decode()
    
    def b64d(self, data): 
        """Permite pasar de bytes a texto"""
        return base64.b64decode(data)

    def set_up(self,name, id_entity):
        if Path.is_dir(self.private_path_keys / name): # Este usuario ya tiene sus clave
            ### si fueron creadas antes no se va a ejecutar
            return

        os.mkdir(self.private_path_keys / name)
        
        return self.generate_keys(name, id_entity)

    def generate_keys(self, name: str, id_entity) -> None:
        """
        Simula la creación de claves públicas y privadas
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
        with open(f"{self.private_path_keys}/{name}/{id_entity}.pem", "wb") as f:
            f.write(private_pem)

        return id_entity

    def get_receiver_key(self, public_info):
        """
        Busca en el canal público la clave pública del destinatario
        """

        with open(self.public_path_keys / f"{public_info}.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
        return public_key

    def get_certificate(self, name, id_entity):
        with open(self.private_path_certificate / name / f"{id_entity}.pem", "rb") as f:
            certificate = x509.load_pem_x509_certificate(f.read())
        return certificate

    def session_key(self):
        """
        Una clave robusta de 256 bits que emplea el algoritmo
        AES con GCM como modo de operación.

        IMPORTANTE: justificar por qué hemos escogido esto, es seguro??
        es aleatorio??

        """
        return AESGCM.generate_key(256) # Clave de Algoritmo AES
if __name__ == "__main__":
    cipher = CipherEntity()
    print(cipher.public_path)