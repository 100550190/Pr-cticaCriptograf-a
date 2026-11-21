from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from pathlib import Path
import os, json, base64

BASE_DIR = Path(__file__).resolve().parent
private_path = BASE_DIR / "clients_pr_keys"
public_path = BASE_DIR / "clients_pu_keys"
database_path = BASE_DIR / "users.db"

def b64e(data): # Para pasar de texto a bytes (encode)
    return base64.b64encode(data).decode()
# Usamos estos metodos para permitir cualquier caracter y no de errores
def b64d(data): # Y de bytes a texto (decode)
    return base64.b64decode(data)

class Client: 
    def __init__(self, id_client):
        self.id = id_client

    def generate_keys(self):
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

        with open(f"{public_path}/{self.id}.pem", "wb") as f:
            f.write(public_pem)
        with open(f"{private_path}/{self.id}.pem", "wb") as f:
            f.write(private_pem)

                    # He cambiado esto
    def get_receiver_key(self,public_info):
        with open(public_path / f"{public_info}.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
        return public_key

    def get_own_key(self):
        with open(private_path / f"{self.id}.pem", "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), b"password")
        return private_key

    def session_key(self):
        return AESGCM.generate_key(256) # Clave de Algoritmo AES

    def encrypt_session_key(self, session_key, reciever_id):
        reciever_public_key = self.get_receiver_key(reciever_id)
        encrypted_key = reciever_public_key.encrypt( # Encripta la llave AES
            session_key, padding.OAEP(padding.MGF1(hashes.SHA256()),
            hashes.SHA256(), None))
        return encrypted_key

    def unencrypt_session_key(self, encrypted_key):
        unencrypted_key = self.get_own_key().decrypt(encrypted_key, padding.OAEP(
            padding.MGF1(hashes.SHA256()), hashes.SHA256(), None #
        )) # Desencripta la llave AES
        return unencrypted_key

    def sign(self, data): # Firma con la clave privada
        signed = self.get_own_key().sign(data, padding.PSS(
            padding.MGF1(hashes.SHA256()),
            padding.PSS.MAX_LENGTH,
        ), hashes.SHA256())
        return signed

    def verify(self, id, data, signature):
        try: # Verifica con la clave publica, excepcion si falla
            self.get_receiver_key(id).verify(signature, data,
            padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH),
            hashes.SHA256())
            return True
        except InvalidSignature:
            return False

    def encrypt_message(self, id, event):
        session_key = self.session_key() # Llave AES
        encrypted_session_key = self.encrypt_session_key(session_key, id) # Llave AES cifrada

        nonce = os.urandom(12) # Nonce pseudoaleatorio
        data = f"{self.id}|{id}".encode("utf-8") # Identificacion de quien y a quien
        encrypted_text = AESGCM(session_key).encrypt( # Cifrar el texto
            nonce, json.dumps(event).encode("utf-8"), data)

        signature = self.sign(data + encrypted_session_key + nonce + encrypted_text)

        return { # Preparar la informacion para el receptor
            "sender": self.id,
            "receiver": id,
            "encrypted_key": b64e(encrypted_session_key),
            "nonce": b64e(nonce),
            "encrypted_text": b64e(encrypted_text),
            "signature": b64e(signature)
        }

    def unencrypt_message(self, message):
        id = message["sender"] # Lee la informacion
        encrypted_key = b64d(message["encrypted_key"])
        nonce = b64d(message["nonce"])
        encrypted_text = b64d(message["encrypted_text"])
        signature = b64d(message["signature"])
        data = f"{id}|{message["receiver"]}".encode("utf-8")

        if message["receiver"] != self.id: # Si lo ha recibido quien no es
            raise ValueError("El mensaje va dirigido a otro usuario.")
        if not self.verify(id, data + encrypted_key + nonce + encrypted_text, signature):
            raise ValueError("Firma inválida.") # Si la firma no coincide, fuera

        session_key = self.unencrypt_session_key(encrypted_key) # Desencripta AES
        try:
            text = AESGCM(session_key).decrypt(nonce, encrypted_text, data) # Desencripta AES
        except InvalidTag:
            raise ValueError("Mensaje modificado.")
        return json.loads(text)

    def simulate_event_creation(self):
        dicto = self.to_json("Alicia", str(datetime.now()),"Socorro PS")
        print(str(dicto))

    def to_json(self,organizer, date, place):
        return {
            "organizer": organizer,
            "date": date,
            "place": place
        }

if __name__ == "__main__":
    pass