
import bcrypt
import json
import sqlite3 
import time
import uuid
import phonenumbers
import re
import os

# Awebomam123_
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from pathlib import Path

from pathlib import Path
from utils.cipher_entities.cipher_entity import CipherEntity

BASE_DIR = Path(__file__).resolve().parent.parent.parent

SERVER_ID = "416bdb85-9c65-4a81-8f01-86cc838d8d5f"
SERVER_NAME = "Server"

PASSWORD_RE = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9\s])\S{12,128}")
NAME_ALLOWED = set(" '.-")

class Server(CipherEntity):
    """
    Clase hija que representa al servidor que gestiona la autenticación de usuario.
    Tiene sus propios métodos exclusivos para acceder a la base de datos.
    """
    def __init__(self):
        super().__init__(id_entity=SERVER_ID, name=SERVER_NAME)
        self.db_path = BASE_DIR / "private_channel" / "Server" / "users.db"
        self.prev_sessions = set()

        self.set_up(self.id_entity)

    def create_tables(self):
        with sqlite3.connect(self.db_path) as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS server (
                    phone TEXT NOT NULL,
                    prefix TEXT NOT NULL,
                    id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    hashpw TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    PRIMARY KEY (phone, prefix)
                );
            """)

    def get_user_by_phone(self, prefix,phone):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM server WHERE phone = ? AND prefix = ?", (phone,prefix))
            return cursor.fetchone()

    def insert_user(self,json_dict: dict) -> int:

        password,name,prefix,tel = json_dict["password"], json_dict["name"], json_dict["prefix"], json_dict["tel"]
   
        id_client = str(uuid.uuid4())
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO server VALUES(?,?,?,?,?,?)", 
                                (tel, prefix, id_client, name, hashed,str(time.time())))

        return id_client

    #### MÉTODOS DE CIFRADO Y DESCIFRADO
    def encrypt_message(self, 
                        session_key,
                        id_receiver, 
                        event):
        """
        Devuelve el mensaje encriptado en forma de string.

        En primer lugar, el mensaje será encriptado utilizando AESGCM, un método de cifrado
        simétrico seguro que utilizará la clave simétrica de sesión recién generada. Para ello, se requieren:

            1. Un número pseudoaleatorio (os.urandom cumple esta función).
            2. El texto a cifrar.
            3. AAD.

        Devuelve `associated_data,nonce,encrypted_text,session_id`
        """

        nonce = os.urandom(12)
        session_id = os.urandom(12) 
        self.prev_sessions.add(session_id)
        associated_data = f"{self.id_entity}|{id_receiver}|{self.b64e(session_id)}".encode("utf-8") # Identificacion de quien y a quien
        encrypted_text = AESGCM(session_key).encrypt(nonce, json.dumps(event).encode("utf-8"), associated_data)

        return associated_data,nonce,encrypted_text,session_id
    def decrypt_session_key(self, encrypted_key):
        """
        Descifrado de la clave encriptada en el mensaje inicial que establece
        el canal seguro.
        """

        pr_key = self.get_own_key()
        padd = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)    

        return pr_key.decrypt(encrypted_key, padd)
    
    def decrypt_message(self, message):
        id = message["sender"] # Lee la informacion
        session_id = message["session_id"]
        encrypted_key = self.b64d(message["encrypted_key"])
        nonce = self.b64d(message["nonce"])
        encrypted_text = self.b64d(message["encrypted_text"])
        signature = self.b64d(message["signature"])
        data = f"{id}|{message["receiver"]}|{session_id}".encode("utf-8")

        cert = self.read_certificate_bytes(message["certificate"])
        public_key = cert.public_key()

        if message["receiver"] != self.id_entity: # Si lo ha recibido quien no es
            raise ValueError("El mensaje va dirigido a otro usuario.")
        if not self.verify(data=data + encrypted_key + nonce + encrypted_text, 
                           signature=signature,
                           public_key=public_key):
            
            raise ValueError("Firma inválida.") # Si la firma no coincide, fuera

        session_key = self.decrypt_session_key(encrypted_key) # Desencripta AES
        try:
            text = AESGCM(session_key).decrypt(nonce, encrypted_text, data) # Desencripta AES
        except InvalidTag:
            raise ValueError("Mensaje modificado.")
        return json.loads(text)

    def get_final_message(self,id_receiver, encrypted_session_key,nonce, encrypted_text, signature):
        return { # Preparar la informacion para el receptor
                "sender": self.id_entity,
                "receiver": id_receiver,
                "encrypted_key": self.b64e(encrypted_session_key),
                "nonce": self.b64e(nonce),
                "encrypted_text": self.b64e(encrypted_text),
                "signature": self.b64e(signature)
                }

    @classmethod
    def parse_phone(cls, raw):
        try:
            parsed = phonenumbers.parse(raw, None)
        except phonenumbers.NumberParseException:
            return None
        if not phonenumbers.is_valid_number(parsed):
            return None
        return str(parsed.country_code), str(parsed.national_number)

    @classmethod
    def validate_password(cls, password):
        return (len(password.encode("utf-8")) <= 72
                and bool(PASSWORD_RE.fullmatch(password)))

    @classmethod
    def validate_name(cls, name):
        if not 2 <= len(name) <= 60 or not name[0].isalpha():
            return False
        return all(c.isalpha() or c in NAME_ALLOWED for c in name)

if __name__ == "__main__":
    # db = Database("users.db")
    # db.create_tables()
    print(BASE_DIR)