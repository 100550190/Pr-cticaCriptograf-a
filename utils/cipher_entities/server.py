
import bcrypt
import json
import sqlite3 
import time
import uuid
import phonenumbers
import re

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
        encrypted_key = self.b64d(message["encrypted_key"])
        nonce = self.b64d(message["nonce"])
        encrypted_text = self.b64d(message["encrypted_text"])
        signature = self.b64d(message["signature"])
        data = f"{id}|{message["receiver"]}".encode("utf-8")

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