import base64
import json
import os
import uuid

from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from pathlib import Path

from utils.cipher_entities.cipher_entity import CipherEntity

class Attacker(CipherEntity): 
    """
    La clase Attacker es idéntica a la clase Client excepto porque cambia la contraseña con la
    que crea y carga la clave privada, para simular el desconocimiento de la clave.
    """
    def __init__(self, name, id_client):
        super().__init__(id_entity=id_client, name=name)
        self.set_up(id_client)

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
                encryption_algorithm=serialization.BestAvailableEncryption(b"password123"),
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

    def get_own_key(self):
            """
            La entidad carga su propia clave privada
            """
            password = "password123"
            with open(self.private_path_keys / f"{self.id_entity}.pem", "rb") as f:
                private_key = serialization.load_pem_private_key(f.read(), b"password123")
            return private_key

    def encrypt_session_key(self, session_key, reciever_public_key):
            """
            Cifrado de la clave de sesión mediante RSA.
            """
            encrypted_key = reciever_public_key.encrypt( # Encripta la llave AES
                session_key, padding.OAEP(padding.MGF1(hashes.SHA256()),
                hashes.SHA256(), None))
            return encrypted_key
    
    def decrypt_session_key(self, encrypted_key):
        """
        Descifrado de la clave encriptada en el mensaje inicial que establece
        el canal seguro.
        """

        pr_key = self.get_own_key()
        padd = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)    

        return pr_key.decrypt(encrypted_key, padd)

    def get_final_message(self,id_receiver, encrypted_session_key,nonce, encrypted_text, signature):
        return { # Preparar la informacion para el receptor
                    "sender": self.id_entity,
                    "receiver": id_receiver,
                    "encrypted_key": self.b64e(encrypted_session_key),
                    "nonce": self.b64e(nonce),
                    "encrypted_text": self.b64e(encrypted_text),
                    "signature": self.b64e(signature)
                }
    def decrypt_message(self, message):
        public_key = self.read_certificate_bytes(message["certificate"]).public_key()
        id = message["sender"] # Lee la informacion
        encrypted_key = self.b64d(message["encrypted_key"])
        nonce = self.b64d(message["nonce"])
        encrypted_text = self.b64d(message["encrypted_text"])
        signature = self.b64d(message["signature"])
        data = f"{id}|{message["receiver"]}".encode("utf-8")

        if message["receiver"] != self.id_entity: # Si lo ha recibido quien no es
            raise ValueError("El mensaje va dirigido a otro usuario.")
        if not self.verify(data + encrypted_key + nonce + encrypted_text, signature, public_key):
            raise ValueError("Firma inválida.") # Si la firma no coincide, fuera

        session_key = self.decrypt_session_key(encrypted_key) # Desencripta AES
        try:
            text = AESGCM(session_key).decrypt(nonce, encrypted_text, data) # Desencripta AES
        except InvalidTag:
            raise ValueError("Mensaje modificado.")
        return json.loads(text)

    def event_creation(self, organizer, date, place):
        """
        Para que el cifrado híbrido tenga sentido, debe ser un mensaje con cierta
        longitud que mostrara la lentitud del cifrado asimétrico. Este método
        devuelve toda la información transferible por un usuario a un destinatario.
        """
        event = {
            "organizer": organizer,
            "date": date,
            "place": place,
            "title": "Reunión de equipo",
            "description": "Descripción detallada del evento, con el orden del día y los temas a tratar.",
            "category": "meeting",
            "priority": "high",
            "status": "scheduled",
            "start_time": "18:00",
            "end_time": "20:00",
            "duration_minutes": 120,
            "timezone": "Europe/Madrid",
            "capacity": 25,
            "dress_code": "casual",
            "contact": {
                "name": organizer,
                "email": f"{organizer.lower()}@example.com",
                "phone": "+34 600 000 000",
            },
            "location_details": {
                "name": place,
                "address": "Calle Ejemplo 1, Madrid",
                "floor": 2,
                "room": "B",
                "coordinates": {"lat": 40.4168, "lng": -3.7038},
                "accessibility": ["ramp", "elevator"],
            },
            "created_at": str(datetime.now()),
        }
        return event

    def form_message_creation(self, password, name, prefix, tel):
        """
        Para que el cifrado híbrido tenga sentido, debe ser un mensaje con cierta
        longitud que mostrara la lentitud del cifrado asimétrico. Este método
        devuelve toda la información transferible por un usuario a un destinatario.
        """
        event = {
            "password": password,
            "name": name,
            "prefix": prefix,
            "tel": tel,
            "description": "Descripción detallada del evento, con el orden del día y los temas a tratar.",
            "category": "meeting",
            "priority": "high",
            "status": "scheduled",
            "start_time": "18:00",
            "end_time": "20:00",
            "duration_minutes": 120
        }
        
        return event
    
    if __name__ == "__main__":
        pass