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

from utils.cipher_entities.cipher_entity import CipherEntity, BLUE, GREEN, RESET, RED

class Client(CipherEntity): 
    def __init__(self, name, id_client):
        super().__init__(id_entity=id_client, name=name)
        self.set_up(id_client)
        self.prev_sessions = set()

    def encrypt_session_key(self, session_key, reciever_public_key):
        """
        Cifrado de la clave de sesión mediante RSA.
        """
        print(f"{BLUE}{self.name} está encriptando la clave sesión mediante RSA-OAEP, con la clave pública "
               f"del destinatario y utilizando padding MFG1 y función hash SHA-256{RESET}", end=": ")
        encrypted_key = reciever_public_key.encrypt( # Encripta la llave AES
            session_key, padding.OAEP(padding.MGF1(hashes.SHA256()),
            hashes.SHA256(), None))
        input("...")
        print(f"{GREEN}### [La clave de sesión ha sido encriptada con éxito] ###{RESET}")
        return encrypted_key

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

        print(f"{BLUE}{self.name} está encriptando el mensaje mediante AES-GCM, \ncon un nonce aleatorio y datos adicionales (AAD){RESET}", end=": ")

        nonce = os.urandom(12)
        session_id = os.urandom(12) 
        self.prev_sessions.add(session_id)
        associated_data = f"{self.id_entity}|{id_receiver}|{self.b64e(session_id)}".encode("utf-8") # Identificacion de quien y a quien
        encrypted_text = AESGCM(session_key).encrypt(nonce, json.dumps(event).encode("utf-8"), associated_data)

        input("...")
        print(f"{GREEN}### [{self.name} ha encriptado el mensaje correctamente] ###{RESET}")

        return associated_data,nonce,encrypted_text,session_id
    
    def decrypt_session_key(self, encrypted_key):
        """
        Descifrado de la clave encriptada en el mensaje inicial que establece
        el canal seguro.
        """

        print(f"{BLUE}{self.name} está desencriptando la clave de sesión con su clave privada{RESET}")

        pr_key = self.get_own_key()
        padd = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None)    

        session_key = pr_key.decrypt(encrypted_key, padd)

        print(f"{GREEN}{self.name} ha desencriptado la clave de sesión correctamente.{RESET}")

        return session_key

    def get_final_message(self,id_receiver,session_id, encrypted_session_key,nonce, encrypted_text, signature):
        return { # Preparar la informacion para el receptor
                    "sender": self.id_entity,
                    "receiver": id_receiver,
                    "session_id": self.b64e(session_id),
                    "encrypted_key": self.b64e(encrypted_session_key),
                    "nonce": self.b64e(nonce),
                    "encrypted_text": self.b64e(encrypted_text),
                    "signature": self.b64e(signature)
                }
    def decrypt_message(self, message):
        """
        Descifra el mensaje y verifica la firma. Descompone el JSON
        en cada uno de sus campos, comprueba el ID esperado, la firma,
        utiliza la clave pública para descifrar. Devuelve el mensaje
        descifrado y la clave de sesión
        """

        print(f"{BLUE}{self.name} está desencriptando el mensaje con la clave de sesión AES-GCM{RESET}")

        if self.b64d(message["session_id"]) in self.prev_sessions:
            print(f"{RED}El mensaje había sido recibido previamente{RESET}")
            raise ValueError(f"{RED}### [Ataque de replicación] ###{RESET}")

        cert = self.read_certificate_bytes(message["certificate"])
        public_key = cert.public_key()
        id = message["sender"] # Lee la informacion
        encrypted_key = self.b64d(message["encrypted_key"])
        nonce = self.b64d(message["nonce"])
        encrypted_text = self.b64d(message["encrypted_text"])
        signature = self.b64d(message["signature"])
        data = f"{id}|{message["receiver"]}|{message["session_id"]}".encode("utf-8")

        if message["receiver"] != self.id_entity: # Si lo ha recibido quien no es
            raise ValueError(f"{RED}El mensaje va dirigido a otro usuario.{RESET}")
        if not self.verify(data + encrypted_key + nonce + encrypted_text, signature, public_key):
            raise ValueError(f"{RED}### [Firma inválida] ###{RESET}") # Si la firma no coincide, fuera

        try:
            session_key = self.decrypt_session_key(encrypted_key) # Desencripta AES
            text = AESGCM(session_key).decrypt(nonce, encrypted_text, data) # Desencripta AES
        except InvalidTag:
            print(f"{RED}El mensaje ha sido modificado y su firma no coincide.{RESET}")
            raise ValueError(f"{RED}### [ERROR EN AES-GCM: TAG DE AUTENTICACIÓN INVÁLIDO] ###{RESET}")
        except ValueError:
            print(f"{RED}Clave pública inválida (el cifrado con la privada no funcionó).{RESET}")
            raise ValueError(f"{RED}### [ERROR EN RSA] ###{RESET}")

        print(f"{GREEN}El mensaje ha sido desencriptado correctamente{RESET}")


        # Si todas las comprobaciones han funcionado, el ID de sesión es correcto y se puede conservar
        self.prev_sessions.add(self.b64d(message["session_id"]))

        return session_key,json.loads(text)

    def decrypt_session_message(self, s_message, public_key, session_key, session_id):
        # s_message = {
        #     "signature": signature_b,
        #     "nonce": nonce,
        #     "associated_data": associated_data,
        #     "message": benito_encrypted,
        #   }
        if self.b64e(session_id) in self.prev_sessions:
            raise ValueError("Ataque de replicación")
        
        associated_data = self.b64d(s_message["associated_data"])
        signature_b = self.b64d(s_message["signature"])
        nonce = self.b64d(s_message["nonce"])
        msg = self.b64d(s_message["message"])

        
        if not self.verify(associated_data + nonce + msg, signature_b, public_key):
            raise ValueError("Firma inválida.") # Si la firma no coincide, fuera

        try:
            text = AESGCM(session_key).decrypt(nonce, msg, associated_data) # Desencripta AES
        except InvalidTag:
            raise ValueError(f"{RED}### [ERROR EN AES-GCM: TAG DE AUTENTICACIÓN INVÁLIDO] ###{RESET}")

        self.prev_sessions.add(self.b64e(session_id))
        return session_key,json.loads(text)
        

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