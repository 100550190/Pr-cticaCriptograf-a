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
        self.id_client = id_client

    def generate_keys(self) -> None:
        """
        Función invocada cuando un usuario se registra en la aplicación.
        Genera una clave pública y privada robusta que utilizará en el intercambio
        de información mediante cifrado asimétrico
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

        with open(f"{public_path}/{self.id_client}.pem", "wb") as f:
            f.write(public_pem)
        with open(f"{private_path}/{self.id_client}.pem", "wb") as f:
            f.write(private_pem)

    def get_receiver_key(self,public_info):
        """
        Busca en el canal público la clave pública del destinatario
        """
        with open(public_path / f"{public_info}.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
        return public_key

    def get_own_key(self):
        """
        El cliente carga su propia clave privada
        """
        with open(private_path / f"{self.id_client}.pem", "rb") as f:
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

    def encrypt_session_key(self, session_key, reciever_id):
        """
        Método secundario de "crear" eventos, dado que la estructura es la misma,
        pero el mensaje o evento a cifrar en este caso es la clave de sesión
        que deben intercambiar los interlocutores.
        """
        reciever_public_key = self.get_receiver_key(reciever_id)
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

    def sign_data(self, data): # Firma con la clave privada
        """
        Firmar un dato utilizando la clave privada.
        """
        client_private_k = self.get_own_key()
        secure_padding = padding.PSS(padding.MGF1(hashes.SHA256()),padding.PSS.MAX_LENGTH)
        hashed = hashes.SHA256()

        signed = client_private_k.sign(data,secure_padding,hashed)

        return signed

    def verify(self, id, data, signature):
        try: # Verifica con la clave publica, excepcion si falla
            self.get_receiver_key(id).verify(signature, data,
            padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH),
            hashes.SHA256())
            return True
        except InvalidSignature:
            return False

    def encrypt_message(self, 
                        session_key, 
                        encrypted_session_key, 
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
        associated_data = f"{self.id_client}|{id_receiver}".encode("utf-8") # Identificacion de quien y a quien
        encrypted_text = AESGCM(session_key).encrypt(nonce, json.dumps(event).encode("utf-8"), associated_data)

        return associated_data,encrypted_session_key,nonce,encrypted_text
        

    def get_final_message(self,id_receiver, encrypted_session_key,nonce, encrypted_text, signature):
        return { # Preparar la informacion para el receptor
                    "sender": self.id_client,
                    "receiver": id_receiver,
                    "encrypted_key": b64e(encrypted_session_key),
                    "nonce": b64e(nonce),
                    "encrypted_text": b64e(encrypted_text),
                    "signature": b64e(signature)
                }
    def decrypt_message(self, message):

        id = message["sender"] # Lee la informacion
        encrypted_key = b64d(message["encrypted_key"])
        nonce = b64d(message["nonce"])
        encrypted_text = b64d(message["encrypted_text"])
        signature = b64d(message["signature"])
        data = f"{id}|{message["receiver"]}".encode("utf-8")

        if message["receiver"] != self.id_client: # Si lo ha recibido quien no es
            raise ValueError("El mensaje va dirigido a otro usuario.")
        if not self.verify(id, data + encrypted_key + nonce + encrypted_text, signature):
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

if __name__ == "__main__":
    pass