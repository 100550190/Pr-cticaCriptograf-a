from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from pathlib import Path

import uuid

######### WIP
class Client: 
    def __init__(self, id):
        self.id = id

    def __generate_keys(self):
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

    def begin_communication(self):
        user_path = Path("key_storage") / str(self.id)

        if not user_path.exists():
            self.__generate_keys()

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(b"password"),
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        with open("keys.pem", "wb") as f:
            f.write(private_pem)
            f.write(public_pem)
    
    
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
    c1 = Client("95669a1e-5077-48c6-adce-51055c32fbe5")
    c1.simulate_event_creation()
    c1.begin_communication()