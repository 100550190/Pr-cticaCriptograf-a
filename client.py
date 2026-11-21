from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
private_path = BASE_DIR / "clients_pr_keys"
public_path = BASE_DIR / "clients_pu_keys"
database_path = BASE_DIR / "users.db"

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
