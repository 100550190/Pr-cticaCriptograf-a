from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from pathlib import Path
import os, json, base64

from utils.cipher_entities.cipher_entity import CipherEntity


# 1. FIRMA
# 2  ID CERT
# 3. VALIDEZ
# 4. REVOCADO
# 5. CN = SAN
# 6. CADENA DE CERTIFICADO

class CA(CipherEntity):
    def __init__(self, authority = "global_ca"):
        self.authority = authority

    def generate_certificate(self):
        pass
    
if __name__ == "__main__":
    pass