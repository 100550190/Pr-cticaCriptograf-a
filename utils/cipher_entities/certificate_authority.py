from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography import x509
from cryptography.x509.oid import NameOID
from pathlib import Path
import os, json, base64
import datetime

from utils.cipher_entities.cipher_entity import CipherEntity
from utils.cipher_entities.client import Client

class CA(CipherEntity):
    def __init__(self, authority = "global_ca", id_entity = "f3309cf6-04b0-4df0-9d6d-29fd016560a4"):
        super().__init__()
        self.authority = authority
        self.id = id_entity
        self.name = "CA"
        self.ca_set_up(self.name)

    def ca_set_up(self, name):
            if not Path.is_dir(self.private_path_certificate / "serial_numbers"): # Ya hay numeros seriales
                os.mkdir(self.private_path_certificate / "serial_numbers")
            if not Path.is_dir(self.private_path_certificate / "crl"):
                os.mkdir(self.private_path_certificate / "crl")
            

    def generate_certificate(self):
        now = datetime.datetime.now(datetime.timezone.utc)

        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Trusted CA"),])
        ca_cert = x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()
        ).serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365)
        ).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).add_extension(x509.KeyUsage(
        digital_signature=True,key_cert_sign=True,crl_sign=True,), critical= True).sign(ca_key, hashes.SHA256())

        private_pem = ca_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    ### cambiar password por una contraseña mucho más robusta
                    encryption_algorithm=serialization.BestAvailableEncryption(b"password"),)
        certificate_pem = ca_cert.public_bytes(
                    encoding=serialization.Encoding.PEM,)
        
        with open(self.private_path_certificate/"serial_numbers"/f"{self.id}.pem", "w") as f:
            f.write(str(ca_cert.serial_number))
        with open(self.private_path_keys/f"{self.id}.pem", "wb") as f:
            f.write(private_pem)
        with open(self.private_path_certificate/f"{self.id}.pem", "wb") as f:
            f.write(certificate_pem)

        return ca_key, ca_name, ca_cert

    def issue_certificate(self, csr: x509.CertificateSigningRequest, client: Client):
        if not csr.is_signature_valid:
            return False # ("CSR's sign is not valid.")
        csr_name = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not csr_name or csr_name[0].value != client.name:
            return # ("The common name doesn't match the CSR")
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = san.get_values_for_type(x509.DNSName)
        if client.name not in dns_names:
            return # ("Common name doesn't match any DNS SAN")
        now = datetime.datetime.now(datetime.timezone.utc)

        ca_key = self.load_ca_key()
        ca_cert = self.get_certificate(self.name, self.id)

        certificate = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(csr.public_key()
        ).serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365)
        ).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True
        ).add_extension(san, critical=False).add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True), critical= True
        ).sign(ca_key, hashes.SHA256())

        with open(self.private_path_certificate/"serial_numbers"/f"{client.name}.pem", "wb") as f:
            f.write(str(ca_cert.serial_number).encode())
        return certificate

    def update_crl(self, new_cert: x509.Certificate):
        ca_cert = self.get_certificate(self.name, self.id)
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject).last_update(now
        ).next_update(now + datetime.timedelta(days=7))
        crl_path = self.private_path_certificate/self.name/"crl.pem"
        if crl_path.exists():
            with open(self.private_path_certificate/self.name/"crl.pem", "rb") as f:
                old_crl = x509.load_pem_x509_crl(f.read())
        else:
            old_crl = None
        if old_crl:
            for revoked in old_crl:
                builder = builder.add_revoked_certificate(revoked)
        new_revoked = x509.RevokedCertificateBuilder().serial_number(new_cert.serial_number).revocation_date(now).build()
        builder = builder.add_revoked_certificate(new_revoked)

        ca_key = self.load_ca_key()
        new_crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
        with open(self.private_path_certificate/self.name/"crl.pem", "wb") as f:
            f.write(new_crl.public_bytes(encoding=serialization.Encoding.PEM))

    def load_ca_key(self):
        with open(self.private_path_keys / f"CA/{self.id}.pem", "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), b"password")
        return ca_key

    def verify_signature(self, cert: x509.Certificate, client: Client):
        cert = self.get_certificate(client.name, client.id)
        try:
            cert.public_key().verify(cert.signature,cert.tbs_certificate_bytes,
            padding.PKCS1v15(),cert.signature_hash_algorithm,)
            return True
        except:
            raise ValueError("La firma del certificado ha sido alterada o no corresponde al dueño del certificado.") 

    def verify_validity(self, certificate: x509.Certificate):
        now = datetime.datetime.now(datetime.timezone.utc)
        if certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
            return True
        return False

    def verify_identity(self, certificate: x509.Certificate, hostname: str):
        common_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not common_names:
            return False
        common_name = common_names[0].value.lower()
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = [name.lower() for name in san.get_values_for_type(x509.DNSName)]
        if common_name not in dns_names:
            return False
        for dns in dns_names:
            if hostname == dns:
                return True
        return False

    def verify_chain(self, certificate: x509.Certificate):
        ca_cert: x509.Certificate = self.load_ca_certificate()
        if certificate.issuer != ca_cert.subject:
            return False
        try:
            constraints = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not constraints.ca:
                return False
            usage = ca_cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if not usage.key_cert_sign:
                return False
        except:
            return False
        if not self.verify_signature(ca_cert):
            return False
        if not self.verify_validity(ca_cert):
            return False
        return True
    
    def verify_serial_number(self, certificate: x509.Certificate, client: Client):
        with open(self.private_path_certificate / "serial_numbers" / f"{client.id}.pem", "r") as f:
            issued_serial = int(f.read())
        serial = certificate.serial_number
        if serial == issued_serial:
            return True
        return False

    def verify_revoked(self, certificate: x509.Certificate):
        with open(self.private_path_certificate/self.name/"crl.pem", "rb") as f:
            crl = x509.load_pem_x509_crl(f.read())
        ca_cert = self.get_certificate(self.name, self.id)
        if not crl.is_signature_valid(ca_cert.public_key()):
            return False
        if crl.next_update_utc < datetime.datetime.now(datetime.timezone.utc):
            return False
        if not crl.get_revoked_certificate_by_serial_number(certificate.serial_number):
            return False
        return True

    def validate_certificate(self, certificate: x509.Certificate, client: Client):
        # 1. FIRMA
        # 2  ID CERT
        # 3. VALIDEZ
        # 4. REVOCADO
        # 5. CN = SAN
        # 6. CADENA DE CERTIFICADO
        try:
            self.verify_signature(certificate)
        except:
            print("La firma del certificado ha sido alterada o no corresponde al dueño del certificado.")
        if not self.verify_serial_number(certificate, client):
            print("El número de serie del certificado no corresponde con el número de serie almacenado.")
        if not self.verify_validity(certificate):
            print("El certificado está caducado o no ha entrado en vigor.")
        
        self.verify_revoked(certificate)
        self.verify_identity(certificate, client.name)
        self.verify_chain(certificate)
        return True



if __name__ == "__main__":
    pass