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


# 1. FIRMA
# 2  ID CERT
# 3. VALIDEZ
# 4. REVOCADO
# 5. CN = SAN
# 6. CADENA DE CERTIFICADO

class CA(CipherEntity):
    def __init__(self, authority = "global_ca", id_entity = "f3309cf6-04b0-4df0-9d6d-29fd016560a4"):
        super().__init__
        self.authority = authority
        self.id = id_entity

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
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,)

        with open(f"{self.private_path}/{"CA"}/{self.id}.pem", "wb") as f:
            f.write(private_pem)
        with open(f"{self.public_path}/{"certificates"}/{"CA"}/{self.id}.pem", "wb") as f:
            f.write(certificate_pem)

        return ca_key, ca_name, ca_cert

    def issue_certificate(self, csr: x509.CertificateSigningRequest, common_name: str):
        if not csr.is_signature_valid:
            return False # ("CSR's sign is not valid.")
        csr_name = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not csr_name or csr_name[0].value != common_name:
            return # ("The common name doesn't match the CSR")
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = san.get_values_for_type(x509.DNSName)
        if common_name not in dns_names:
            return # ("Common name doesn't match any DNS SAN")
        now = datetime.datetime.now(datetime.timezone.utc)

        ca_key = self.load_ca_key()
        ca_cert = self.load_ca_certificate()

        certificate = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject).public_key(csr.public_key()
        ).serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365)
        ).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True
        ).add_extension(san, critical=False).add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True), critical= True
        ).sign(ca_key, hashes.SHA256())

        return certificate

    def load_ca_certificate(self):
        with open(self.public_path / f"{"certificates"}/{"CA"}/{self.id}.pem", "rb") as f:
            certificate = serialization.load_pem_public_key(f.read())
        return certificate

    def load_ca_key(self):
        with open(self.private_path / f"{"CA"}/{self.id}.pem", "rb") as f:
            ca_key = serialization.load_der_private_key(f.read(), b"password")
        return ca_key

    def verify_signature(self, cert: x509.Certificate):
        ca_cert = self.load_ca_certificate()
        try:
            ca_cert.public_key().verify(cert.signature,cert.tbs_certificate_bytes,
            padding.PKCS1v15(),cert.signature_hash_algorithm,)
            return True
        except:
            return False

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
        ca_cert = self.load_ca_certificate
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


if __name__ == "__main__":
    pass