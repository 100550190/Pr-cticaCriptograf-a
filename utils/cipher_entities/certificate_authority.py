from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography import x509
from cryptography.x509.oid import NameOID
from pathlib import Path
import os, json, base64
import datetime

from utils.cipher_entities.cipher_entity import CipherEntity, BLUE, RESET, RED, GREEN
from utils.cipher_entities.client import Client

class CertificateAuthority(CipherEntity):
    def __init__(self, authority = "global_ca", id_entity = "f3309cf6-04b0-4df0-9d6d-29fd264560a4"):
        super().__init__(id_entity, "CA")
        self.authority = authority
        self.set_up(self.id_entity)
        self.ca_set_up()

    def ca_set_up(self):
        """
        Configura inicialmente la Autoridad de Certificación
        """
        print(f"{BLUE}La Autoridad de Certificación se está configurando{RESET}", end=" ")
        input("...")
        (self.private_path_certificate / "serial_numbers").mkdir(parents=True, exist_ok=True)
        (self.private_path_certificate / "crl").mkdir(parents=True, exist_ok=True)
        if not self.get_certificate(self.id_entity) or not self.cer_verify_validity(self.get_certificate(self.id_entity)):
            print(f"{GREEN}La Autoridad de Certificación ha creado un certificado autofirmado{RESET}")
            self.generate_certificate()
        else:
            try: # Si tiene certificado válido, comprueba que no esté revocado para poder seguir usándolo
                self.cer_verify_revoked(self.get_certificate(self.id_entity), self)
                print(f"{RED}### [La entidad {self.name} ya tiene un certificado válido] ###{RESET}")
            except:
                self.generate_certificate()
                print(f"{GREEN}### [La Autoridad de Certificación ha creado un certificado autofirmado] ###{RESET}")

    def generate_certificate(self):
        """
        Genera el certificado propio y autofirmado de la CA
        """
        now = datetime.datetime.now(datetime.timezone.utc)

        ca_key = self.get_own_key() # Se carga la clave privada de la CA
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Trusted CA"),]) # Además de un objeto nombre de X509 para la CA

        ca_cert = x509.CertificateBuilder(
        ).subject_name(ca_name).issuer_name(ca_name # Es autofirmado, por lo que tanto el emisor como el dueño son la CA
        ).public_key(ca_key.public_key() # Genera (y guarda) la llave pública correspondiente a la CA
        ).serial_number(x509.random_serial_number() # Genera un número de serie aleatorio para el certificado
        ).not_valid_before(now # Especifica una fecha de inicio de validez y no entra en vigor hasta entonces (como es ahora, estará en vigor)
        ).not_valid_after(now + datetime.timedelta(days=365) # Especifica una fecha de fin de validez (caducidad)
        ).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True # Especifica que el certificado puede emitir otros certificados
        # Esta extensión especifica que este certificado puede firmar llaves y listas CRL, y todo lo demás no
        ).add_extension(x509.KeyUsage(
            digital_signature=True, # Si la clave puede firmar datos
            content_commitment=False, # Si la firma es un compromiso legal (innegable)
            key_encipherment=False, # Si la clave pública puede cifrar otras claves
            data_encipherment=False, # Si la clave pública puede cifrar datos directamente
            key_agreement=False, # Si la clave sirve para acordar una clave compartida
            key_cert_sign=True, # Si la clave sirve para firmar otros certificados
            crl_sign=True, # Si la clave sirve para firmar CRLs
            encipher_only=False, # Si la clave solo se puede usar para cifrar
            decipher_only=False,), critical= True # Si la clave solo se puede usar para descifrar
        ).sign(ca_key, hashes.SHA256()) # Y por último lo firma con un hash y la llave privada

        # Utilización de una passphrase para que la contraseña usada no esté expuesta
        passphrase = self.ask_passphrase()
        private_pem = ca_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.BestAvailableEncryption(passphrase),)
        certificate_pem = ca_cert.public_bytes(
                    encoding=serialization.Encoding.PEM,)
        
        with open(self.private_path_certificate/"serial_numbers"/f"{self.id_entity}.pem", "w") as f:
            f.write(str(ca_cert.serial_number))
        with open(self.private_path_keys/f"{self.id_entity}.pem", "wb") as f:
            f.write(private_pem)
        with open(self.private_path_certificate/f"{self.id_entity}.pem", "wb") as f:
            f.write(certificate_pem)

        return ca_key, ca_name, ca_cert

    def issue_certificate(self, csr: x509.CertificateSigningRequest, client: Client):
        """
        Emite un certificado a un cliente usando una CSR
        """
        print(f"{BLUE}La Autoridad de Certificación está validando si emitir un certificado para la CSR de {client.name}", end=": ")
        input("...")
        if not csr.is_signature_valid: # Si la firma de la petición es válida
            print(f"{RED}La firma de la CSR no es válida y la Autoridad de Certificación la ha rechazado{RESET}")
            return False 
        csr_name = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME) # Se extrae el nombre del CSR
        if not csr_name or csr_name[0].value != client.name: # Si no contiene nombre o si no es igual al del cliente
            print(f"{RED}El nombre común asociado a la CSR no corresponde con el nombre del cliente{RESET}")
            return False
        
        # Se extrae el SAN del CSR por si uno de los nombres alternativos coincide con el del cliente
        # El SAN es un objeto que permite asociar una o más identidades al mismo certificado
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        if f"urn:uuid:{client.id_entity}" not in uris: # Se compara el ID almacenado en el certificado con el ID del cliente
            print(f"{RED}El UUID asociado al SAN de la CSR no corresponde con el UUID del cliente{RESET}")
            return False
        
        now = datetime.datetime.now(datetime.timezone.utc)
        # Para crear y firmar el certificado, necesitamos la fecha actual, la llave privada de la CA y el certificado autofirmado de la CA
        ca_key = self.get_own_key()
        ca_cert = self.get_certificate(self.id_entity)

        certificate = x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_cert.subject # El emisor es el nombre de la CA
        ).public_key(csr.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365)
        ).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True # Con ca = False, no puede emitir certificados (no es de CA)
        ).add_extension(san, critical=False # Se añaden sus posibles nombres con la extensión SAN
        ).add_extension(x509.KeyUsage(
            digital_signature=True, # Firmar datos
            content_commitment=False,
            key_encipherment=True, # Cifrar otras claves
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False, 
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,), critical= True
         # Solo le autoriza verificar firmas digitales y cifrar llaves
        ).sign(ca_key, hashes.SHA256()) # Se firma con la clave privada de la certificado

        with open(self.private_path_certificate/"serial_numbers"/f"{client.id_entity}.pem", "wb") as f:
            f.write(str(certificate.serial_number).encode()) # Se guarda el número de serie del certificado
        with open(client.private_path_certificate/f"{client.id_entity}.pem", "wb") as f:
            f.write(certificate.public_bytes(encoding=serialization.Encoding.PEM))
        print(f"{GREEN}### [CERTIFICADO EMITIDO PARA {client.name.upper()}] ###{RESET}")
        return certificate

    def update_crl(self, cert: x509.Certificate):
        """
        Añade un número de serie correspondiente a un certificado revocado a la CRL
        """
        # La CRL (Ceritificate Revocation List) es una lista de números de serie correspondiente a certificados revocados
        # Se implementa directamente como una clase de X509

        print(f"{BLUE}La Autoridad de Certificado está accediendo a la CRL para añadir un certificado revocado")

        ca_cert = self.get_certificate(self.id_entity) # Se necesita el certificado CA y el instante de tiempo actual
        now = datetime.datetime.now(datetime.timezone.utc)

        builder = x509.CertificateRevocationListBuilder( # Se crea el constructor de la CRL por adelantado
        ).issuer_name(ca_cert.subject # El nombre del emisor es el nombre de la CA
        ).last_update(now # La última actualiazción de la CRL
        ).next_update(now + datetime.timedelta(days=7)) # La próxima actualización de la CRL, tras la cual deja de ser válida
        # Es necesario el constructor de antemano porque se debe crear una nueva CRL cada vez que se actualice,
        # ya que la CRL no se puede modificar directamennte

        crl_path = self.private_path_certificate/"crl"/"crl.pem" 
        if crl_path.exists(): # Hay que comprobar si existe un CRL actualmente
            with open(self.private_path_certificate/"crl"/"crl.pem", "rb") as f:
                old_crl = x509.load_pem_x509_crl(f.read()) # Si existe, se carga
        else:
            old_crl = None # Si no existe se define a None para crearlo más adelante

        if old_crl: # Si existe hay que añadir cada uno de sus certificados al nuevo constructor
            for revoked in old_crl:
                builder = builder.add_revoked_certificate(revoked) # Método para añadir los certificados
        # Se construye un nuevo objeto de certificado revocado con el número de serie del certificado
        new_revoked = x509.RevokedCertificateBuilder().serial_number(cert.serial_number).revocation_date(now).build()
        builder = builder.add_revoked_certificate(new_revoked) # Y se añade al constructor

        ca_key = self.get_own_key()

        # Se crea el nuevo CRL firmando con la llave privada de la CA
        new_crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
        with open(self.private_path_certificate/"crl"/"crl.pem", "wb") as f: # Y se guarda
            f.write(new_crl.public_bytes(encoding=serialization.Encoding.PEM))

        print(f"{GREEN}El certificado de {cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} ha sido revocado{RESET}")

if __name__ == "__main__":
    pass