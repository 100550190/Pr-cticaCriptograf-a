import base64
import json
import os
import uuid

from getpass import getpass
from pathlib import Path
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography import x509

BASE_DIR = Path(__file__).resolve().parent.parent.parent

RED = "\033[31m"
GREEN = "\033[32m"
YELL = "\033[33m"
BLUE = "\033[34m"
BOLD = "\033[1m"
RESET = "\033[0m"

class CipherEntity:
    """
    Clase padre para las distintas posibles entidades: cliente, servidor y entidad
    certificadora. Alivia la carga en cada una de estas clases por la cantidad de métodos
    que teóricamente podrían repetirse.
    """
    def __init__(self, id_entity, name):
        self.id_entity = id_entity
        self.name = name 
        self._private_key = None # CLAVE PRIVADA A LA QUE SE HA ACCEDIDO EN ALGÚN PUNTO DE LA SESIÓN, PARA EVITAR TENER QUE PONER LA CONTRASEÑA DEMASIADAS VECES
        self.private_path_keys = BASE_DIR / "private_channel" / self.name / "private_keys"
        self.private_path_certificate = BASE_DIR / "private_channel" / self.name / "certificates"
        self.private_path_app = BASE_DIR / "private_channel" / self.name / "SafeTogether"
        self.public_path_keys = BASE_DIR / "public_channel" / "public_keys"
    
    # MÉTODOS GENERALES
    def b64e(self,data):
        """Permite pasar de bytes a texto"""
        return base64.b64encode(data).decode() # Encode pasa el objeto a bytes y decode a str
    
    def b64d(self, data): 
        """Permite pasar de texto a bytes"""
        return base64.b64decode(data) # Decode pasa el objeto a bytes

    def set_up(self, id_entity):
        """
        Para la primera instanciación de una entidad. Ayuda
        a crear sus directorios que luego van a representar sus canales privados
        y la información en el canal público
        """
        self.private_path_keys.mkdir(parents=True, exist_ok=True) # Comprobar que todos los directorios existen
        self.private_path_certificate.mkdir(parents=True, exist_ok=True)
        self.private_path_app.mkdir(parents=True, exist_ok=True)
        self.public_path_keys.mkdir(parents=True, exist_ok=True)

        pending_events = self.private_path_app / "Pending"
        pending_events.mkdir(parents=True, exist_ok=True)

        if not (self.private_path_keys / f"{id_entity}.pem").exists():
            self.generate_keys(id_entity)

    def ask_passphrase(self) -> bytes:
        """Pide la contraseña de la clave privada hasta que no esté vacía"""
        if self._private_key:
            return self._private_key
        while True:
            passphrase = getpass(f"{BLUE}### [CONSULTA CONTRASEÑA EN SISTEMA OPERATIVO DE {self.name.upper()}] ###{RESET} ... ")
            if passphrase:
                self._private_key = passphrase.encode()
                return passphrase.encode()
            print(f"{RED}### [La contraseña no puede estar vacía] ###{RESET}")

    def generate_keys(self, id_entity) -> None:
        """
        Simula la creación de claves públicas y privadas. No lo hace la aplicación,
        es cada usuario o entidad la que la crea desde su sistema operativo.
        """
        passphrase = self.ask_passphrase()

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            ### cambiar password por una contraseña mucho más robusta
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        with open(self.public_path_keys/f"{id_entity}.pem", "wb") as f:
            f.write(public_pem)
        with open(self.private_path_keys / f"{id_entity}.pem", "wb") as f:
            f.write(private_pem)
        input("...")
        print(f"{GREEN}El par de claves RSA para {self.name} se ha generado correctamente{RESET}")

        return id_entity

    # OBTENCIÓN DE INFORMACIÓN

    def get_public_key(self):
        """
        Busca en el canal público la propia clave pública
        """

        with open(self.public_path_keys / f"{self.id_entity}.pem", "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
        return public_key

    def get_certificate(self, id_entity):
        """
        Busca en el canal privado el certificado de una entidad
        """
        try:
            with open(self.private_path_certificate / f"{id_entity}.pem", "rb") as f:
                certificate = x509.load_pem_x509_certificate(f.read())
            return certificate
        except:
            print(f"{RED}### [La entidad {self.name} no tiene un certificado] ###{RESET}")
            return None

    def get_certificate_bytes(self, id_entity):
        """
        Devuelve el certificado serializado a PEM como bytes para poder transportarlo en un JSON
        """
        cert = self.get_certificate(id_entity)
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        return cert_pem

    def read_certificate_bytes(self, cert_str):
        """
        Lee un certificado serializado a PEM como bytes para poder trabajar con él de nuevo
        """
        cert_pem = cert_str.encode("utf-8") # Sale del JSON como STR
        cert = x509.load_pem_x509_certificate(cert_pem)
        return cert

    def get_own_key(self):
        """
        La entidad carga su propia clave privada
        """
        passphrase = self.ask_passphrase()
        try:
            with open(self.private_path_keys / f"{self.id_entity}.pem", "rb") as f:
                private_key = serialization.load_pem_private_key(f.read(), passphrase)
            return private_key
        except Exception as e:
            raise ValueError(f"{RED}### [CONTRASEÑA DE ACCESO INCORRECTA] ###{RESET}")
    def session_key(self):
        """
        Una clave robusta de 256 bits que emplea el algoritmo
        AES con GCM como modo de operación.

        IMPORTANTE: justificar por qué hemos escogido esto, es seguro??
        es aleatorio??

        """
        print(f"{BLUE}{self.name} está generando una clave de sesión para AES-GCM{RESET}", end=": ")
        input("...")
        print(f"{GREEN}### [Clave de sesión de AES-GCM generada correctamente] ### {RESET}")
        return AESGCM.generate_key(256) # Clave de Algoritmo AES
        

    # MÉTODOS DE FIRMA: FIRMAR Y VERIFICAR

    def sign_data(self, data):
        """
        Firmar un dato utilizando la clave privada.
        """
        print(f"{BLUE}{self.name} está firmando un mensaje usando su clave privada, \nel esquema de padding RSA-PSS y la función de hash SHA-256{RESET}", end=": ")
        client_private_k = self.get_own_key()

        secure_padding = padding.PSS(padding.MGF1(hashes.SHA256()),padding.PSS.MAX_LENGTH)
        hashed = hashes.SHA256()

        signed = client_private_k.sign(data,secure_padding,hashed)
        input("...")
        print(f"{GREEN}### [ÉXITO] ###{RESET}")
        return signed

    def verify(self, data, signature, public_key) -> bool:
        """
        Verifica con la clave pública, devuelve falso si falla al 
        captar una excepción
        """
        print(f"{BLUE}{self.name} está verificando la firma usando la clave pública del emisor del mensaje{RESET}", end=": ")
        try: # Verifica con la clave publica, excepcion si falla
            padd = padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH)
            public_key.verify(signature, data,padd, hashes.SHA256())
            input("...")
            print(f"{GREEN}### [La firma del mensaje es válida] ###{RESET}")
            return True
        except InvalidSignature:
            return False

    def cer_verify_signature(self, cert: x509.Certificate, ca):
            """
            Verifica que la firma del certificado sea válida con la clave pública de la CA
            """

            print(f"{BLUE}{self.name} está verificando la firma del certificado de {cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value}{RESET}", end=": ")
            input("...")
            ca_cert = ca.get_certificate(ca.id_entity) # Se carga el certificado de la CA
    
            try:
                # Usando la clave pública del certificado de la CA, se veritica la firma del certificado
                ca_cert.public_key().verify(cert.signature,
                cert.tbs_certificate_bytes, # "tbs_certificate_bytes" son todos los datos del certificado firmados
                padding.PKCS1v15(),cert.signature_hash_algorithm,) # Padding y algoritmo de hash usados en la firma
                # print(f"-- La firma del certificado de {cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} es válida --")
                return True
            except InvalidSignature:
                raise ValueError(f"{RED}\033[K ### [La firma del certificado de {cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} "
                                 f"ha sido alterada o no corresponde su dueño] ### {RESET}") 
    
    def cer_verify_validity(self, certificate: x509.Certificate):
        """
        Verifica que si certificado ha caducado, si aún no ha entrado en vigor o si es válido
        """
        if self.name != "CA":
            print(f"{BLUE}{self.name} está verificando la validez del certificado de {certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value}{RESET}", end=": ")
            input("...")
        now = datetime.now(timezone.utc) # Se compara con el instante actual
        if certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
            return True
        return False

    def cer_verify_identity(self, certificate: x509.Certificate, id_entity: str):
        """
        Verifica que la identidad del host coincide con la del dueño del certificado
        """

        print(f"{BLUE}{self.name} está verificando el nombre del certificado de " 
              f"{certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value}{RESET}", end=": ")

        try: # Usamos try - except por si acaso el certificado se creó sin SAN
            # Este método es para obtener el SAN
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value

            # Obtenemos las uuids guardadas en el SAN
            uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        

            if f"urn:uuid:{id_entity}" in uris: # Comprobamos si la id de la entidad coincide
                return True
            return False
        except x509.ExtensionNotFound:
            print(f"{RED}El certificado de {certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} no tiene SAN{RESET}")
            return False

    def cer_verify_chain(self, certificate: x509.Certificate, c_a):
        """
        Verifica que el certificado ha sido emitodo por la Autoridad de Certificado con un certificado válido
        """

        print(f"{BLUE}{self.name} está verificando la cadena de certificado del certificado de " 
              f"{certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value}{RESET}", end=": ")

        ca_cert: x509.Certificate = c_a.get_certificate(c_a.id_entity)
        if certificate.issuer != ca_cert.subject: # Si el emisor del certificado no es la CA, no es válido
            print(f"El certificado de {certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} "
                  f"no mitido por la CA")
            return False
        try:
            # Extrae la extensión BasicConstraints, que contiene la información sobre si un certificado pertenece o no a una CA
            constraints = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value

            # Extrae la extensión KeyUsage, que contiene la información sobre qué acciones tiene permitido hacer un certificado.
            usage = ca_cert.extensions.get_extension_for_class(x509.KeyUsage).value

            # Si el certificado no pertence a una CA o no tiene permitido firmar otros certificados
            if not constraints.ca or not usage.key_cert_sign:
                print(f"El certificado no está firmado por una CA que tenga permiso para firmar otros certificados") 
                return False
        except x509.ExtensionNotFound:
            print(f"El certificado de la CA no es realmente un certificado de la CA")
            return False

        # Si el certificado de la CA está caducado, no aceptamos certificados firmados por él
        if not c_a.cer_verify_validity(ca_cert):
            print(f"El certificado de la CA está caducado")
            return False
        return True
    
    def cer_verify_serial_number(self, certificate: x509.Certificate, ca, sender_id: str):
        """
        Verifica que el número de serie del certificado corresponde con el número de serie del certificado activo del cliente
        """
        print(f"{BLUE}{self.name} está verificando el número de serie del certificado de "
              f"{certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} mediante la CA{RESET}", end=": ")
        with open(ca.private_path_certificate / "serial_numbers" / f"{sender_id}.pem", "r") as f:
            issued_serial = int(f.read())
        
        serial = certificate.serial_number # Compara directamente el número serial guardado con el número del certificado
        if serial == issued_serial:
            return True
        print(f"El número de serie del certificado de {certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} no está "
              f" registrado por la CA")
        return False

    def cer_verify_revoked(self, certificate: x509.Certificate, ca):
        """
        Verifica si un certificado ha sido revocado por la CA
        """
        print(f"{BLUE}{self.name} está verificando que el certificado de {certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} "
              f"no esté revocado acudiendo a la CRL de la Autoridad de Certificado{RESET}", end=": ")
        input("...")
        try: # Por si acaso no existe el CRL aún, se hace try except
            with open(ca.private_path_certificate/"crl"/"crl.pem", "rb") as f:
                crl = x509.load_pem_x509_crl(f.read()) # CRL es un objeto de la libería x509 que guarda números de serie revocados

                ca_cert = ca.get_certificate(ca.id_entity)
            
                if not crl.is_signature_valid(ca_cert.public_key()): # Si la firma de la CRL no corresponde a la public key del CA, es falso
                    raise InvalidSignature(f"{RED}La firma de la CRL no es válida{RESET}")
                # Si la CRL ha expirado, no se debe usar para comprobar
                if crl.next_update_utc < datetime.now(timezone.utc) or datetime.now(timezone.utc)< crl.last_update_utc:
                    raise ValueError(f"{RED}La CRL está caducada o aún no ha entrado en vigor{RESET}")
                
                if crl.get_revoked_certificate_by_serial_number(certificate.serial_number): # Este método comprueba directamente el SN del certificado con CRL
                    raise ValueError(f"{RED}El certificado de {certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value} está revocado{RESET}")
                return True
        except FileNotFoundError:
            return True

    def validate_certificate(self, certificate: x509.Certificate, ca, sender_id: str):
        """
        Verifica que un certificado sea válido recurriendo a las funciones de verificación auxiliares
        """
        print(f"{BLUE}{self.name} está validando el certificado de {certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value}{RESET}...")
        print(f"{BLUE}\n### [COMIENZA CADENA DE VERIFICACIONES DE CERTIFICADO] ###{RESET}")
        input("...")
        self.cer_verify_signature(certificate, ca) # FIRMA
        input("...")
        print(f"\033[K{GREEN}### [ÉXITO] ###{RESET}")
        if not self.cer_verify_serial_number(certificate, ca, sender_id): # ID CERT
            print(f"{RED}### [El número de serie del certificado no corresponde con el número de serie almacenado] ###{RESET}")
            return False
        else:
            input("...")
            print(f"\033[K{GREEN}### [ÉXITO] ###{RESET}")

        if not self.cer_verify_validity(certificate): # VALIDEZ
            print(f"{RED}El certificado está caducado o no ha entrado en vigor.{RESET}")
            return False
        else:
            print(f"\033[K{GREEN}### [ÉXITO] ###{RESET}")

        self.cer_verify_revoked(certificate, ca) # REVOCADO

        print(f"\033[K{GREEN}### [ÉXITO] ###{RESET}")

        if not self.cer_verify_identity(certificate, sender_id): # SAN
            print(f"\n{RED}### [El ID del emisor no coincide con el SAN del certificado] ###{RESET}")
            return False
        else:
            input("...")
            print(f"\033[K{GREEN}### [ÉXITO] ###{RESET}")

        if not self.cer_verify_chain(certificate, ca): # CADENA
           return False
        else:
            input("...")
            print(f"\033[K{GREEN}### [ÉXITO] ###{RESET}")

        return True

    def generate_csr(self, ca):
        """
        Genera una CSR (Certificate Signing Request), la envía a la CA y recibe una respuesta
        """
        print(f"{BLUE}{self.name} está generando un CSR para soliticar un certificado{RESET}", end=": ")
        input("...")
        private_key = self.get_own_key()

        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, self.name)]) # Establece el common name del certificado

        csr =   x509.CertificateSigningRequestBuilder().subject_name(subject # Añade el common name
                ).add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"urn:uuid:{self.id_entity}")]), critical = False # Añade SAN y el id dentro
                                                                                            #urn:uuid identifica un tipo de Uniform Resource Identifier
                ).sign(private_key, hashes.SHA256()) # Lo firma con la clave privada
        # Si no tiene certificado o el certificado que tiene ya no es válido, pide otro
        if not self.get_certificate(self.id_entity) or not self.cer_verify_validity(self.get_certificate(self.id_entity)):
            return csr
        cert = self.get_certificate(self.id_entity)
        public_k = self.get_public_key()
        if cert.public_key() != public_k: # Compara la clave pública del usuario y del certificado por si hubiera cambiado la clave pública
            return csr
        else:
            try: # Si tiene certificado válido, comprueba que no esté revocado para poder seguir usándolo
                self.cer_verify_revoked(self.get_certificate(self.id_entity), ca)

                print(f"{RED}### [La entidad {self.name} ya tiene un certificado válido] ###{RESET}")
            except:
                return csr

if __name__ == "__main__":
    cipher = CipherEntity()
    print(cipher.public_path)