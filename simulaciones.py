
################## SIMULACIÓN 1: INTERCAMBIO INFO
from client import Client

def simular_intercambio():
    """alicia = Client("900a0492-5f46-4dcc-9b27-bc85228647df")
    benito = Client("d32c82e4-ac74-4e95-93ed-487ad3f55f34")
    ## falta un huevo
    ## get receiver key posiblemente tenga que recibir el tlf y no el uuid
    benito.get_receiver_key("900a0492-5f46-4dcc-9b27-bc85228647df")

    ## falta un huevo"""

    alicia = Client("900a0492-5f46-4dcc-9b27-bc85228647df")
    benito = Client("d32c82e4-ac74-4e95-93ed-487ad3f55f34")

    alicia.generate_keys()
    benito.generate_keys()

    # Alicia crea el evento y lo envía a Benito
    evento = alicia.to_json("Alicia", "2026-11-21 20:00", "Socorro PS")
    mensaje = alicia.encrypt_message(benito.id, evento)
    print("Mensaje en tránsito:", mensaje)

    # Benito verifica y descifra
    recibido = benito.unencrypt_message(mensaje)
    print("Benito lee:", recibido)

    carlos = Client("tercer-uuid")

    carlos.generate_keys()

    try:
        carlos.unencrypt_message(mensaje)
    except Exception as e:
        print("Carlos no puede descifrar:", e)

    alicia = None
    benito = None

    alicia = Client("900a0492-5f46-4dcc-9b27-bc85228647df")
    benito = Client("d32c82e4-ac74-4e95-93ed-487ad3f55f34")

    recibido = benito.unencrypt_message(mensaje)
    print(recibido)

    # Prueba de manipulación
    mensaje["encrypted_text"] = mensaje["encrypted_text"][:-4] + "AAAA"
    try:
        benito.unencrypt_message(mensaje)
    except ValueError as e:
        print("Manipulación detectada:", e)

if __name__ == "__main__":
    simular_intercambio()