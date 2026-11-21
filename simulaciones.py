
################## SIMULACIÓN 1: INTERCAMBIO INFO
from client import Client

def simular_intercambio():
    alicia = Client("900a0492-5f46-4dcc-9b27-bc85228647df")
    benito = Client("d32c82e4-ac74-4e95-93ed-487ad3f55f34")
    ## falta un huevo
    ## get receiver key posiblemente tenga que recibir el tlf y no el uuid
    benito.get_receiver_key("900a0492-5f46-4dcc-9b27-bc85228647df")

    ## falta un huevo