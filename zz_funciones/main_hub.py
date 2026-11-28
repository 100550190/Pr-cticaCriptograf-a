"""
Este archivo representa de forma básica la interfaz que los usuarios utilizan cuando
inician sesión. Las funciones permitidas son:

1. Ver eventos: accede al almacenamiento del SO de cada usuario para ver los eventos 
   que ha creado o en los que ha aceptado participar en algún punto.
    
2. Crear evento: programa de juguete para simular cómo crearía el usuario el evento.
   La simulación propiamente de el envío se puede encontrar en 'intercambio.py', donde
   se extienden los metodos para garantizar la seguridad.

3. Ver invitaciones: cada usuario puede recibir invitaciones de otros usuarios siempre
   que conozcan su número de teléfono. El objetivo de la aplicación no es ocultar a los usuarios
   que utilicen la app, sino permitir que se envíen eventos entre sí de forma segura.
   
"""

import json
import sys
from utils.cipher_entities.server import Server
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

public_channel = BASE_DIR / "public_channel"

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "utils" / "templates"),
    static_folder=str(BASE_DIR / "utils" / "styles"),
    static_url_path="/styles",
)

# Rutas de directorios para mejorar la legibilidad
SAFETOGETHER = BASE_DIR / "private_channel" / "Benito" / "SafeTogether"
PENDING = SAFETOGETHER / "Pending"

def list_pending():
    """
    Método auxiliar para ordenar los métodos pendientes.
    """
    return sorted(p.name for p in PENDING.glob("*.json"))

def move_invitation(filename, destination):
    """
    Método auxiliar para mover la invitación de "pendiente" a la carpeta principal
    cuando un usuario acepta un evento.
    """
    if filename in list_pending():
        destination.mkdir(parents=True, exist_ok=True)
        (PENDING / filename).replace(destination / filename)

def list_events():
    """
    Método auxiliar para ordenar los eventos en los que va a participar el usuario
    """
    return sorted(p.name for p in SAFETOGETHER.glob("*.json"))

def load_event(name):
    """
    Método auxiliar para mostrar los eventos en los que va a participar el usuario.
    """
    # solo se acepta un nombre que exista en la carpeta (evita ../)
    if name not in list_events():
        return None
    with open(SAFETOGETHER / name, "r", encoding="utf-8") as f:
        return json.load(f)
    
@app.route("/invitations", methods=["GET"])
def invitations():
    """
    Accede a la carpeta SafeTogether/pending para ver qué eventos ha recibido
    y está pendiente de aceptar.
    """
    items = [(name, Path(name).stem) for name in list_pending()]
    return render_template("invitations.html", items=items)

@app.route("/invitations/accept/<filename>", methods=["POST"])
def accept(filename):
    """
    Ruta para aceptar invitaciones.
    """
    move_invitation(filename, SAFETOGETHER)
    return redirect(url_for("invitations"))

@app.route("/invitations/reject/<filename>", methods=["POST"])
def reject(filename):
    # only names that really are in PENDING (avoids ../)
    if filename in list_pending():
        (PENDING / filename).unlink()
    return redirect(url_for("invitations"))

@app.route("/events", methods=["GET"])
def events_page():
    """
    Ruta del menú principal. Los dos métodos que quedan por debajo corresponden a 
    la visualización de todos los eventos y el envío de eventos simulado.
    """
    return render_template("events.html")

@app.route("/events/view", methods=["GET"])
def events_view():
    name = request.args.get("file", "")
    return render_template("events_view.html", files=list_events(), selected=name, event=load_event(name))

@app.route("/events/send", methods=["GET", "POST"])
def send_page():
    message = None
    if request.method == "POST":
        # EL PROCESO DE CIFRADO REAL SE ENCUENTRA EN EL ARCHIVO DE INTERCAMBIO.
        message = "Evento enviado, esperando respuesta."
    return render_template("send_event.html", message=message)

@app.route("/", methods=["GET"])
def index():
    return render_template("events.html")

if __name__ == "__main__":
    print("[main] arrancando servidor")
    Server().create_tables() # Creación de tablas en caos de que no estén creadas.
    app.run(debug=True)