import json
import sys

from utils.cipher_entities.server import Server
from pathlib import Path
from flask import Flask, render_template, request

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
print(BASE_DIR)
public_channel = BASE_DIR / "public_channel"

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "utils" / "templates"),
    static_folder=str(BASE_DIR / "utils" / "styles"),
    static_url_path="/styles",
)

SAFETOGETHER = BASE_DIR / "private_channel" / "Benito" / "SafeTogether"

def list_events():
    return sorted(p.name for p in SAFETOGETHER.glob("*.json"))

def load_event(name):
    # solo se acepta un nombre que exista en la carpeta (evita ../)
    if name not in list_events():
        return None
    with open(SAFETOGETHER / name, "r", encoding="utf-8") as f:
        return json.load(f)

@app.route("/events", methods=["GET"])
def events_page():
    return render_template("events.html")

@app.route("/events/view", methods=["GET"])
def events_view():
    name = request.args.get("file", "")
    return render_template("events_view.html", files=list_events(), selected=name, event=load_event(name))

@app.route("/", methods=["GET"])
def index():
    return render_template("events.html")

if __name__ == "__main__":
    print("[main] arrancando servidor")
    Server().create_tables()
    app.run(debug=True)