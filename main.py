
import tkinter as tk
from tkinter import messagebox

def iniciar_sesion():
    correo = entrada_correo.get()
    contrasena = entrada_contrasena.get()
    if not correo or not contrasena:
        messagebox.showwarning("Aviso", "Rellena todos los campos")
        return
    # Comprobación de credenciales shitass

ventana = tk.Tk()
ventana.title("Inicio de sesión")
ventana.geometry("800x800")
ventana.resizable(False, False)
ventana.configure(bg="#202020")

formulario = tk.Frame(ventana, bg="#303030", padx=35, pady=30)
formulario.place(relx=0.5, rely=0.5, anchor="center")

titulo = tk.Label(formulario,text="Inicio de sesión",font=("Arial", 22, "bold"),bg="#303030",fg="white")
titulo.pack(pady=(0, 8))

tk.Label(formulario,text="Correo electrónico",font=("Arial", 10, "bold"),bg="#303030",fg="white").pack(anchor="w")

entrada_correo = tk.Entry(formulario,font=("Arial", 11),width=64,relief="solid",bd=1)
entrada_correo.pack(pady=(6, 18), ipady=7)

tk.Label(formulario,text="Contraseña",font=("Arial", 10, "bold"),bg="#303030",fg="white").pack(anchor="w")
entrada_contrasena = tk.Entry(formulario,font=("Arial",11),width=64,show="*",relief="solid",bd=1)
entrada_contrasena.pack(pady=(6, 25), ipady=7)

boton = tk.Button(formulario,text="Iniciar sesión",font=("Arial", 11, "bold"),bg="darkred",fg="white",
activebackground="#1D5FB8",activeforeground="white",relief="flat",cursor="hand2",command=iniciar_sesion)
boton.pack(fill="x", ipady=8)

ventana.bind("<Return>", lambda event: iniciar_sesion())

ventana.mainloop()
