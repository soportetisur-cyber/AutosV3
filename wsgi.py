from app import create_app

print("1. Arrancando la creación de la app...")
app = create_app()
print("2. App creada con éxito. Levantando el servidor...")

if __name__ == "__main__":
    app.run(host='0.0.0.0', port=5000, debug=True)