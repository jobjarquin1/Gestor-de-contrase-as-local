
import os
import json
import base64
import secrets
import string
from getpass import getpass

# cryptography
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.backends import default_backend

VAULT_FILE = "vault.bin"  
KDF_ITERATIONS = 390_000  

def derive_key(password: str, salt: bytes) -> bytes:

    password_bytes = password.encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
        backend=default_backend()
    )
    key = kdf.derive(password_bytes)
    return base64.urlsafe_b64encode(key)



def init_vault(master_password: str):

    salt = secrets.token_bytes(16)
    key = derive_key(master_password, salt)
    f = Fernet(key)

    empty_data = {}  
    token = f.encrypt(json.dumps(empty_data).encode("utf-8"))

    payload = {
        "salt": base64.b64encode(salt).decode("utf-8"),
        "token": base64.b64encode(token).decode("utf-8")
    }
    with open(VAULT_FILE, "w", encoding="utf-8") as wf:
        json.dump(payload, wf)
    print("✅ Bóveda creada y cifrada correctamente.")


def load_vault(master_password: str):
    if not os.path.exists(VAULT_FILE):
        raise FileNotFoundError("No existe la bóveda. Crea una nueva primero.")

    with open(VAULT_FILE, "r", encoding="utf-8") as rf:
        payload = json.load(rf)

    salt = base64.b64decode(payload["salt"])
    token = base64.b64decode(payload["token"])
    key = derive_key(master_password, salt)
    f = Fernet(key)
    try:
        decrypted = f.decrypt(token)
        data = json.loads(decrypted.decode("utf-8"))
        return data, salt
    except InvalidToken as e:
        raise InvalidToken("Contraseña maestra incorrecta o datos corruptos.") from e


def save_vault(master_password: str, data: dict, salt: bytes):
    key = derive_key(master_password, salt)
    f = Fernet(key)
    token = f.encrypt(json.dumps(data).encode("utf-8"))
    payload = {
        "salt": base64.b64encode(salt).decode("utf-8"),
        "token": base64.b64encode(token).decode("utf-8")
    }
    with open(VAULT_FILE, "w", encoding="utf-8") as wf:
        json.dump(payload, wf)
    print("✅ Bóveda guardada y cifrada correctamente.")


def generate_password(length: int = 16, use_upper=True, use_lower=True, use_digits=True, use_symbols=True) -> str:
    if length < 6:
        raise ValueError("Longitud mínima 6.")

    pool = ""
    if use_lower:
        pool += string.ascii_lowercase
    if use_upper:
        pool += string.ascii_uppercase
    if use_digits:
        pool += string.digits
    if use_symbols:
        pool += "!#$%&()*+,-./:;<=>?@[]^_{|}~"


    password_chars = []
    if use_lower:
        password_chars.append(secrets.choice(string.ascii_lowercase))
    if use_upper:
        password_chars.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        password_chars.append(secrets.choice(string.digits))
    if use_symbols:
        password_chars.append(secrets.choice("!#$%&()*+,-./:;<=>?@[]^_{|}~"))

    while len(password_chars) < length:
        password_chars.append(secrets.choice(pool))

    secrets.SystemRandom().shuffle(password_chars)
    return ''.join(password_chars[:length])



def add_entry(data: dict):
    nombre = input("Nombre del servicio (ej: Gmail, Banco, GitHub): ").strip()
    usuario = input("Usuario / email: ").strip()
    choice = input("¿Generar contraseña segura automáticamente? (s/n): ").strip().lower()
    if choice == 's':
        try:
            length = int(input("Longitud (ej: 16): ").strip() or "16")
        except ValueError:
            length = 16
        pwd = generate_password(length)
        print(f"🔐 Contraseña generada: {pwd}")
    else:
        pwd = getpass("Ingresa la contraseña: ").strip()
    notas = input("Notas (opcional): ").strip()

    data[nombre] = {
        "usuario": usuario,
        "password": pwd,
        "notas": notas
    }
    print(f"✅ Entrada '{nombre}' agregada.")


def list_entries(data: dict):
    if not data:
        print("⚠️ La bóveda está vacía.")
        return
    print("\n📋 Entradas guardadas:")
    for i, key in enumerate(sorted(data.keys()), 1):
        print(f"{i}. {key}")


def view_entry(data: dict):
    list_entries(data)
    if not data:
        return
    name = input("Nombre exacto de la entrada a ver: ").strip()
    entry = data.get(name)
    if not entry:
        print("⚠️ Entrada no encontrada.")
        return
    print("\n🔎 Detalles:")
    print(f"Servicio: {name}")
    print(f"Usuario: {entry.get('usuario')}")
    print(f"Contraseña: {entry.get('password')}")
    print(f"Notas: {entry.get('notas')}")


def delete_entry(data: dict):
    list_entries(data)
    if not data:
        return
    name = input("Nombre exacto de la entrada a eliminar: ").strip()
    if name in data:
        confirm = input(f"¿Eliminar '{name}'? (s/n): ").strip().lower()
        if confirm == 's':
            data.pop(name)
            print("✅ Entrada eliminada.")
        else:
            print("Cancelado.")
    else:
        print("⚠️ Entrada no encontrada.")


def change_master_password(data: dict, old_salt: bytes, old_password: str):

    nueva = getpass("Ingresa la nueva contraseña maestra: ")
    repetir = getpass("Repite la nueva contraseña: ")
    if nueva != repetir:
        print("⚠️ Las contraseñas no coinciden. Operación cancelada.")
        return old_salt, old_password


    nueva_salt = secrets.token_bytes(16)
    save_vault(nueva, data, nueva_salt)
    print("🔁 Contraseña maestra cambiada correctamente.")
    return nueva_salt, nueva



def menu_loop(master_password: str):
    try:
        data, salt = load_vault(master_password)
    except InvalidToken:
        print("❌ Contraseña maestra incorrecta. Salir.")
        return
    except FileNotFoundError:
        print("❌ No existe bóveda. Crea una nueva desde el menú principal.")
        return

    while True:
        print("\n🔐 Gestor de Contraseñas - Menú")
        print("1. Agregar entrada")
        print("2. Listar entradas")
        print("3. Ver entrada")
        print("4. Eliminar entrada")
        print("5. Generar contraseña (sin guardar)")
        print("6. Cambiar contraseña maestra")
        print("7. Guardar y salir")
        print("8. Salir sin guardar")
        opcion = input("Elige una opción: ").strip()

        if opcion == "1":
            add_entry(data)
        elif opcion == "2":
            list_entries(data)
        elif opcion == "3":
            view_entry(data)
        elif opcion == "4":
            delete_entry(data)
        elif opcion == "5":
            try:
                l = int(input("Longitud (ej: 16): ").strip() or "16")
            except ValueError:
                l = 16
            print("🔐", generate_password(l))
        elif opcion == "6":
            salt, master_password = change_master_password(data, salt, master_password)
        elif opcion == "7":
            save_vault(master_password, data, salt)
            break
        elif opcion == "8":
            print("⚠️ Saliendo sin guardar cambios.")
            break
        else:
            print("⚠️ Opción inválida. Intenta otra vez.")

def main():
    print("🔐 Secure Password Manager")
    while True:
        print("\nMenú principal:")
        print("1. Crear nueva bóveda")
        print("2. Abrir bóveda existente")
        print("3. Salir")
        opt = input("Elige una opción: ").strip()

        if opt == "1":
            if os.path.exists(VAULT_FILE):
                confirm = input("Ya existe una bóveda. Sobrescribirla? (s/n): ").strip().lower()
                if confirm != 's':
                    continue
            pw = getpass("Elige la contraseña maestra: ")
            pw2 = getpass("Repite la contraseña maestra: ")
            if pw != pw2:
                print("⚠️ Contraseñas no coinciden.")
                continue
            init_vault(pw)
        elif opt == "2":
            if not os.path.exists(VAULT_FILE):
                print("⚠️ No hay bóveda. Crea una nueva primero.")
                continue
            pw = getpass("Ingresa la contraseña maestra: ")
            try:
            
                _data, _salt = load_vault(pw)
        
                menu_loop(pw)
            except InvalidToken:
                print("❌ Contraseña incorrecta.")
            except Exception as e:
                print("❌ Error:", str(e))
        elif opt == "3":
            print("👋 Bye bro.")
            break
        else:
            print("⚠️ Opción inválida.")


if __name__ == "__main__":
    main()
