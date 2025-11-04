from Crypto.Cipher import DES, DES3, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import base64

# extiende o trunca a la longitud requerida
def ajustar_clave(clave_bytes, tamanho_requerido, algoritmo=None):
    if len(clave_bytes) < tamanho_requerido:
        clave_bytes += get_random_bytes(tamanho_requerido - len(clave_bytes))
    elif len(clave_bytes) > tamanho_requerido:
        clave_bytes = clave_bytes[:tamanho_requerido]

    # valida la clave para 3DES
    if algoritmo == DES3:
        try:
            clave_bytes = DES3.adjust_key_parity(clave_bytes)
            DES3.new(clave_bytes, DES3.MODE_CBC, b"12345678")
        except ValueError:
            print("Clave inválida para 3DES. Generando una nueva aleatoria válida.")
            while True:
                nueva = get_random_bytes(24)
                try:
                    nueva = DES3.adjust_key_parity(nueva)
                    DES3.new(nueva, DES3.MODE_CBC, b"12345678")
                    clave_bytes = nueva
                    break
                except ValueError:
                    continue
    return clave_bytes

# extiende o trunca el IV a la longitud requerida
def ajustar_iv(iv_bytes, tamanho_requerido):
    if len(iv_bytes) < tamanho_requerido:
        iv_bytes += get_random_bytes(tamanho_requerido - len(iv_bytes))
    elif len(iv_bytes) > tamanho_requerido:
        iv_bytes = iv_bytes[:tamanho_requerido]
    return iv_bytes


def cifrar(algoritmo, clave, iv, texto):
    cipher = algoritmo.new(clave, algoritmo.MODE_CBC, iv)
    texto_cifrado = cipher.encrypt(pad(texto.encode(), cipher.block_size))
    return base64.b64encode(texto_cifrado).decode()

def descifrar(algoritmo, clave, iv, texto_b64):
    datos_cifrados = base64.b64decode(texto_b64)
    cipher = algoritmo.new(clave, algoritmo.MODE_CBC, iv)
    texto_descifrado = unpad(cipher.decrypt(datos_cifrados), cipher.block_size)
    return texto_descifrado.decode()


# menu con opciones

def ejecutar_cifrado():
    print("\nSelecciona el algoritmo:")
    print("1. DES")
    print("2. 3DES")
    print("3. AES-256")
    opcion = input("Opción: ")

    if opcion == "1":
        algoritmo = DES
        tamanho_clave, tamanho_iv = 8, 8
    elif opcion == "2":
        algoritmo = DES3
        tamanho_clave, tamanho_iv = 24, 8
    elif opcion == "3":
        algoritmo = AES
        tamanho_clave, tamanho_iv = 32, 16
    else:
        print("Opción inválida.")
        return

    clave_input = input(f"Ingresa la clave (en texto, idealmente {tamanho_clave} bytes): ").encode()
    iv_input = input(f"Ingresa el IV (en texto, idealmente {tamanho_iv} bytes): ").encode()

    clave = ajustar_clave(clave_input, tamanho_clave, algoritmo)
    iv = ajustar_iv(iv_input, tamanho_iv)

    print(f"\nClave final utilizada ({len(clave)} bytes): {clave.hex()}")
    print(f"IV final utilizado ({len(iv)} bytes): {iv.hex()}")

    texto = input("Ingresa el texto a cifrar: ")
    cifrado_b64 = cifrar(algoritmo, clave, iv, texto)
    descifrado = descifrar(algoritmo, clave, iv, cifrado_b64)

    print("\nResultados:")
    print(f"Texto cifrado (Base64): {cifrado_b64}")
    print(f"Texto descifrado: {descifrado}")
    print("\n--------------------------------------------")


def ejecutar_descifrado():
    print("\nSelecciona el algoritmo:")
    print("1. DES")
    print("2. 3DES")
    print("3. AES-256")
    opcion = input("Opción: ")

    if opcion == "1":
        algoritmo = DES
        tamanho_clave, tamanho_iv = 8, 8
    elif opcion == "2":
        algoritmo = DES3
        tamanho_clave, tamanho_iv = 24, 8
    elif opcion == "3":
        algoritmo = AES
        tamanho_clave, tamanho_iv = 32, 16
    else:
        print("Opción inválida.")
        return

    clave_input = input(f"Ingresa la clave (en texto, idealmente {tamanho_clave} bytes): ").encode()
    iv_input = input(f"Ingresa el IV (en texto, idealmente {tamanho_iv} bytes): ").encode()

    clave = ajustar_clave(clave_input, tamanho_clave, algoritmo)
    iv = ajustar_iv(iv_input, tamanho_iv)

    print(f"\nClave final utilizada ({len(clave)} bytes): {clave.hex()}")
    print(f"IV final utilizado ({len(iv)} bytes): {iv.hex()}")

    texto_cifrado_b64 = input("Ingresa el texto cifrado (Base64): ")

    try:
        descifrado = descifrar(algoritmo, clave, iv, texto_cifrado_b64)
        print(f"\nTexto descifrado: {descifrado}")
    except Exception as e:
        print(f"Error al descifrar: {e}")


# menu principal

def main():
    while True:
        print("Cifrado y descifrado, lab 4")
        print("1. Cifrar")
        print("2. Descifrar")
        print("3. Salir")
        opcion = input("Selecciona una opción: ")

        if opcion == "1":
            ejecutar_cifrado()
        elif opcion == "2":
            ejecutar_descifrado()
        elif opcion == "3":
            print("Saliendo.")
            break
        else:
            print("Opción inválida.\n")


if __name__ == "__main__":
    main()