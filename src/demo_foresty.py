
import base64
import textwrap
import time

def garis():
    print("=" * 58)

def judul(teks):
    garis()
    print(teks.center(58))
    garis()

def demo():
    username = "demo_user"
    password = "demo_password"

    data = username + ":" + password

    encoded = base64.b64encode(data.encode()).decode()
    decoded = base64.b64decode(encoded).decode()

    judul("FIRMWARE SECURITY AUDIT")
    print("Target  : TP-Link TL-WR841N V11")
    print("Finding : CVE-2022-0162")
    print("Demo    : Basic Authentication - Base64")
    print()

    print("[1] DATA DUMMY")
    print("Username :", username)
    print("Password :", password)
    print()

    print("[2] BASIC AUTHENTICATION")
    print("Format   : username:password")
    print("Data     :", data)
    print()

    print("[3] BASE64 ENCODING")
    print("Encoded  :", encoded)
    print()

    print("[4] BASE64 DECODING")
    print("Decoded  :", decoded)
    print()

    print("[5] HASIL ANALISIS")
    if decoded == data:
        print("Status   : Data berhasil dikembalikan")
        print("Kesimpulan: Base64 bukan enkripsi.")
    else:
        print("Status   : Data tidak cocok")

    print()
    judul("FIRMWARE EVIDENCE")
    print("File     : web/userRpm/LoginRpm.htm")
    print('Code     : var auth = "Basic "+ Base64Encoding(...)')
    print('Cookie   : document.cookie = "Authorization="+...')
    print()
    print("Catatan:")
    print("Simulasi menggunakan data dummy.")
    print("Tidak ada koneksi ke router atau jaringan.")
    print()
    garis()
    print("DEMO SELESAI".center(58))
    garis()

demo()

