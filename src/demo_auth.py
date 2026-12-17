import base64

username = "demo_user"
password = "demo_password"

auth = username + ":" + password

encoded = base64.b64encode(auth.encode()).decode()

decoded = base64.b64decode(encoded).decode()

print("=== SIMULASI BASIC AUTHENTICATION ===")
print("Username       :", username)
print("Password       :", password)
print("Data asli      :", auth)
print("Hasil Base64   :", encoded)
print("Hasil decoding :", decoded)
