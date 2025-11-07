from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

# -------------------------------
# 1. Generate RSA Keys
# -------------------------------
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
public_key = private_key.public_key()

# Convert keys to PEM hex strings for "table-like" display
private_bytes = private_key.private_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)
public_bytes = public_key.public_bytes(
    encoding=serialization.Encoding.DER,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

private_hex = private_bytes.hex()
public_hex = public_bytes.hex()

print("Private Key (hex):", private_hex[:64], "...")  # abbreviated
print("Public Key (hex):", public_hex[:64], "...")    # abbreviated

# -------------------------------
# 2. Sign a message
# -------------------------------
message = b"My legal document from Alice."

signature = private_key.sign(
    message,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)

signature_hex = signature.hex()
print("\nDigital Signature (hex):", signature_hex[:64], "...")  # abbreviated

# -------------------------------
# 3. Verify the signature
# -------------------------------
try:
    public_key.verify(
        signature,
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("\nSignature verified! ✅ The message is authentic.")
except Exception:
    print("\nSignature verification failed! ❌")
