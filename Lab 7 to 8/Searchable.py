import hashlib
import random
from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA, ElGamal
from Crypto.Random import get_random_bytes, random as crypto_random
from Crypto.Util.Padding import pad, unpad
from phe import paillier

print("===== SEARCHABLE ENCRYPTION LAB (Extended & Fixed) =====")

# ----------- STEP 1: Input Document ------------
print("Enter your document text (type END on a new line to finish):")
lines = []
while True:
    line = input()
    if line.strip().upper() == "END":
        break
    lines.append(line)
document_text = " ".join(lines)

# Split into docs at '.'
docs_raw = [d.strip() for d in document_text.split('.') if d.strip()]
documents = {f"doc{i+1}": doc for i, doc in enumerate(docs_raw)}
print(f"\nTotal {len(documents)} documents created.\n")

# ----------- STEP 2: Choose Scheme -------------
print("Choose Encryption Type:")
print("1. SSE (Symmetric Searchable Encryption)")
print("2. PKSE (Public-Key Searchable Encryption)")
scheme_choice = input("Enter 1 or 2: ").strip()

# ----------- STEP 3: Choose Algorithm ----------
if scheme_choice == "1":
    print("\nChoose Algorithm:")
    print("1. AES")
    print("2. DES")
    algo_choice = input("Enter 1/2: ").strip()
else:
    print("\nChoose Algorithm:")
    print("1. RSA")
    print("2. ElGamal")
    print("3. Paillier")
    algo_choice = input("Enter 1/2/3: ").strip()

# ----------- STEP 4: Encryption Setup -----------------
if scheme_choice == "1":
    # SSE (Symmetric)
    if algo_choice == "1":
        algo_name = "AES"
        key = get_random_bytes(16)
        def encrypt_data(data):
            cipher = AES.new(key, AES.MODE_CBC)
            return cipher.iv + cipher.encrypt(pad(data.encode(), AES.block_size))
        def decrypt_data(ciphertext):
            iv = ciphertext[:16]
            cipher = AES.new(key, AES.MODE_CBC, iv)
            return unpad(cipher.decrypt(ciphertext[16:]), AES.block_size).decode()
    else:
        algo_name = "DES"
        key = get_random_bytes(8)
        def encrypt_data(data):
            cipher = DES.new(key, DES.MODE_CBC)
            return cipher.iv + cipher.encrypt(pad(data.encode(), DES.block_size))
        def decrypt_data(ciphertext):
            iv = ciphertext[:8]
            cipher = DES.new(key, DES.MODE_CBC, iv)
            return unpad(cipher.decrypt(ciphertext[8:]), DES.block_size).decode()

else:
    # PKSE (Public-key)
    if algo_choice == "1":
        algo_name = "RSA"
        keyPair = RSA.generate(2048)
        pubKey, privKey = keyPair.publickey(), keyPair
        def encrypt_data(data):
            cipher = PKCS1_OAEP.new(pubKey)
            return cipher.encrypt(data.encode())
        def decrypt_data(ciphertext):
            cipher = PKCS1_OAEP.new(privKey)
            return cipher.decrypt(ciphertext).decode()
    elif algo_choice == "2":
        algo_name = "ElGamal"
        key = ElGamal.generate(256, get_random_bytes)
        def encrypt_data(data):
            m = int.from_bytes(hashlib.sha256(data.encode()).digest(), 'big')
            return key.encrypt(m, crypto_random.randint(1, key.p - 1))
        def decrypt_data(ciphertext):
            c1, c2 = ciphertext
            s = pow(c1, key.x, key.p)
            m = (c2 * pow(s, -1, key.p)) % key.p
            return str(m)
    else:
        algo_name = "Paillier"
        pubKey, privKey = paillier.generate_paillier_keypair()
        def encrypt_data(data):
            m = int.from_bytes(hashlib.sha256(data.encode()).digest(), 'big')
            return pubKey.encrypt(m)
        def decrypt_data(ciphertext):
            return str(privKey.decrypt(ciphertext))

print(f"\n[+] {('SSE' if scheme_choice=='1' else 'PKSE')} using {algo_name} initialized.\n")

# ----------- STEP 5: Create Deterministic Index ------------
def deterministic_tag(word):
    return hashlib.sha256(word.lower().encode()).hexdigest()

index = {}
for doc_id, text in documents.items():
    for word in text.split():
        tag = deterministic_tag(word)
        if tag not in index:
            index[tag] = []
        index[tag].append(doc_id)

# Encrypt document IDs + maintain mapping
encrypted_index = {}
doc_map = {}

for tag, doc_ids in index.items():
    encrypted_index[tag] = []
    for doc_id in doc_ids:
        enc_id = encrypt_data(doc_id)
        encrypted_index[tag].append(enc_id)
        # Save reference mapping (for Paillier/ElGamal outputs)
        doc_map[str(enc_id)] = doc_id

print("[+] Encrypted index created successfully.\n")

# ----------- STEP 6: Search ------------
query = input("Enter a search keyword: ").strip()
query_tag = deterministic_tag(query)

if query_tag in encrypted_index:
    encrypted_results = encrypted_index[query_tag]
    decrypted_docs = [decrypt_data(x) for x in encrypted_results]

    print("\n[+] Search successful.")
    print("Found in Documents:")
    for x, dec in zip(encrypted_results, decrypted_docs):
        # Map back to real document name if available
        doc_name = doc_map.get(str(x), dec)
        print(f"- {doc_name}")

    print("\nDocument Texts:")
    for x, dec in zip(encrypted_results, decrypted_docs):
        doc_name = doc_map.get(str(x), dec)
        if doc_name in documents:
            print(f"\n{doc_name}: {documents[doc_name]}")
else:
    print("\nNo matching document found.")
