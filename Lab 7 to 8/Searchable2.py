import hashlib
import base64
from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA, ElGamal
from Crypto.Random import get_random_bytes
from Crypto.Random.random import StrongRandom
from Crypto.Util.Padding import pad, unpad
from phe import paillier

# =====================================================
# =============== HELPER FUNCTIONS ====================
# =====================================================

# ----- Symmetric Cipher Selector -----
def get_symmetric_cipher(algo, key, iv=None):
    if algo == "AES":
        return AES.new(key, AES.MODE_CBC, iv) if iv else AES.new(key, AES.MODE_CBC)
    elif algo == "DES":
        return DES.new(key, DES.MODE_CBC, iv) if iv else DES.new(key, DES.MODE_CBC)
    else:
        raise ValueError("Unsupported symmetric algorithm")

# ----- Symmetric Encryption -----
def symmetric_encrypt(algo, key, plaintext):
    cipher = get_symmetric_cipher(algo, key)
    iv = cipher.iv
    ciphertext = cipher.encrypt(pad(plaintext.encode(), cipher.block_size))
    return iv, ciphertext

def symmetric_decrypt(algo, key, iv, ciphertext):
    cipher = get_symmetric_cipher(algo, key, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), cipher.block_size)
    return plaintext.decode()

# ----- Create Documents -----
def create_documents():
    print("Enter your document text (type END on a new line to finish):")
    text = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        text.append(line)
    full_text = " ".join(text)
    docs = [d.strip() for d in full_text.split(".") if d.strip()]
    print(f"\nTotal {len(docs)} documents created.\n")
    return {f"doc{i+1}": docs[i] for i in range(len(docs))}

# ----- Create Inverted Index -----
def create_inverted_index(documents):
    index = {}
    for doc_id, content in documents.items():
        for word in content.split():
            word = word.lower().strip(",.?!")
            if word not in index:
                index[word] = []
            index[word].append(doc_id)
    return index


# =====================================================
# =============== MAIN PROGRAM ========================
# =====================================================

print("===== SEARCHABLE ENCRYPTION LAB (Extended) =====")

documents = create_documents()

print("Choose Encryption Type:")
print("1. SSE (Symmetric Searchable Encryption)")
print("2. PKSE (Public-Key Searchable Encryption)")
etype = input("Enter 1 or 2: ").strip()

# =====================================================
# ======= SYMMETRIC SEARCHABLE ENCRYPTION (SSE) =======
# =====================================================
if etype == "1":
    print("\nChoose Algorithm:\n1. AES\n2. DES")
    choice = input("Enter 1/2: ").strip()
    algo = "AES" if choice == "1" else "DES"

    key = get_random_bytes(16 if algo == "AES" else 8)
    index = create_inverted_index(documents)
    encrypted_index = {}

    for word, doc_ids in index.items():
        _, enc_word = symmetric_encrypt(algo, key, word)
        encrypted_index[enc_word] = []
        for doc_id in doc_ids:
            _, enc_id = symmetric_encrypt(algo, key, doc_id)
            encrypted_index[enc_word].append(enc_id)

    print(f"\n[+] SSE using {algo} completed.\n")

    query = input("Enter a search keyword: ").lower().strip()
    _, enc_query = symmetric_encrypt(algo, key, query)

    found = False
    for eword, enc_ids in encrypted_index.items():
        if eword == enc_query:
            found = True
            print("[+] Search successful. Found in Documents:")
            for enc_id in enc_ids:
                print(enc_id.hex())
    if not found:
        print("No matching document found.")

# =====================================================
# ====== PUBLIC-KEY SEARCHABLE ENCRYPTION (PKSE) ======
# =====================================================
elif etype == "2":
    print("\nChoose Algorithm:")
    print("1. RSA")
    print("2. ElGamal")
    print("3. Paillier")
    algo_choice = input("Enter 1/2/3: ").strip()

    # ===================== RSA =====================
    if algo_choice == "1":
        algo_name = "RSA"
        rsa_key = RSA.generate(2048)
        pub_key, priv_key = rsa_key.publickey(), rsa_key
        cipher_rsa_enc = PKCS1_OAEP.new(pub_key)
        cipher_rsa_dec = PKCS1_OAEP.new(priv_key)

        def encrypt_data(data):
            return base64.b64encode(cipher_rsa_enc.encrypt(data.encode())).decode()

        def decrypt_data(ciphertext):
            return cipher_rsa_dec.decrypt(base64.b64decode(ciphertext.encode())).decode()

    # ===================== ElGamal =====================
    elif algo_choice == "2":
        algo_name = "ElGamal"
        key = ElGamal.generate(256, get_random_bytes)

        # Deterministic demo encryption (for matching search)
        def encrypt_data(data):
            h = hashlib.sha256(data.encode()).hexdigest()
            return h  # hashed representation (deterministic for demo)

        def decrypt_data(ciphertext):
            return ciphertext  # already deterministic hash

    # ===================== Paillier =====================
    elif algo_choice == "3":
        algo_name = "Paillier"
        pub_key, priv_key = paillier.generate_paillier_keypair()

        # Deterministic demo encryption
        def encrypt_data(data):
            return hashlib.sha256(data.encode()).hexdigest()

        def decrypt_data(ciphertext):
            return ciphertext

    else:
        raise ValueError("Invalid choice.")

    print(f"\n[+] PKSE using {algo_name} initialized.\n")

    index = create_inverted_index(documents)
    encrypted_index = {}

    for word, doc_ids in index.items():
        enc_word = encrypt_data(word)
        encrypted_index[enc_word] = [encrypt_data(doc_id) for doc_id in doc_ids]

    print("[+] Encrypted index created successfully.\n")

    query = input("Enter a search keyword: ").lower().strip()
    enc_query = encrypt_data(query)

    if enc_query in encrypted_index:
        print("[+] Search successful. Found in Documents:")
        for enc_id in encrypted_index[enc_query]:
            print(enc_id)
            # Optional: show actual document if ID matches
            for doc_id, content in documents.items():
                if hashlib.sha256(doc_id.encode()).hexdigest() == enc_id:
                    print(f"  -> {doc_id}: {content}")
    else:
        print("No matching document found.")

else:
    print("Invalid choice. Exiting.")
