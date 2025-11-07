import socket

def custom_hash(input_string):
    hash_value = 5381
    for char in input_string:
        hash_value = ((hash_value * 33) + ord(char)) & 0xFFFFFFFF
        hash_value ^= (hash_value >> 16)
    return hash_value & 0xFFFFFFFF

HOST = '127.0.0.1'  # Server IP
PORT = 65432

# Message to send
message = "Hello, secure world!"

# To simulate corruption, you can uncomment this:
# message = "Hello, insecure world!"

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    s.send(message.encode())
    
    # Compute local hash
    local_hash = custom_hash(message)
    print("Local hash:", local_hash)
    
    # Receive hash from server
    received_hash = int(s.recv(1024).decode())
    print("Received hash from server:", received_hash)
    
    # Verify integrity
    if local_hash == received_hash:
        print("Data integrity verified! ✅")
    else:
        print("Data integrity check failed! ⚠️ Possible tampering or corruption.")
