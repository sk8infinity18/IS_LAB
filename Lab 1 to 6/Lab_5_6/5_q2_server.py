import socket

def custom_hash(input_string):
    """Simple DJB2-like hash with XOR folding."""
    hash_value = 5381
    for char in input_string:
        hash_value = ((hash_value * 33) + ord(char)) & 0xFFFFFFFF
        hash_value ^= (hash_value >> 16)
    return hash_value & 0xFFFFFFFF

HOST = '127.0.0.1'  # Listen on localhost
PORT = 65432        # Same port as client

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind((HOST, PORT))
    s.listen()
    print(f"Server listening on {HOST}:{PORT} ...")

    conn, addr = s.accept()
    with conn:
        print(f"Connected by {addr}")
        
        # Receive message from client
        data = conn.recv(1024)
        if not data:
            print("No data received. Closing connection.")
        else:
            message = data.decode()
            print("Received message:", message)
            
            # Compute hash on server side
            server_hash = custom_hash(message)
            print("Computed hash (server):", server_hash)
            
            # Send the hash back to client
            conn.send(str(server_hash).encode())
            print("Hash sent to client for verification.")
