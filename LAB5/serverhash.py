import socket
import hashlib

# --- SERVER CONFIGURATION ---
HOST = 'localhost'   # Listen on local machine
PORT = 5000          # Port number

# --- SETUP SERVER SOCKET ---
server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.bind((HOST, PORT))
server_socket.listen(1)

print(f"Server is listening on {HOST}:{PORT}...")

# --- ACCEPT CONNECTION ---
connection, address = server_socket.accept()
print(f"Connected to client at {address}")

# --- RECEIVE MESSAGE PARTS ---
message_parts = []

while True:
    data = connection.recv(1024)
    if not data:
        break  # No more data (client closed connection)
    message_parts.append(data)

# --- REASSEMBLE MESSAGE ---
full_message = b''.join(message_parts)
print(f"Full message received: {full_message.decode()}")

# --- COMPUTE HASH OF REASSEMBLED MESSAGE ---
hash_value = hashlib.sha256(full_message).hexdigest()
print(f"Computed SHA-256 Hash: {hash_value}")

# --- SEND HASH BACK TO CLIENT ---
connection.sendall(hash_value.encode())

# --- CLEANUP ---
connection.close()
server_socket.close()
print("Server connection closed.")
