import socket
import hashlib
import time

# --- CLIENT CONFIGURATION ---
HOST = 'localhost'   # Must match server host
PORT = 5000          # Must match server port

# --- SETUP CLIENT SOCKET ---
client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client_socket.connect((HOST, PORT))
print(f"Connected to server at {HOST}:{PORT}")

# --- MESSAGE TO SEND ---
message = "Hello server, this is a multi-part message!"
message_bytes = message.encode()

# --- SPLIT MESSAGE INTO MULTIPLE PARTS ---
parts = [message_bytes[i:i+10] for i in range(0, len(message_bytes), 10)]

# --- SEND MESSAGE PARTS ---
for part in parts:
    client_socket.sendall(part)
    time.sleep(0.1)  # Small delay to simulate multiple parts being sent

# --- CLOSE SENDING SIDE ---
client_socket.shutdown(socket.SHUT_WR)

# --- RECEIVE SERVER HASH ---
server_hash = client_socket.recv(1024).decode()
print(f"Hash received from server: {server_hash}")

# --- COMPUTE LOCAL HASH ---
local_hash = hashlib.sha256(message_bytes).hexdigest()
print(f"Local SHA-256 Hash: {local_hash}")

# --- VERIFY INTEGRITY ---
if local_hash == server_hash:
    print("✅ Message integrity verified — hashes match.")
else:
    print("❌ Message integrity failed — data was altered.")

# --- CLEANUP ---
client_socket.close()
