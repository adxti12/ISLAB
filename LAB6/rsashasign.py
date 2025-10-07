from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

# -------------------------
# Step 1: Generate RSA keys for sender and receiver
# -------------------------
key_size = 2048
# Sender keys
sender_key = RSA.generate(key_size)
sender_private_key = sender_key
sender_public_key = sender_key.publickey()

# Receiver keys
receiver_key = RSA.generate(key_size)
receiver_private_key = receiver_key
receiver_public_key = receiver_key.publickey()

# -------------------------
# Step 2: Sender prepares a message
# -------------------------
message = b"Hello, this is a secret message!"

# -------------------------
# Step 3: Compute SHA-256 hash for integrity
# -------------------------
hash_obj = SHA256.new(message)  # Message hash

# -------------------------
# Step 4: Sign the hash for authentication (digital signature)
# -------------------------
signature = pkcs1_15.new(sender_private_key).sign(hash_obj)

# -------------------------
# Step 5: Encrypt the message for confidentiality
# -------------------------
cipher = PKCS1_OAEP.new(receiver_public_key)
encrypted_message = cipher.encrypt(message)

# -------------------------
# Step 6: Receiver decrypts the message
# -------------------------
decipher = PKCS1_OAEP.new(receiver_private_key)
decrypted_message = decipher.decrypt(encrypted_message)

# -------------------------
# Step 7: Receiver verifies integrity and authentication
# -------------------------
hash_obj_received = SHA256.new(decrypted_message)
try:
    pkcs1_15.new(sender_public_key).verify(hash_obj_received, signature)
    verification = True
except (ValueError, TypeError):
    verification = False

# -------------------------
# Step 8: Display results
# -------------------------
print("Original Message:", message)
print("Decrypted Message:", decrypted_message)
print("Digital Signature Verified:", verification)
