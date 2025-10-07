from cryptography.hazmat.primitives.asymmetric import ec  # ECC key generation & ECDH
from cryptography.hazmat.primitives import serialization  # Key serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # AES encryption/decryption
from cryptography.hazmat.primitives import hashes  # Hash functions for key derivation
import os  # For generating random nonces

# 1. Generate ECC (Elliptic Curve Cryptography) key pair for one party
private_key = ec.generate_private_key(ec.SECP256R1())  # Generate private key using SECP256R1 curve
public_key = private_key.public_key()  # Derive public key from private key

# Serialize public key to PEM format so it can be shared with others
pem_public_key = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

# Display the public key (for demonstration; normally you wouldn't print this)
print("Public Key (PEM):")
print(pem_public_key.decode())

# 2. Simulate another party generating their ECC key pair
other_private_key = ec.generate_private_key(ec.SECP256R1())
other_public_key = other_private_key.public_key()

# Derive shared secret using ECDH (Elliptic Curve Diffie-Hellman)
# Each party combines their private key with the other party's public key
shared_secret = other_private_key.exchange(ec.ECDH(), public_key)

# 3. Derive an AES key from the shared secret
# Hash the shared secret using SHA-256 to produce a fixed-length key
aes_key = hashes.Hash(hashes.SHA256())
aes_key.update(shared_secret)
aes_key = aes_key.finalize()[:32]  # Take first 32 bytes for AES-256 key

# Example plaintext message to encrypt
message = b"Secure Transactions"

# 4. Encrypt data using AES in GCM mode (provides confidentiality + integrity)
nonce = os.urandom(12)  # Generate a random 12-byte nonce
cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce))  # Initialize AES-GCM cipher
encryptor = cipher.encryptor()  # Create an encryptor context
ciphertext = encryptor.update(message) + encryptor.finalize()  # Encrypt the message
tag = encryptor.tag  # Authentication tag for GCM mode

# Print encryption results
print("Ciphertext:", ciphertext.hex())
print("Nonce:", nonce.hex())
print("Tag:", tag.hex())

# 5. Decrypt the ciphertext using AES-GCM
cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce, tag))  # Use same key, nonce, and tag
decryptor = cipher.decryptor()  # Create a decryptor context
decrypted_message = decryptor.update(ciphertext) + decryptor.finalize()  # Decrypt the message

# Display decrypted message to verify it matches original
print("Decrypted message:", decrypted_message.decode())
