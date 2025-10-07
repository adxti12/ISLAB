from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import base64

# ==============================
# 1. RSA Key Generation
# ==============================

# Candidate (X) key pair for signing
candidate_key = RSA.generate(2048)
candidate_private_key = candidate_key
candidate_public_key = candidate_key.publickey()

# Election commission's key pair for AES key encryption
commission_key = RSA.generate(2048)
commission_private_key = commission_key
commission_public_key = commission_key.publickey()

# ==============================
# 2. Vote Manifest Encryption (AES for Confidentiality)
# ==============================

manifest = b"VoteManifest2025:CandidateX"  # Plaintext

# Generate AES-128 key
aes_key = get_random_bytes(16)
cipher_aes = AES.new(aes_key, AES.MODE_CBC)
ciphertext = cipher_aes.encrypt(manifest.ljust(32, b' '))  # Pad to 16-byte block

# Encrypt AES key with election commission's RSA public key
cipher_rsa = PKCS1_OAEP.new(commission_public_key)
encrypted_aes_key = cipher_rsa.encrypt(aes_key)

print("\n--- AES Encryption (Confidentiality) ---")
print("Ciphertext:", base64.b64encode(ciphertext).decode())
print("Encrypted AES key:", base64.b64encode(encrypted_aes_key).decode())

# ==============================
# 3. Hashing for Integrity (SHA-256)
# ==============================

hash_obj = SHA256.new(manifest)
print("\n--- SHA-256 Hash (Integrity) ---")
print("Hash of manifest:", hash_obj.hexdigest())

# ==============================
# 4. Digital Signature for Authenticity (RSA Signing)
# ==============================

signature = pkcs1_15.new(candidate_private_key).sign(hash_obj)
print("\n--- RSA Digital Signature (Authenticity) ---")
print("Signature:", base64.b64encode(signature).decode())

# ==============================
# 5. Election Commission Decryption and Verification
# ==============================

# Decrypt AES key using commission's private key
decipher_rsa = PKCS1_OAEP.new(commission_private_key)
decrypted_aes_key = decipher_rsa.decrypt(encrypted_aes_key)

# Decrypt manifest
decipher_aes = AES.new(decrypted_aes_key, AES.MODE_CBC, cipher_aes.iv)
decrypted_manifest = decipher_aes.decrypt(ciphertext).strip()

# Verify hash and signature
received_hash = SHA256.new(decrypted_manifest)

try:
    pkcs1_15.new(candidate_public_key).verify(received_hash, signature)
    verified = True
except (ValueError, TypeError):
    verified = False

print("\n--- Decryption & Verification ---")
print("Decrypted manifest:", decrypted_manifest.decode())
print("Signature verified:", verified)

# ==============================
# 6. Tampering Simulation
# ==============================

tampered_manifest = b"VoteManifest2025:CandidateY"  # Changed data
tampered_hash = SHA256.new(tampered_manifest)

try:
    # Attempt to verify with original signature
    pkcs1_15.new(candidate_public_key).verify(tampered_hash, signature)
    tamper_verified = True
except (ValueError, TypeError):
    tamper_verified = False

print("\n--- Tampering Simulation ---")
print("Tampered manifest:", tampered_manifest.decode())
print("Hash mismatch detected:", not tamper_verified)
print("Signature verification:", tamper_verified)
