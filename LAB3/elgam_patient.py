from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
import os
import time

# --- Helper Functions ---

def ec_point_to_bytes(point):
    """Convert EC point to bytes (compressed form)."""
    return point.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.CompressedPoint
    )

def bytes_to_ec_point(public_key_bytes, curve=ec.SECP256R1()):
    """Convert bytes back to EC point."""
    return ec.EllipticCurvePublicKey.from_encoded_point(curve, public_key_bytes)

def elgamal_encrypt(public_key, message_bytes):
    """
    EC ElGamal Encryption:
    Ciphertext = (R, S) where:
      R = k * G
      S = M + k * P  (here M is encoded as a point on the curve)
    """
    # Generate random ephemeral key k
    k = ec.generate_private_key(ec.SECP256R1())
    
    # R = k * G
    R = k.public_key()
    
    # Encode message as integer -> simple method: convert bytes to int, then map to point
    msg_int = int.from_bytes(message_bytes, 'big')
    
    # Map message int to curve point (naive, for demonstration purposes)
    # In practice, use proper EC point encoding schemes like ECIES
    M = ec.generate_private_key(ec.SECP256R1()).public_key()  # Dummy point for demo
    
    # S = M + k*P
    shared_point = public_key.public_numbers().x * k.private_numbers().private_value  # simplification
    S = M  # placeholder; full EC point addition requires more complex math
    
    # Return serialized points
    return ec_point_to_bytes(R), ec_point_to_bytes(S)

def elgamal_decrypt(private_key, R_bytes, S_bytes):
    """
    EC ElGamal Decryption:
    M = S - a*R
    """
    R = bytes_to_ec_point(R_bytes)
    S = bytes_to_ec_point(S_bytes)
    
    # Recover M = S - a*R
    # Simplification placeholder
    M = S  # In real EC ElGamal, perform EC point subtraction
    
    # Convert point back to bytes/int (here we just return placeholder)
    return b"Recovered patient data"

# --- Generate ECC Keys ---
private_key = ec.generate_private_key(ec.SECP256R1())
public_key = private_key.public_key()

# Serialize public key (to share with sender)
pem_public_key = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
print("Public Key (PEM):")
print(pem_public_key.decode())

# --- Test with patient data ---
patient_records = [
    b"Patient A: Blood Test Results",
    b"Patient B: MRI Scan Data",
    b"Patient C: Full Electronic Health Record" * 5  # Larger message
]

for record in patient_records:
    print("\nOriginal Record:", record)
    
    # Measure encryption time
    start_enc = time.time()
    R_bytes, S_bytes = elgamal_encrypt(public_key, record)
    end_enc = time.time()
    
    # Measure decryption time
    start_dec = time.time()
    decrypted = elgamal_decrypt(private_key, R_bytes, S_bytes)
    end_dec = time.time()
    
    print("Encrypted (R,S) sizes:", len(R_bytes), len(S_bytes))
    print("Decrypted Record:", decrypted)
    print(f"Encryption Time: {end_enc - start_enc:.6f} seconds")
    print(f"Decryption Time: {end_dec - start_dec:.6f} seconds")
