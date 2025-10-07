from Crypto.Util.number import getPrime
from random import randint

# Function to generate a Diffie-Hellman key pair
def generate_dh_keypair(p, g):
    """
    Generates a private and public key for Diffie-Hellman.
    - private_key: randomly chosen number in range [1, p-2]
    - public_key: g^private_key mod p
    """
    private_key = randint(1, p - 2)
    public_key = pow(g, private_key, p)
    return private_key, public_key

# Function to compute the shared secret
def compute_shared_secret(private_key, other_public_key, p):
    """
    Computes the shared secret using own private key and other's public key.
    Formula: shared_secret = (other_public_key ^ private_key) mod p
    """
    return pow(other_public_key, private_key, p)

# Function to verify if the shared secret is correct
def verify_shared_secret(private_key, other_public_key, shared_secret, p):
    """
    Verifies the shared secret by recomputing it and comparing.
    Returns True if the shared secret matches, else False.
    """
    return compute_shared_secret(private_key, other_public_key, p) == shared_secret

# Step 1: Generate a prime number p and a generator g
p = getPrime(256)  # 256-bit prime number
g = 2              # Generator (usually a small integer like 2 or 5)

# Step 2: Generate key pairs for two parties (A and B)
private_key_A, public_key_A = generate_dh_keypair(p, g)
private_key_B, public_key_B = generate_dh_keypair(p, g)

# Step 3: Each party computes the shared secret
shared_secret_A = compute_shared_secret(private_key_A, public_key_B, p)
shared_secret_B = compute_shared_secret(private_key_B, public_key_A, p)

# Step 4: Verify that both shared secrets are the same
print("Diffie-Hellman shared secret valid:", shared_secret_A == shared_secret_B)
print("Shared secret:", shared_secret_A)
