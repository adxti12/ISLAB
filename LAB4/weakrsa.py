#!/usr/bin/env python3
"""
auto_weak_rsa_attack.py

Automated educational demo:
 - Generates a deliberately weak RSA key (all parameters hard-coded)
 - Encrypts a short hard-coded message
 - Attempts to factor n using trial division + Pollard-Brent
 - If factoring succeeds, reconstructs d and decrypts ciphertext

All inputs (key size, message, factoring params) are hard-coded at the top.
"""

import time
import random
import math
from Crypto.Util.number import getPrime, inverse, bytes_to_long, long_to_bytes

# ---------------------------
# Hard-coded demo configuration
# ---------------------------
DEMO_KEY_BITS = 64        # small for quick demo: try 32, 48, 64, 96, 128 (insecure!)
DEMO_MESSAGE = "Hi"       # must be short enough so integer(m) < n for tiny moduli
TRIAL_DIV_LIMIT = 1000    # small trial-division bound
POLLARD_ATTEMPTS = 8      # number of random attempts for Pollard-Brent
POLLARD_MAX_ITERS = 200000  # iteration cap for Pollard-Brent
# ---------------------------

# ---------------------------
# Pollard-Brent (improved Pollard's Rho)
# ---------------------------
def pollard_brent(n, max_iters=100000, seed=None):
    """Pollard-Brent factoring. Returns a non-trivial factor or None."""
    if n % 2 == 0:
        return 2
    if seed is None:
        seed = random.randrange(2, n - 1)
    y = seed
    c = random.randrange(1, n - 1)
    m = 128
    g = 1
    r = 1
    q = 1
    while g == 1:
        x = y
        for _ in range(r):
            y = (y * y + c) % n
        k = 0
        while k < r and g == 1:
            ys = y
            for _ in range(min(m, r - k)):
                y = (y * y + c) % n
                q = (q * abs(x - y)) % n
            g = math.gcd(q, n)
            k += m
        r *= 2
        if r > max_iters:
            return None
    if g == n:
        g = 1
        while g == 1:
            ys = (ys * ys + c) % n
            g = math.gcd(abs(x - ys), n)
            if g == n:
                return None
        if 1 < g < n:
            return g
        return None
    return g if 1 < g < n else None

# ---------------------------
# Factorization (trial + Pollard-Brent attempts)
# ---------------------------
def factor(n, trial_limit=1000, attempts=8, max_iters=200000):
    # 1) tiny trial division
    for i in range(2, trial_limit):
        if n % i == 0:
            p = i
            q = n // i
            if p > q:
                p, q = q, p
            return p, q
    # 2) Pollard-Brent attempts
    for attempt in range(attempts):
        seed = random.randrange(2, n - 1)
        p = pollard_brent(n, max_iters, seed)
        if p and 1 < p < n:
            q = n // p
            if p > q:
                p, q = q, p
            return p, q
    return None, None

# ---------------------------
# Weak RSA generation & helpers
# ---------------------------
def generate_weak_rsa(key_bits=64, e=65537):
    """Generate RSA using small primes (for demo)."""
    half = max(8, key_bits // 2)
    p = getPrime(half)
    q = getPrime(half)
    while q == p:
        q = getPrime(half)
    n = p * q
    phi = (p - 1) * (q - 1)
    d = inverse(e, phi)
    return (e, n), (d, n), p, q

def rsa_encrypt(pub, message):
    e, n = pub
    m = bytes_to_long(message.encode())
    if m >= n:
        raise ValueError("Message too large for modulus. Use smaller message or larger key.")
    return pow(m, e, n)

def rsa_decrypt(priv, ciphertext):
    d, n = priv
    m = pow(ciphertext, d, n)
    return long_to_bytes(m).decode()

# ---------------------------
# Automated demo run
# ---------------------------
def run_demo():
    print("=== Automated Weak RSA Attack Demo (hard-coded parameters) ===")
    print(f"Demo key size: {DEMO_KEY_BITS} bits (insecure, educational only)")
    print(f"Demo message: '{DEMO_MESSAGE}'")
    print(f"Trial division limit: {TRIAL_DIV_LIMIT}")
    print(f"Pollard-Brent attempts: {POLLARD_ATTEMPTS}, max iters: {POLLARD_MAX_ITERS}\n")

    # 1) generate weak RSA
    pub, priv, p_true, q_true = generate_weak_rsa(DEMO_KEY_BITS)
    e, n = pub
    print(f"[+] Generated weak RSA public key: e={e}, n={n}")
    # (private info is kept hidden in real systems)
    # print(f"    true primes (debug): p={p_true}, q={q_true}")

    # 2) encrypt message
    try:
        ciphertext = rsa_encrypt(pub, DEMO_MESSAGE)
    except ValueError as ve:
        print("[-] Error when encrypting: message too large for chosen modulus.")
        print("    Either choose a larger DEMO_KEY_BITS or make DEMO_MESSAGE shorter.")
        return
    print(f"[+] Ciphertext (integer): {ciphertext}\n")

    # 3) Eve tries to factor n
    print("[*] Eve begins factoring n using trial division + Pollard-Brent...")
    t0 = time.time()
    p_found, q_found = factor(n, trial_limit=TRIAL_DIV_LIMIT, attempts=POLLARD_ATTEMPTS, max_iters=POLLARD_MAX_ITERS)
    elapsed = time.time() - t0

    if p_found is None:
        print(f"[-] Factoring failed after {elapsed:.4f} seconds.")
        print("    You can try: lower DEMO_KEY_BITS, increase attempts / max_iters, or increase trial limit.")
        return

    print(f"[+] Factoring succeeded in {elapsed:.4f} seconds.")
    print(f"    Found factors: p={p_found}, q={q_found}")

    # 4) reconstruct private key and decrypt
    phi = (p_found - 1) * (q_found - 1)
    try:
        d_rec = inverse(e, phi)
    except Exception as exc:
        print("[-] Failed to compute d from factors:", exc)
        return
    recovered_priv = (d_rec, n)
    print(f"[+] Recovered private exponent d: {d_rec}")

    decrypted = rsa_decrypt(recovered_priv, ciphertext)
    print(f"[+] Eve decrypts message: '{decrypted}'")

    # Summary
    print("\n=== Demo complete ===")
    print("Note: This is educational. Use RSA >= 2048 bits and secure RNG in production.")

# ---------------------------
# Entry point
# ---------------------------
if __name__ == "__main__":
    run_demo()
