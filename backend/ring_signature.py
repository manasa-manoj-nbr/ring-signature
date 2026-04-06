import os
import hashlib
from ecdsa import SECP256k1
from ecdsa.ellipticcurve import Point
from ecdsa.util import randrange_from_seed__trytryagain
import secrets
import json
import base64

curve = SECP256k1.curve
generator = SECP256k1.generator
order = generator.order()

def hash_to_int(msg_bytes, R_point):
    """Hash message and point to an integer mod q"""
    h = hashlib.sha256()
    h.update(msg_bytes)
    # Serialize R_point
    h.update(R_point.x().to_bytes(32, 'big'))
    h.update(R_point.y().to_bytes(32, 'big'))
    return int.from_bytes(h.digest(), 'big') % order

def generate_keypair():
    """Generates a private and public key pair on SECP256k1"""
    priv = secrets.randbits(256) % order
    if priv == 0:
         priv = 1
    pub = priv * generator
    # Return hex representations for easy JSON serialization
    priv_hex = hex(priv)[2:].zfill(64)
    pub_hex_x = hex(pub.x())[2:].zfill(64)
    pub_hex_y = hex(pub.y())[2:].zfill(64)
    return priv_hex, f"04{pub_hex_x}{pub_hex_y}"

def parse_pubkey(pub_hex):
    """Parse uncompressed hex pubkey back to Point"""
    if pub_hex.startswith('04'):
        pub_hex = pub_hex[2:]
    x = int(pub_hex[:64], 16)
    y = int(pub_hex[64:], 16)
    return Point(curve, x, y)

def sign(msg, public_keys_hex, signer_priv_hex, signer_index):
    """
    Generate an AOS ring signature.
    msg: string
    public_keys_hex: list of hex strings
    signer_priv_hex: hex string
    """
    n = len(public_keys_hex)
    msg_bytes = msg.encode('utf-8')
    
    # Parse keys
    public_keys = [parse_pubkey(pk) for pk in public_keys_hex]
    priv_key = int(signer_priv_hex, 16)
    
    # Check that signer pubkey matches
    assert (priv_key * generator) == public_keys[signer_index], "Signer index doesn't match private key"
    
        
    c = [0] * n
    s = [0] * n
    
    # Step 1: Signer picks random k
    k = secrets.randbelow(order)
    R_pi = k * generator
    
    c[(signer_index + 1) % n] = hash_to_int(msg_bytes, R_pi)
    
    # Step 2: Loop forward
    for i in range(1, n):
        idx = (signer_index + i) % n
        s[idx] = secrets.randbelow(order)
        # R_i = s_i * G + c_i * P_i
        R_i = s[idx] * generator + c[idx] * public_keys[idx]
        c[(idx + 1) % n] = hash_to_int(msg_bytes, R_i)
        
    # Step 3: Close the ring for the signer
    s[signer_index] = (k - c[signer_index] * priv_key) % order
    
    # Return c_0 and all s_i
    signature = {
        "c_0": hex(c[0])[2:],
        "s": [hex(si)[2:] for si in s]
    }
    return signature

def verify(msg, public_keys_hex, signature):
    """
    Verify an AOS ring signature.
    """
    try:
        n = len(public_keys_hex)
        msg_bytes = msg.encode('utf-8')
        
        public_keys = [parse_pubkey(pk) for pk in public_keys_hex]
        
        c_0 = int(signature["c_0"], 16)
        s = [int(si, 16) for si in signature["s"]]
        
        if len(s) != n:
            return False
            
        c = [0] * n
        c[0] = c_0
        
        for i in range(n):
            # R_i = s_i * G + c_i * P_i
            R_i = s[i] * generator + c[i] * public_keys[i]
            next_c = hash_to_int(msg_bytes, R_i)
            if i < n - 1:
                c[i+1] = next_c
            else:
                return next_c == c_0
    except Exception as e:
        print("Verify failed with exception:", e)
        return False
    return False

if __name__ == "__main__":
    # Test script to verify the logic works natively
    print("Testing Ring Signature implementation...")
    # Generate 3 users
    keys = [generate_keypair() for _ in range(3)]
    pubs = [k[1] for k in keys]
    
    msg = "This is a secret whistleblowing report!"
    print("Message:", msg)
    print("Number of users in ring:", len(pubs))
    
    signer_idx = 1 # User 2 is the signer
    sig = sign(msg, pubs, keys[signer_idx][0], signer_idx)
    
    print("\nSignature generated successfully.")
    
    is_valid = verify(msg, pubs, sig)
    print("Signature Valid?", is_valid)
    
    assert is_valid, "Signature should be valid!"
    print("All backend ring signature EC logic tests passed!")

