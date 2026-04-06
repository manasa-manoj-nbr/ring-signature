import hashlib
import secrets
from Crypto.PublicKey import RSA

b = 1024
limit = 1 << b

def g(x, n, e):
    """The trapdoor permutation g_i over {0,1}^b"""
    q, r = divmod(x, n)
    if (q + 1) * n <= limit:
        return q * n + pow(r, e, n)
    else:
        return x

def g_inv(y, n, d):
    """The inverse trapdoor permutation g_i^{-1} over {0,1}^b"""
    q, r = divmod(y, n)
    if (q + 1) * n <= limit:
        return q * n + pow(r, d, n)
    else:
        return y

def E_k(x, key_bytes):
    """4-round Feistel Network with SHA512, mapping 1024 bit to 1024 bit"""
    L = x >> 512
    R = x & ((1 << 512) - 1)
    for i in range(4):
        h = hashlib.sha256()
        h.update(key_bytes)
        h.update(i.to_bytes(4, 'big'))
        h.update(R.to_bytes(64, 'big'))
        h_val = int.from_bytes(hashlib.sha512(h.digest()).digest(), 'big')
        new_L = R
        new_R = L ^ h_val
        L, R = new_L, new_R
    return (L << 512) | R

def E_inv_k(y, key_bytes):
    L = y >> 512
    R = y & ((1 << 512) - 1)
    for i in reversed(range(4)):
        h = hashlib.sha256()
        h.update(key_bytes)
        h.update(i.to_bytes(4, 'big'))
        h.update(L.to_bytes(64, 'big'))
        h_val = int.from_bytes(hashlib.sha512(h.digest()).digest(), 'big')
        new_R = L
        new_L = R ^ h_val
        L, R = new_L, new_R
    return (L << 512) | R

def generate_keypair():
    """Generates RSA-1024 keypair"""
    key = RSA.generate(1024)
    pub = {
        "n": hex(key.n)[2:],
        "e": hex(key.e)[2:]
    }
    return hex(key.d)[2:], pub

def sign(msg, public_keys, signer_priv_hex, signer_index):
    """
    RST01 Ring Signature Signer
    public_keys: list of dicts {"n": hex_str, "e": hex_str}
    signer_priv_hex: hex_str (d)
    """
    n_keys = len(public_keys)
    k_bytes = hashlib.sha256(msg.encode('utf-8')).digest()
    
    # Parse keys
    parsed_pub = [{"n": int(pk["n"], 16), "e": int(pk["e"], 16)} for pk in public_keys]
    d = int(signer_priv_hex, 16)
    
    v = secrets.randbits(1024)
    x = [0] * n_keys
    y = [0] * n_keys
    
    for i in range(n_keys):
        if i != signer_index:
            x[i] = secrets.randbits(1024)
            y[i] = g(x[i], parsed_pub[i]['n'], parsed_pub[i]['e'])
            
    v_assoc = [0] * n_keys
    v_assoc[0] = v
    
    # Forward from 0 to s-1
    for i in range(0, signer_index):
        v_assoc[i+1] = E_k(y[i] ^ v_assoc[i], k_bytes)
        
    out = [0] * n_keys
    out[n_keys - 1] = v
    
    # Backward from n-1 down to s+1
    for i in reversed(range(signer_index + 1, n_keys)):
        out[i-1] = E_inv_k(out[i], k_bytes) ^ y[i]
        
    # Solve for y[s]
    y_s = E_inv_k(out[signer_index], k_bytes) ^ v_assoc[signer_index]
    y[signer_index] = y_s
    
    # Invert the trapdoor to get x_s
    x[signer_index] = g_inv(y_s, parsed_pub[signer_index]['n'], d)
    
    return {
        "v": hex(v)[2:],
        "x": [hex(xi)[2:] for xi in x]
    }

def verify(msg, public_keys, signature):
    """
    Verify RST01 ring signature
    """
    try:
        n_keys = len(public_keys)
        k_bytes = hashlib.sha256(msg.encode('utf-8')).digest()
        parsed_pub = [{"n": int(pk["n"], 16), "e": int(pk["e"], 16)} for pk in public_keys]
        
        v = int(signature["v"], 16)
        x = [int(xi, 16) for xi in signature["x"]]
        
        if len(x) != n_keys:
            return False
            
        y = [0] * n_keys
        for i in range(n_keys):
            y[i] = g(x[i], parsed_pub[i]['n'], parsed_pub[i]['e'])
            
        # Verify the ring equation C_{k,v}(y) = v
        curr_v = v
        for i in range(n_keys):
            curr_v = E_k(y[i] ^ curr_v, k_bytes)
            
        return curr_v == v
    except Exception as e:
        print("Verify failed:", e)
        return False

if __name__ == "__main__":
    print("Testing RST01 Ring Signature implementation...")
    keys = [generate_keypair() for _ in range(3)]
    pubs = [k[1] for k in keys]
    msg = "This is a secret whistleblowing report!"
    signer_idx = 1
    
    sig = sign(msg, pubs, keys[signer_idx][0], signer_idx)
    print("Signature generated successfully.")
    
    is_valid = verify(msg, pubs, sig)
    print("Signature Valid?", is_valid)
    assert is_valid, "Signature should be valid!"
    print("All backend ring signature RSA logic tests passed!")
