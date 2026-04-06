from flask import Flask, request, jsonify
from flask_cors import CORS
from ring_signature_rsa import generate_keypair, sign, verify
import base64
import json

app = Flask(__name__)
CORS(app) # allow frontend to connect

# IN-MEMORY DATABASE
# 1. Registered Eligible Voters
eligible_voters = []
authorized_ring_public_keys = []

# 2. Unregistered Outsiders (For attacking scenarios)
outsiders = []

# 3. Cast Votes
votes_db = []

@app.route('/api/setup-election', methods=['POST'])
def setup_election():
    """Initializes the election keys (Step 1 and 2 mapping)"""
    global eligible_voters, authorized_ring_public_keys, outsiders, votes_db
    
    if len(eligible_voters) > 0:
        return jsonify({"success": True, "message": "Already initialized"})
        
    local_ev = []
    local_arpk = []
    local_out = []
    local_votes_db = []
    
    # Generate 5 Authorized Voters
    for i in range(5):
        priv, pub = generate_keypair()
        local_ev.append({
            "id": f"voter_{i+1}",
            "name": f"Eligible Voter {i+1}",
            "public_key": pub,
            "private_key": priv # Sent to UI strictly for "Wallet Browser Simulation"
        })
        local_arpk.append(pub)
        
    # Generate 1 Malicious Outsider
    priv_out, pub_out = generate_keypair()
    local_out.append({
        "id": "outsider_1",
        "name": "Unauthorized Outsider",
        "public_key": pub_out,
        "private_key": priv_out
    })
    
    # Atomically assign to prevent threading race conditions
    if len(eligible_voters) == 0:
        eligible_voters = local_ev
        authorized_ring_public_keys = local_arpk
        outsiders = local_out
        votes_db = local_votes_db
    
    return jsonify({"success": True})

@app.route('/api/election-data', methods=['GET'])
def get_election_data():
    """Returns the frontend simulation elements"""
    return jsonify({
        "voters": eligible_voters,
        "outsiders": outsiders,
        "authorized_ring": authorized_ring_public_keys,
        "votes": votes_db
    })

# --- SIMULATED CLIENT SIDE WALLET ---
@app.route('/api/local-wallet/sign', methods=['POST'])
def local_wallet_sign():
    """
    Acts as a proxy for what a Browser Plugin/Wallet would do in Javascript.
    Takes the pure mathematically private key, vote, and ring, and produces a signature.
    """
    data = request.json
    vote = data.get('vote')
    private_key = data.get('private_key')
    
    # Normally, the wallet checks providing a ring array, we'll try to blend it onto the authorized ring.
    # Our ring library needs to know the index of our private key in the ring.
    # But if it's an outsider, they aren't IN the ring! 
    # To mathematically generate the signature *attempting* to hack the authorized ring:
    ring_to_use = list(authorized_ring_public_keys)
    
    # Find index of the given private key's corresponding public key.
    # NOTE: The public key is derived from the private key mathematically in `ring_signature.py`.
    # For sake of simplification of finding index:
    idx = -1
    for i, v in enumerate(eligible_voters):
        if v["private_key"] == private_key:
            idx = i
            break
            
    # If outsider is signing, they append their public key to the ring? Or they just forge an index?
    # If we pass an invalid index mapping into our specific AOS generator, it will assert fail locally.
    # To properly simulate the outsider scenario, the outsider uses a completely fake ring holding their key, 
    # OR they try to generate a signature for the valid ring but fail.
    # If passing idx=0 for outsider, `assert (priv_key * G) == public_keys[0]` inside `sign()` will fail!
    # So we must bypass the assertion in backend/ring_signature.py OR simply handle it gracefully.
    
    # Wait, our `ring_signature.py` restricts signing if public_keys[index] != priv_key*G.
    # So we will let the outsider build a signature on a malformed ring where they swap in their own pubkey to pass the wallet assertion!
    if idx == -1:
        # Outsider! They substitute index 0 with their own public key to force the algorithm to output *a* valid signature.
        # But this signature will fail verification on the SERVER because the server forces the true authorized ring.
        ring_to_use[0] = outsiders[0]["public_key"]
        idx = 0

    try:
        signature = sign(vote, ring_to_use, private_key, idx)
        return jsonify({
            "success": True, 
            "signature": signature,
            "process_logs": [
                "Loaded local private key.",
                f"Assembled ring of {len(ring_to_use)} public keys.",
                f"Calculated random symmetric key 'k' from vote payload.",
                f"Generated random x values for {len(ring_to_use)-1} other ring members.",
                "Solved the cyclic ring equation to deduce required y value for signer.",
                "Used RSA trapdoor (private key) to invert y and generate final x value."
            ]
        })
    except Exception as e:
        return jsonify({"error": str(e), "process_logs": ["Wallet Signing Failed: " + str(e)]}), 400


# --- ACTUAL SECURE ELECTION ENDPOINTS ---
@app.route('/api/submit-vote', methods=['POST'])
def submit_vote():
    """
    The secure backend endpoint.
    Verifies that the incoming signature is mathematically valid for the AUTHORIZED Ring.
    """
    data = request.json
    vote = data.get('vote')
    signature = data.get('signature')
    
    if not vote or not signature:
        return jsonify({"error": "Missing payload"}), 400
        
    # BACKEND STRICT VALIDATION (Step 7: Security Rules)
    is_valid = verify(vote, authorized_ring_public_keys, signature)
    
    if is_valid:
        # Record successful vote
        vote_record = {
            "id": len(votes_db) + 1,
            "vote_value": vote,
            "verified": True
        }
        votes_db.append(vote_record)
        return jsonify({
            "success": True, 
            "message": "Signature Verified. Vote cast anonymously.",
            "process_logs": [
                "Received payload containing vote and ring signature.",
                f"Constructing verification ring with {len(authorized_ring_public_keys)} authorized public keys.",
                "Computing y_i = g_i(x_i) using RSA public exponents...",
                "Evaluating the permutation combination C_{k,v}(y_1, ..., y_n).",
                "Recomputed v matches provided v. Signature is mathematically valid!",
                "Signer identity remains perfectly hidden within the ring."
            ]
        })
    else:
        # Cryptographic Rejection
        return jsonify({
            "success": False, 
            "error": "Access Denied: The cryptographic signature provided was forged or originates from an unauthorized outsider.",
            "process_logs": [
                "Received payload containing vote and ring signature.",
                f"Constructing verification ring with {len(authorized_ring_public_keys)} authorized public keys.",
                "Verification Failed: Evaluating the ring equation C_{k,v} DOES NOT wrap back to starting v.",
                "The signature was not generated by anyone holding a private key for the authorized public keys."
            ]
        }), 403

if __name__ == '__main__':
    app.run(port=5000, debug=True)
