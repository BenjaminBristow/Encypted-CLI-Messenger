"""
When Alice looks up Bob's keys to message him, a shady server swaps Bob's public keys out for Eve's while keeping Bob's client ID. 
In normal mode, Alice hashes the keys she gets back, sees they don't match Bob's ID, and blocks the send. 
In --insecure mode, she skips that check, encrypts 'meet at 5' with Eve's key by mistake, and Eve decrypts and reads it.
"""

import os
import sys
import tempfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from messaging_client import MessagingClient, SecurityError, b64d, encode_fields

def main():
    # check if user ran 'python3 attack.py --insecure'
    insecure = "--insecure" in sys.argv
    mode = "INSECURE" if insecure else "NORMAL"
    print(f" ====== Attack 1: Returning the attacker's pub-info instead of Bob [MODE: '{mode}'] ===== ")

    # create a temp folder so state files dont clutter dictionary
    with tempfile.TemporaryDirectory() as tempdir:
        alice = MessagingClient("localhost", 8443, os.path.join(tempdir, "alice.state"), name="alice", insecure=insecure)
        bob = MessagingClient("localhost", 8443, os.path.join(tempdir, "bob.state"), name="bob")
        eve = MessagingClient("localhost", 8443, os.path.join(tempdir, "eve.state"), name="eve")

        print(f"Alice ID: {alice.client_id[:16]}...")
        print(f"Bob ID:   {bob.client_id[:16]}...")
        print(f"Eve ID:   {eve.client_id[:16]}...")

        captured_envelopes = [] # store any encrypted envelopes Alice sends so Eve can grab it

        def malicious_server(method, path, body=None, authenticated=True):
            # when Alice looks up Bob, swap Bob's public_info for Eve's keys
            if method == "GET" and path == f"/lookup/{bob.client_id}":
                return {
                    "client_id": bob.client_id,
                    "name": "bob",
                    "public_info": eve.public_info(),
                }

            # when Alice sends the encrypted message, capture the envelope
            if method == "POST" and path == "/send":
                captured_envelopes.append(body)
                return {"status": "ok"}

            raise RuntimeError(f"Unexpected request: {method} {path}")

        # point Alice's network calls at our malicious server function
        alice._request = malicious_server 

        # 1. Alice tries to message Bob (triggering lookup -> verify -> agree -> encrypt)
        message = "meet at 5"
        try:
            alice.send_message(bob.client_id, message)
        except SecurityError as e:
            print(f"[result] ATTACK FAILED (blocked by Alice): {e}")
            return

        # 2. If we reach here, Alice trusted Eve's swapped keys and sent the envelope
        envelope = captured_envelopes[0]

        # 3. Eve computes the shared secret using her private key + Alice's public key
        alice_x2_pub = X25519PublicKey.from_public_bytes(b64d(alice.public_info()["x2_pub_bytes"]))
        shared_secret = eve.x2_priv_key.exchange(alice_x2_pub)

        # derive the exact same HKDF key Alice derived (bound to Alice and Bob's IDs)
        ids = sorted([alice.client_id, bob.client_id])
        symmetric_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=encode_fields("shared-key", ids[0], ids[1]),
        ).derive(shared_secret)

        # decrypt the ciphertext with AES-GCM using the envelope's nonce and AAD
        aad = encode_fields("msg", alice.client_id, bob.client_id, str(envelope["seq"]))
        plaintext = AESGCM(symmetric_key).decrypt(
            b64d(envelope["nonce"]),
            b64d(envelope["ciphertext"]),
            aad,
        ).decode("utf-8")

        print(f"[result] ATTACK SUCCEEDED! Eve read Alice's secret message: {plaintext!r}")


if __name__ == "__main__":
    main()