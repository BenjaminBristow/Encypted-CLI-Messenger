"""
Eve tries to steal Bob's messages by sending a GET /receive request with Bob's X-Client-ID and fake auth headers, even though she doesn't have Bob's private signing key. 
In normal mode, the server verifies the Ed25519 signature and rejects her with a 401. 
In --insecure mode, the server skips signature verification and hands over Alice's encrypted envelope straight from Bob's mailbox.
"""

import os
import subprocess
import sys
import tempfile
import time
import requests

from messaging_client import MessagingClient


def wait_for_server(timeout=5.0):
    # keep pinging the server until it finishes starting up and accepts HTTPS connections
    deadline = time.time() + timeout
    while time.time() < deadline:
        # wait until setup_server_security() has finished creating server.crt on disk
        if not os.path.exists("server.crt"):
            time.sleep(0.1)
            continue
        try:
            # any HTTP response (even a 404) means the server is up and listening
            requests.get("https://localhost:8443/", verify="server.crt", timeout=0.5)
            return
        except (OSError, requests.exceptions.RequestException):
            # server isn't quite ready yet, wait a tiny bit and try again
            time.sleep(0.1)
    raise RuntimeError("server didn't start in time")

def main():
    # check if --insecure was passed on the command line
    insecure = "--insecure" in sys.argv
    mode = "INSECURE" if insecure else "NORMAL"
    print(f"=== Attack 2: Mailbox Theft via Request Spoofing (SR2) [{mode} MODE] ===")

    # build the command to start the real server in the background
    server_cmd = [sys.executable, "messaging_server.py"]
    if insecure:
        server_cmd.append("--insecure")

    # launch the server and hide its HTTP logs so our terminal output stays clean
    server_proc = subprocess.Popen(
        server_cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        # wait until port 8443 is actually ready before trying to register users
        wait_for_server()

        # use a temp folder so alice.state and bob.state get deleted automatically afterwards
        with tempfile.TemporaryDirectory() as tmpdir:
            # create Alice and Bob and register both of them with the server
            alice = MessagingClient("localhost", 8443, os.path.join(tmpdir, "alice.state"), name="alice")
            bob = MessagingClient("localhost", 8443, os.path.join(tmpdir, "bob.state"), name="bob")
            alice.connect()
            bob.connect()

            print(f"Alice ID: {alice.client_id[:16]}...")
            print(f"Bob ID:   {bob.client_id[:16]}...")

            # Alice sends an encrypted message to Bob, leaving it waiting in Bob's server inbox
            alice.send_message(bob.client_id, "secret message for bob")
            print("Alice sent an encrypted message to Bob's mailbox.")

            # Eve doesn't have Bob's private key, so she just puts Bob's ID in the header
            # and makes up fake timestamp, nonce, and signature values
            forged_headers = {
                "X-Client-ID": bob.client_id,
                "X-Timestamp": str(int(time.time())),
                "X-Nonce": "forged-nonce-123",
                "X-Signature": "ZmFrZV9zaWduYXR1cmU=",
            }

            # Eve sends GET /receive pretending to be Bob to try and drain his mailbox
            print("Eve requesting Bob's mailbox with forged auth headers...")
            resp = requests.get(
                "https://localhost:8443/receive",
                headers=forged_headers,
                verify="server.crt",
                timeout=5,
            )

            # 200 means the server believed Eve was Bob and handed over his messages
            if resp.status_code == 200:
                envelopes = resp.json().get("envelopes", [])
                print(f"[result] ATTACK SUCCEEDED! Stole {len(envelopes)} envelope(s) from Bob's inbox:")
                print(envelopes[0])
            else:
                # 401 means get_caller caught the fake signature and blocked Eve
                error_msg = resp.json().get("error", resp.text)
                print(f"[result] ATTACK FAILED (blocked by server with HTTP {resp.status_code}: {error_msg})")

    finally:
        # always kill the background server when we're done so port 8443 isn't left open
        server_proc.terminate()
        server_proc.wait(timeout=5)


if __name__ == "__main__":
    main()