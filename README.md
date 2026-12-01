# Secure Messaging System: README

<!--
HOW TO COMPLETE THIS FILE
- Replace every ___ with your own answer. 
- Keep answers short: one or two sentences is usually enough.
- "Where" means the file, the function, and the line numbers, e.g. messaging_client.py, protect_message, lines 120-138
  Check the line numbers are correct in the version you submit.
- If you have not fully met a requirement, say so and explain what is missing.
-->

---

## 1. Keys

List every key or key pair your system uses, one per row. The first row is a
worked example showing the level of detail expected; replace it with your own.

| Key | Algorithm | Long-term or short-term? | Held by | Used for | Created in (file, function, lines) |
|---|---|---|---|---|---|
| *(example)* User encryption key pair | RSA | Long-term | Each user (private); others hold the public half | Encrypting messages to this user so only the user can decrypt | messaging_client.py, create_identity, lines 00-00 |
| Key | Algorithm | Long-term or short-term? | Held by | Used for | Created in (file, function, lines) |
|---|---|---|---|---|---|
| Server TLS key pair | ECDSA (P-256) + self-signed X.509 certificate | Long-term | Server (`server.key` private; `server.crt` public and checked by clients) | Encrypting traffic between clients and the server and proving the server is real | messaging_server.py, setup_server_security, lines 191-284 |
| User signing key pair | Ed25519 | Long-term | Each user (private key in their state file; public key on the server and checked by other users) | Signing requests sent to the server and signing the user's own public keys | messaging_client.py, create_identity, lines 285-347 |
| User key-exchange key pair | X25519 | Long-term | Each user (private key in their state file; public key on the server and checked by other users) | Working out a shared secret key with another user | messaging_client.py, create_identity, lines 285-347 |
| Shared chat key | AES-256-GCM (made with HKDF-SHA256) | Long-term (saved per contact in state) | Only the two users chatting (made from their X25519 shared secret and both client IDs) | Locking and checking messages so only the two users can read or change them | messaging_client.py, agree_key, lines 567-605 |

---

## 2. Security requirements

For each requirement, explain in one or two sentences how your design meets it, then point to the code that does it. 
If you did not fully meet it, say what is missing instead.

### SR1: Secure channel to the server
> Traffic between a client and the server is confidential and cannot be modified undetected, and a client can tell it is talking to the genuine server rather than an impostor.

| | |
|---|---|
|---|---|
| How your design meets this | The server wraps its connection in TLS using its own certificate and private key (`server.crt` and `server.key`). Clients connect using `https://` and check `server.crt` on every request so they reject any fake server. |
| Where (file, function, lines) | messaging_server.py, setup_server_security, lines 191-284; messaging_client.py, server_options, lines 388-405 |

### SR2: The server can authenticate a client
> A user cannot make requests as another user.

| | |
|---|---|
| How your design meets this | Every request sends the user's `X-Client-ID`, a timestamp (must be within 60 seconds), a one-time random nonce, and an Ed25519 signature over the request method, path, body hash, timestamp, and nonce. The server checks this signature using the user's saved public key and blocks replayed or fake requests. |
| Where (file, function, lines) | messaging_client.py, auth_headers, lines 407-453; messaging_server.py, get_caller, lines 293-379 |

### SR3: Two clients establish a shared secret key
> Two clients can establish a shared secret key that the server, and anyone else, cannot learn.

| | |
|---|---|
| How your design meets this | Each client mixes its own private X25519 key with the other person's verified public X25519 key and turns the result into a 32-byte key using HKDF-SHA256. Because private keys never leave the users' machines, the server cannot work out the shared key. |
| Where (file, function, lines) | messaging_client.py, create_identity, lines 285-347; messaging_client.py, agree_key, lines 567-605 |

### SR4: Two clients can authenticate each other
> Each client can verify the identity of the other.

| | |
|---|---|
| How your design meets this | A user's `client_id` is the SHA-256 hash of their two public keys shared directly outside the app, so `verify_contact_keys` checks that the keys returned by the server actually hash to that `peer_id` and have a valid signature. Once checked, the shared chat key is tied to both users' IDs. |
| Where (file, function, lines) | messaging_client.py, create_identity, lines 285-347; messaging_client.py, verify_contact_keys, lines 511-565 |

### SR5: Message confidentiality and integrity
> Message contents are confidential and their integrity is protected against both a network attacker and a curious server. Only the two clients, and not the server, can read or alter the message contents undetected.

| | |
|---|---|
| How your design meets this | Messages are encrypted with AES-256-GCM using a fresh 12-byte random nonce and extra checked data containing the sender ID, receiver ID, and message number (`seq`). The server only ever sees encrypted text, and any tampering or replayed message fails the tag or sequence number check. |
| Where (file, function, lines) | messaging_client.py, send_message, lines 607-652; messaging_client.py, unprotect_message, lines 677-733 |

### What `--insecure` changes (Part 2)
- **Client (`messaging_client.py`, `verify_contact_keys`, lines 546-558):** Skips checking that a contact's public keys match their `client_id` hash and skips checking their key signature (`if not self.insecure:`).
- **Server (`messaging_server.py`, `get_caller`, lines 322-377):** Skips checking the request timestamp, nonce replay list, and Ed25519 signature (`if not INSECURE:`), trusting `X-Client-ID` on its own.

---

---
