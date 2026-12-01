# Attacks

<!--
Complete one block per attack. Replace every ___ and every <...> with your own
answer. 

Each attack must target a DIFFERENT security requirement (SR1-SR5), and must
run in both modes:
  python3 <your_attack>.py              (normal mode: the attack should FAIL)
  python3 <your_attack>.py --insecure   (insecure mode: the attack should SUCCEED)

Running against --insecure is how you show the defence is doing the work: the
same attack that fails normally succeeds once the defence is weakened. Your
script should print clearly whether the attack succeeded or failed.
-->

---

## Attack 1: <attack1.py>
| | |
|---|---|
| Security requirement targeted | SR4: Two clients can authenticate each other -- each client can verify the identity of the other, even when the server is untrusted. |
| What the attacker achieves | When Alice looks up Bob's keys to message him, a shady server swaps Bob's public keys out for Eve's while keeping Bob's client_id. Alice ends up encrypting 'meet at 5' with Eve's X25519 key instead of Bob's, letting Eve decrypt and read the message. |
| What the attacker can do (under the threat model) | The server is untrusted and can tamper with `GET /lookup/<peer_id>` responses by returning Eve's public_info under Bob's client_id. Alice only knows Bob's genuine client_id shared out of band. |

**Running the attack**

```
python3 attack.py
python3 attack.py --insecure
```

Any set-up (which programs to start first, and in what order), or "None": None - I imported MessagingClient 

**Expected output**
- Normal mode (attack fails): `[result] ATTACK FAILED (blocked by Alice): Error in verify_contact_keys(), key hash does not match peer_id`
- Insecure mode (attack succeeds): `[result] ATTACK SUCCEEDED! Eve read Alice's secret message: 'meet at 5'`

**Defence**

| | |
|---|---|
| What stops the attack in normal mode? | `verify_contact_keys` hashes the returned Ed25519 and X25519 public keys (`SHA-256(encode_fields("client-id", ed_pub_bytes, x2_pub_bytes))`) and checks that it matches the out-of-band peer_id, as well as checking the Ed25519 signature on the key bundle. When Eve's keys are swapped in, the hash doesn't match Bob's ID and raises `SecurityError`. |
| Where (file, function, lines) | `messaging_client.py`, `verify_contact_keys`, lines 511 -> 565 |
| What `--insecure` changes to let the attack through | Wrapping the peer_id hash check and identity signature check `if not self.insecure:` makes Alice skip verification in `--insecure` mode and save whatever public_info the server returns. |

---

## Attack 2: <attack2.py>

| | |
|---|---|
| Security requirement targeted | SR2: The server can authenticate a client -- a user cannot make requests as another user. |
| What the attacker achieves | Eve sends a `GET /receive` request with `X-Client-ID` set to Bob's client_id and forged auth headers without having Bob's Ed25519 private signing key, stealing Alice's unread encrypted envelope straight from Bob's server mailbox. |
| What the attacker can do (under the threat model) | Any network attacker or registered user who knows Bob's public client_id can send HTTPS requests to `GET /receive` pretending to be Bob with fake X-Timestamp, X-Nonce, and X-Signature headers and drain Bob's mailbox so he never sees any of his mail. |

**Running the attack**

```
python3 attack2.py
python3 attack2.py --insecure
```

Any set-up (which programs to start first, and in what order), or "None": None (`attack2.py` automatically launches `messaging_server.py` in normal or `--insecure` mode, registers Alice and Bob, sends an encrypted message from Alice to Bob, and runs Eve's spoofed request).

**Expected output**
- Normal mode (attack fails): `[result] ATTACK FAILED (blocked by server with HTTP 401: Error verifying public key)`
- Insecure mode (attack succeeds): `[result] ATTACK SUCCEEDED! Stole 1 envelope(s) from Bob's inbox:` followed by the stolen envelope dictionary.

**Defence**

| | |
|---|---|
| What stops the attack in normal mode? | `get_caller` checks that X-Timestamp is within 60 seconds, checks SEEN_NONCES to block replays, rebuilds the canonical request string (method, path, SHA-256 body hash, timestamp, nonce), and verifies X-Signature against Bob's registered Ed25519 public key in USERS, rejecting invalid signatures with HTTP 401. |
| Where (file, function, lines) | `messaging_server.py`, `get_caller`, lines 293 -> 379 |
| What `--insecure` changes to let the attack through | Wrapping the timestamp, replay, and Ed25519 signature checks in `if not INSECURE:` causes the server in `--insecure` mode to accept any registered `X-Client-ID` header without verifying the signature. |
