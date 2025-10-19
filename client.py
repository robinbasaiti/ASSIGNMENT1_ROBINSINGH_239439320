
"""
E2EE Chat - Client (Sender or Receiver)
- Each client generates (or reuses) an RSA key pair.
- On start: registers public key with server.
- Sender can start a chat with a receiver:
    * Asks for receiver's public key.
    * Generates a random AES session key, encrypts it with receiver's RSA public key,
      and sends to receiver via server.
- Messages are encrypted with AES-GCM using the session key.
- The receiver prints the encrypted message first, then the decrypted plaintext.
- Both sides log messages to messages.json with ciphertext + plaintext.
"""

import os
import json
import socket
import threading
import base64
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes

HOST = "127.0.0.1"
PORT = 5000  # must match server

# Where we store keys and logs (local folder per user)
def user_dir(user):
    d = os.path.join(os.getcwd(), f"data_{user}")
    os.makedirs(d, exist_ok=True)
    return d

def read_or_create_rsa(user):
    """Create a 2048-bit RSA keypair on first run; reuse later."""
    d = user_dir(user)
    prv_path = os.path.join(d, "private.pem")
    pub_path = os.path.join(d, "public.pem")
    if not os.path.exists(prv_path):
        key = RSA.generate(2048)
        with open(prv_path, "wb") as f:
            f.write(key.export_key("PEM"))
        with open(pub_path, "wb") as f:
            f.write(key.publickey().export_key("PEM"))
    # Load
    with open(prv_path, "rb") as f:
        private_key = RSA.import_key(f.read())
    with open(pub_path, "rb") as f:
        public_key_pem = f.read().decode("utf-8")
    return private_key, public_key_pem

def append_log(user, entry):
    """Append an entry to messages.json (created if missing)."""
    d = user_dir(user)
    path = os.path.join(d, "messages.json")
    data = []
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = []
    data.append(entry)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def send_json(conn, data):
    conn.sendall((json.dumps(data) + "\n").encode("utf-8"))

class Client:
    def __init__(self, user):
        self.user = user
        self.private_key, self.public_key_pem = read_or_create_rsa(user)
        self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.session_keys = {}  # peer -> AES key bytes
        self.running = True

    def connect(self):
        self.conn.connect((HOST, PORT))
        # Register on server
        send_json(self.conn, {"type":"register","user":self.user,"public_key_pem":self.public_key_pem})

    def get_public_key(self, peer):
        # Ask server for peer public key
        send_json(self.conn, {"type":"get_public_key","user":peer})

    def send_session_key(self, peer, peer_public_pem):
        # Generate AES-256 session key
        aes_key = get_random_bytes(32)
        # Encrypt session key with peer's RSA public key (OAEP)
        peer_pub = RSA.import_key(peer_public_pem.encode("utf-8"))
        rsa = PKCS1_OAEP.new(peer_pub)
        cipherkey = rsa.encrypt(aes_key)
        # Remember locally
        self.session_keys[peer] = aes_key
        # Send through server (ciphertext only)
        send_json(self.conn, {
            "type":"session_key",
            "from": self.user,
            "to": peer,
            "ciphertext": base64.b64encode(cipherkey).decode("utf-8")
        })
        print(f"[{self.user}] Sent AES session key to {peer} (server only sees ciphertext).")

    def send_message(self, peer, text):
        key = self.session_keys.get(peer)
        if not key:
            print(f"[{self.user}] No session key for {peer}. Start chat first.")
            return
        # AES-GCM encryption
        cipher = AES.new(key, AES.MODE_GCM)  # random nonce auto-generated
        ciphertext, tag = cipher.encrypt_and_digest(text.encode("utf-8"))
        payload = {
            "type": "message",
            "from": self.user,
            "to": peer,
            "nonce": base64.b64encode(cipher.nonce).decode("utf-8"),
            "tag": base64.b64encode(tag).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        }
        send_json(self.conn, payload)
        print(f"[{self.user}] SENT (encrypted): {payload['ciphertext'][:60]}...")
        append_log(self.user, {
            "direction":"sent",
            "peer":peer,
            "ciphertext": payload["ciphertext"],
            "plaintext": text
        })

    def recv_loop(self):
        buffer = ""
        while self.running:
            data = self.conn.recv(4096)
            if not data:
                break
            buffer += data.decode("utf-8")
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                if not line.strip():
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    print(f"[{self.user}] Bad JSON: {line[:120]}")
                    continue

                mtype = msg.get("type")
                if mtype == "register_ok":
                    print(f"[{self.user}] Registered with server.")
                    continue

                if mtype == "public_key":
                    # Server responds with peer public key; if starting chat, encrypt and send session key
                    peer = msg.get("user")
                    pub_pem = msg.get("public_key_pem")
                    if not pub_pem:
                        print(f"[{self.user}] Peer '{peer}' has no registered public key yet.")
                    else:
                        self.send_session_key(peer, pub_pem)
                    continue

                if mtype == "session_key" and msg.get("to") == self.user:
                    # Decrypt AES key with our private RSA
                    rsa = PKCS1_OAEP.new(self.private_key)
                    enc = base64.b64decode(msg["ciphertext"])
                    try:
                        aes_key = rsa.decrypt(enc)
                        peer = msg.get("from")
                        self.session_keys[peer] = aes_key
                        print(f"[{self.user}] Received AES session key from {peer}.")
                    except ValueError:
                        print(f"[{self.user}] Failed to decrypt session key.")
                    continue

                if mtype == "message" and msg.get("to") == self.user:
                    peer = msg.get("from")
                    # Show encrypted first
                    print(f"[{self.user}] RECEIVED (ciphertext): {msg['ciphertext'][:60]}...")
                    # Decrypt
                    key = self.session_keys.get(peer)
                    if not key:
                        print(f"[{self.user}] No session key for {peer}. Cannot decrypt.")
                        continue
                    nonce = base64.b64decode(msg["nonce"])
                    tag = base64.b64decode(msg["tag"])
                    ciphertext = base64.b64decode(msg["ciphertext"])
                    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
                    try:
                        plaintext = cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")
                    except ValueError:
                        plaintext = "[DECRYPTION FAILED]"
                    print(f"[{self.user}] Decrypted (plaintext): {plaintext}")
                    append_log(self.user, {
                        "direction":"received",
                        "peer":peer,
                        "ciphertext": msg["ciphertext"],
                        "plaintext": plaintext
                    })
                    continue

                if mtype == "error":
                    print(f"[{self.user}] SERVER ERROR: {msg.get('error')}")
                    continue

    def start(self):
        self.connect()
        threading.Thread(target=self.recv_loop, daemon=True).start()

    def close(self):
        self.running = False
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        self.conn.close()


def interactive_mode(user):
    """
    CLI:
    - /chat <peer> : start a chat by fetching peer public key and sending AES key
    - /send <peer> <message...> : send encrypted message
    - /quit : exit
    """
    c = Client(user)
    c.start()
    try:
        while True:
            cmd = input().strip()
            if not cmd:
                continue
            if cmd == "/quit":
                break
            if cmd.startswith("/chat "):
                _, peer = cmd.split(" ", 1)
                c.get_public_key(peer.strip())
                continue
            if cmd.startswith("/send "):
                parts = cmd.split(" ", 2)
                if len(parts) < 3:
                    print("Usage: /send <peer> <message>")
                    continue
                _, peer, message = parts
                c.send_message(peer.strip(), message)
                continue
            print("Commands: /chat <peer>, /send <peer> <message>, /quit")
    except KeyboardInterrupt:
        pass
    finally:
        c.close()


if __name__ == "__main__":
    # Ask user for a username
    print("Enter your username: ", end="", flush=True)
    name = input().strip()
    if not name:
        print("Username is required.")
    else:
        print(f"[{name}] Commands: /chat <peer>, /send <peer> <message>, /quit")
        interactive_mode(name)
