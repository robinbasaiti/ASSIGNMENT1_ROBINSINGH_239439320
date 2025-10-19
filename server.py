
"""
E2EE Chat - Server
- Runs on localhost, listens for client connections.
- Stores public keys registered by clients.
- Forwards encrypted payloads (session keys + messages) without reading content.
- Logs ONLY ciphertext it forwards (to show server cannot read messages).
"""

import socket
import threading
import json
import base64

HOST = "127.0.0.1"
PORT = 5000 

# Maps username -> connection socket
clients = {}

# Maps username -> PEM public key string
public_keys = {}

# Thread-safe print
print_lock = threading.Lock()

def log(msg):
    with print_lock:
        print(msg, flush=True)

def send_json(conn, data):
    # Each message is sent as a single line JSON
    conn.sendall((json.dumps(data) + "\n").encode("utf-8"))

def handle_client(conn, addr):
    buffer = ""
    user = None
    try:
        while True:
            data = conn.recv(4096)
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
                    log(f"[SERVER] Bad JSON from {addr}: {line[:120]}")
                    continue

                mtype = msg.get("type")

                # 1) Registration: store username + public key
                if mtype == "register":
                    user = msg.get("user")
                    pub = msg.get("public_key_pem")
                    if not user or not pub:
                        send_json(conn, {"type":"error","error":"missing user/public_key_pem"})
                        continue
                    public_keys[user] = pub
                    clients[user] = conn
                    log(f"[SERVER] Registered user '{user}' from {addr}.")
                    # reply with success
                    send_json(conn, {"type":"register_ok"})
                    continue

                # 2) Request for a user's public key
                if mtype == "get_public_key":
                    target = msg.get("user")
                    pub = public_keys.get(target)
                    send_json(conn, {"type":"public_key","user":target,"public_key_pem":pub})
                    continue

                # 3) Session key forwarding (ciphertext only)
                if mtype == "session_key":
                    # Log encrypted bytes (server cannot decrypt)
                    log(f"[SERVER] Forwarding session key (ciphertext) from {msg.get('from')} to {msg.get('to')}")
                    log(f"          ciphertext (base64) = {msg.get('ciphertext')[:80]}...")
                    target = msg.get("to")
                    target_conn = clients.get(target)
                    if target_conn:
                        send_json(target_conn, msg)  # forward as-is
                    else:
                        log(f"[SERVER] WARNING: target '{target}' not connected.")
                    continue

                # 4) Encrypted message forwarding
                if mtype == "message":
                    log(f"[SERVER] Forwarding message (ciphertext) from {msg.get('from')} to {msg.get('to')}")
                    log(f"          nonce={msg.get('nonce')[:16]}.. tag={msg.get('tag')[:16]}.. ciphertext={msg.get('ciphertext')[:80]}...")
                    target = msg.get("to")
                    target_conn = clients.get(target)
                    if target_conn:
                        send_json(target_conn, msg)  # forward as-is
                    else:
                        log(f"[SERVER] WARNING: target '{target}' not connected.")
                    continue

                send_json(conn, {"type":"error","error":"unknown message type"})
    finally:
        # Cleanup on disconnect
        if user and clients.get(user) is conn:
            del clients[user]
            log(f"[SERVER] User '{user}' disconnected.")
        conn.close()

def main():
    log(f"[SERVER] Starting on {HOST}:{PORT}")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(5)
    log("[SERVER] Waiting for clients...")
    try:
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
    except KeyboardInterrupt:
        log("\n[SERVER] Shutting down.")
    finally:
        s.close()

if __name__ == "__main__":
    main()
