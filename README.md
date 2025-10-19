
# End-to-End Encrypted Chat  
**By Robin Singh (Student ID: 239439320)**

## What This Project Does
This project is a **simple chat system** that shows how **encryption works** between two people (like Alice and Bob).  
It means that when Alice sends a message to Bob, **nobody else (not even the server)** can read it.

There are three parts:
1. **Server** – works like a postman. It delivers messages but can’t read them.  
2. **Client (Sender)** – sends encrypted messages.  
3. **Client (Receiver)** – receives and decrypts messages.

---

##  How It Works (Step by Step)

### 1. When the program starts
- Each client (like Alice or Bob) creates **two keys**:
  - A **private key** (kept secret)
  - A **public key** (shared with everyone)
- The public key is sent to the **server**, so others can find it.

### 2. Starting a Chat
- When Alice wants to talk to Bob, she asks the server for Bob’s public key.  
- She then creates a **random secret key** (called an AES key).  
- This AES key is locked (encrypted) using Bob’s public key and sent to him through the server.  
- The server can see only **encrypted data**, not the real key or message.

### 3. Sending Messages
- Now both Alice and Bob share the same secret AES key.
- Every message is **encrypted using AES** before sending.
- The server only forwards the encrypted text — it **can’t understand** it.

### 4. Receiving Messages
- When Bob gets the message, his program **decrypts** it using the AES key.
- Bob first sees the **encrypted text**, then the **real message** after decryption.
- Each message (both ciphertext and plaintext) is saved in a file called `messages.json`.

---

##  What Each File Does

| File Name | What It Does |
|------------|---------------|
| `server.py` | Forwards messages between users. Can’t read them. |
| `client.py` | Lets users send and receive encrypted messages. |
| `requirements.txt` | Lists the package needed (only `pycryptodome`). |
| `messages.json` | Stores messages for each user (both encrypted and real text). |

---

##  How It All Connects
- The **server** just sits in the middle and forwards data.
- The **clients** do all the real work — generating keys, encrypting, and decrypting.
- This shows what happens in **End-to-End Encryption (E2EE)** used by WhatsApp or Signal, but in a simple, easy-to-understand way.

---

##  Why I Made It
I made this project to understand **how encryption keeps messages private**.  
Even if someone hacks the server, they will only see **random symbols**, not the actual message.  
This project helped me learn about **RSA**, **AES**, and **how real-world chat apps protect user privacy**.
