# Reliable UDP Protocol (Selective Repeat ARQ)

Byte-transparent, streaming reliable file transfer over IPv4 UDP (`SOCK_DGRAM`) using **Selective Repeat ARQ**, a 9-byte binary `struct` header (`!BII`), `CRC32` checksums, and adaptive RTT/RTO timeouts.

## Files
* `client_arq.py` — Selective Repeat sender (reads binary stream from `stdin`).
* `server_arq.py` — Receiver & out-of-order reassembler (writes binary stream to `stdout`).

## Usage

### 1. Generate Test File (Client)
```bash
# 100 MB (Tests 2–4) or count=1000 for 1000 MB (Test 1)
dd if=/dev/urandom of=randomfile bs=1M count=100
md5sum randomfile
```

### 2. Start Server (Receiver)
```bash
time python3 server_arq.py 0.0.0.0 7777 > received_file
```

### 3. Run Client (Sender)
```bash
cat randomfile | python3 client_arq.py 10.33.22.208 7777
```

### 4. Verify Integrity (Server)
```bash
md5sum received_file
```

## Packet Header (`!BII` — 9 Bytes)
* **Type (`1B`):** `1`=SYN, `2`=SYN-ACK, `3`=DATA, `4`=ACK, `5`=FIN, `6`=FIN-ACK
* **Seq (`4B`):** 32-bit unsigned sequence number
* **CRC32 (`4B`):** Checksum over header + payload ($\le 1400\text{ B}$)