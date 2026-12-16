import socket
import struct
import sys
import time
import signal
import zlib

# Packet types (must match client_arq.py)
TYPE_SYN = 1
TYPE_SYN_ACK = 2
TYPE_DATA = 3
TYPE_ACK = 4
TYPE_FIN = 5
TYPE_FIN_ACK = 6

# Binary header: ! = network big-endian, B = type (1B), I = seq (4B), I = crc32 (4B)
HEADER_FMT = "!BII"
HEADER_SIZE = struct.calcsize(HEADER_FMT)

running = True


def handle_sigint(signum, frame):
    """Handle Ctrl+C gracefully."""
    global running
    running = False
    sys.stderr.write("\nServer interrupted. Exiting.\n")
    sys.exit(1)


def pack_packet(pkt_type: int, seq_num: int, payload: bytes = b"") -> bytes:
    """Serialize header + payload with CRC32 integrity check."""
    header_wo_crc = struct.pack("!BI", pkt_type, seq_num)
    crc = zlib.crc32(header_wo_crc + payload) & 0xFFFFFFFF
    return struct.pack(HEADER_FMT, pkt_type, seq_num, crc) + payload


def unpack_packet(raw: bytes):
    """Validate CRC32 and unpack header + payload. Returns None if corrupted."""
    if len(raw) < HEADER_SIZE:
        return None
    pkt_type, seq_num, recv_crc = struct.unpack(HEADER_FMT, raw[:HEADER_SIZE])
    payload = raw[HEADER_SIZE:]
    calc_crc = zlib.crc32(struct.pack("!BI", pkt_type, seq_num) + payload) & 0xFFFFFFFF
    if recv_crc != calc_crc:
        return None
    return pkt_type, seq_num, payload


def run_server(bind_ip: str, bind_port: int):
    signal.signal(signal.SIGINT, handle_sigint)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Increase OS UDP buffers to absorb high-speed bursts without kernel drops
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    sock.bind((bind_ip, bind_port))

    stdout_stream = sys.stdout.buffer
    client_addr = None
    expected_seq = 1
    ooo_buffer = {}  # Out-of-order buffer: {seq_num: payload_bytes}

    while running:
        try:
            raw, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue

        parsed = unpack_packet(raw)
        if not parsed:
            # Corrupted packet (CRC mismatch) -> drop silently; sender will retransmit
            continue

        pkt_type, seq_num, payload = parsed

        # --- PHASE 1: CONNECTION INITIATION (SYN -> SYN-ACK) ---
        if pkt_type == TYPE_SYN:
            client_addr = addr
            expected_seq = 1
            ooo_buffer.clear()
            sock.sendto(pack_packet(TYPE_SYN_ACK, 0), addr)
            continue

        # Ignore packets from unknown senders before handshake
        if client_addr is None or addr != client_addr:
            continue

        # --- PHASE 2: RELIABLE DATA RECEPTION & REASSEMBLY ---
        if pkt_type == TYPE_DATA:
            # Always acknowledge valid DATA packets (even duplicates whose ACK was lost)
            sock.sendto(pack_packet(TYPE_ACK, seq_num), addr)

            if seq_num == expected_seq:
                stdout_stream.write(payload)
                expected_seq += 1
                # Flush any consecutive out-of-order packets now unblocked
                while expected_seq in ooo_buffer:
                    stdout_stream.write(ooo_buffer.pop(expected_seq))
                    expected_seq += 1
            elif seq_num > expected_seq:
                # Future packet arrived early -> store until missing gap arrives
                if seq_num not in ooo_buffer:
                    ooo_buffer[seq_num] = payload

        # --- PHASE 3: CONNECTION RELEASE (FIN -> FIN-ACK) ---
        elif pkt_type == TYPE_FIN:
            if seq_num == expected_seq and not ooo_buffer:
                stdout_stream.flush()
                fin_ack = pack_packet(TYPE_FIN_ACK, seq_num)
                sock.sendto(fin_ack, addr)

                # Brief TIME_WAIT drain in case FIN-ACK is lost on the return path
                sock.settimeout(0.2)
                drain_deadline = time.monotonic() + 1.5
                while running and time.monotonic() < drain_deadline:
                    try:
                        retry_raw, retry_addr = sock.recvfrom(2048)
                        retry_parsed = unpack_packet(retry_raw)
                        if (
                            retry_parsed
                            and retry_addr == client_addr
                            and retry_parsed[0] == TYPE_FIN
                        ):
                            sock.sendto(fin_ack, addr)
                    except socket.timeout:
                        break
                break

    stdout_stream.flush()
    sock.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.stderr.write(f"Usage: python3 {sys.argv[0]} <bind_ip> <port>\n")
        sys.exit(1)
    run_server(sys.argv[1], int(sys.argv[2]))