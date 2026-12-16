import socket
import struct
import sys
import time
import signal
import zlib

# Packet types
TYPE_SYN = 1
TYPE_SYN_ACK = 2
TYPE_DATA = 3
TYPE_ACK = 4
TYPE_FIN = 5
TYPE_FIN_ACK = 6

# Binary header: ! = network big-endian, B = type (1B), I = seq (4B), I = crc32 (4B)
HEADER_FMT = "!BII"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
CHUNK_SIZE = 1400       # Fits inside 1500B Ethernet MTU (1400 + 9 + 28 IP/UDP = 1437B)
WINDOW_SIZE = 1024      # Large enough to fill 1000ms RTT pipe for Grade 1.0

running = True


def handle_sigint(signum, frame):
    """Handle Ctrl+C gracefully."""
    global running
    running = False
    sys.stderr.write("\nClient interrupted. Exiting.\n")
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


def run_client(server_ip: str, server_port: int):
    signal.signal(signal.SIGINT, handle_sigint)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Increase OS UDP buffers to prevent kernel-level packet drops at 100 Mbps
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    target = (server_ip, server_port)

    # --- PHASE 1: CONNECTION INITIATION (SYN / SYN-ACK) ---
    syn_pkt = pack_packet(TYPE_SYN, 0)
    srtt = 0.05
    rttvar = 0.025
    rto = 0.2

    while running:
        t_send = time.monotonic()
        sock.sendto(syn_pkt, target)
        sock.settimeout(rto)
        try:
            raw, _ = sock.recvfrom(2048)
            parsed = unpack_packet(raw)
            if parsed and parsed[0] == TYPE_SYN_ACK:
                sample_rtt = max(0.001, time.monotonic() - t_send)
                srtt = sample_rtt
                rttvar = sample_rtt / 2.0
                rto = max(0.015, min(2.5, srtt + 4.0 * rttvar))
                break
        except socket.timeout:
            rto = min(2.5, rto * 1.5)

    # --- PHASE 2: SELECTIVE REPEAT SLIDING WINDOW TRANSFER ---
    sock.settimeout(0.002)  # Short poll timeout so sending and timer checks stay fast
    stdin_stream = sys.stdin.buffer
    eof_reached = False
    next_seq = 1
    # unacked[seq] = [packet_bytes, last_sent_time, is_retransmit]
    unacked = {}

    while running and (not eof_reached or unacked):
        # 1. Fill the sliding window from stdin stream
        while not eof_reached and len(unacked) < WINDOW_SIZE:
            chunk = stdin_stream.read(CHUNK_SIZE)
            if not chunk:
                eof_reached = True
                break
            pkt = pack_packet(TYPE_DATA, next_seq, chunk)
            now = time.monotonic()
            sock.sendto(pkt, target)
            unacked[next_seq] = [pkt, now, False]
            next_seq += 1

        # 2. Drain all incoming ACKs currently in the OS receive buffer
        while True:
            try:
                raw, _ = sock.recvfrom(2048)
            except socket.timeout:
                break
            parsed = unpack_packet(raw)
            if not parsed:
                continue
            pkt_type, ack_seq, _ = parsed
            if pkt_type == TYPE_ACK and ack_seq in unacked:
                _, sent_time, was_retx = unacked.pop(ack_seq)
                # Update RTT estimate only from non-retransmitted packets (Karn's Algorithm)
                if not was_retx:
                    sample = max(0.001, time.monotonic() - sent_time)
                    rttvar = 0.75 * rttvar + 0.25 * abs(srtt - sample)
                    srtt = 0.875 * srtt + 0.125 * sample
                    rto = max(0.015, min(2.5, srtt + 4.0 * rttvar))

        # 3. Retransmit only timed-out packets (Selective Repeat)
        now = time.monotonic()
        for seq, entry in unacked.items():
            if now - entry[1] >= rto:
                sock.sendto(entry[0], target)
                entry[1] = now
                entry[2] = True

    # --- PHASE 3: CONNECTION RELEASE (FIN / FIN-ACK) ---
    fin_pkt = pack_packet(TYPE_FIN, next_seq)
    fin_rto = max(0.05, rto)
    for _ in range(25):  # Retry up to 25 times before exiting cleanly
        if not running:
            break
        sock.sendto(fin_pkt, target)
        sock.settimeout(fin_rto)
        try:
            raw, _ = sock.recvfrom(2048)
            parsed = unpack_packet(raw)
            if parsed and parsed[0] == TYPE_FIN_ACK:
                break
        except socket.timeout:
            fin_rto = min(2.0, fin_rto * 1.3)

    sock.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.stderr.write(f"Usage: python3 {sys.argv[0]} <server_ip> <port>\n")
        sys.exit(1)
    run_client(sys.argv[1], int(sys.argv[2]))