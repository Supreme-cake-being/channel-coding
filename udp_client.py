import socket, sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
target = (sys.argv[1], int(sys.argv[2]))
for line in sys.stdin:
    sock.sendto(line.encode(), target)
    data, _ = sock.recvfrom(4096)
    print(data.decode(), end="")