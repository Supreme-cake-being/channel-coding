import socket, sys

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("0.0.0.0", int(sys.argv[1])))
sock.listen(1)
try:
    conn, _ = sock.accept()
    while data := conn.recv(4096):
        conn.sendall(data)
except KeyboardInterrupt:
    print("\nTCP server stopped.")