#!/usr/bin/env python3
"""Simple private test endpoints; ICMP is answered by the host kernel."""
import socket
import threading

HOST = "10.77.0.1"
TCP_PORTS = (80, 8448)
UDP_PORTS = (53, 9999)


def tcp_server(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, port))
        listener.listen()
        while True:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(2)
                connection.recv(64)
                connection.sendall(f"TCP-{port}-OK".encode())


def udp_server(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind((HOST, port))
        while True:
            _, address = listener.recvfrom(256)
            listener.sendto(f"UDP-{port}-OK".encode(), address)


for port in TCP_PORTS:
    threading.Thread(target=tcp_server, args=(port,), daemon=True).start()
for port in UDP_PORTS:
    threading.Thread(target=udp_server, args=(port,), daemon=True).start()
threading.Event().wait()
