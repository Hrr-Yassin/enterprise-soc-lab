#!/usr/bin/env python3
"""Generate labeled lab-bridge traffic inside a private network namespace.

Runs only inside the disposable test container, where the lab addresses are
assigned to loopback. Each case prints one JSON line describing what it sent.
"""

import json
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

ADMIN, DC, CLIENT, SWEEP_CONTROL, SWEEP = (
    "192.0.2.1", "192.0.2.10", "192.0.2.20", "192.0.2.21", "192.0.2.22")


def dns_query(source, resolver, name, transaction):
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"
    packet = struct.pack("!HHHHHH", transaction, 0x0100, 1, 0, 0, 0) + question + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        server.bind((resolver, 53))
        server.settimeout(2)
        client.bind((source, 0))
        client.settimeout(2)
        client.sendto(packet, (resolver, 53))
        received, peer = server.recvfrom(512)
        answer = struct.pack("!HHHHHH", transaction, 0x8183, 1, 0, 0, 0) + received[12:]
        server.sendto(answer, peer)
        client.recvfrom(512)
        return client.getsockname()[1]


def syn(source, port):
    """A connection attempt to a closed port. Loopback answers with a reset."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.bind((source, 0))
        client.settimeout(1)
        try:
            client.connect((DC, port))
        except OSError:
            pass
        return client.getsockname()[1]


def udp(source, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((source, 0))
        client.sendto(b"SOC lab UDP policy probe", (DC, port))
        return client.getsockname()[1]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        body = b"lab"
        self.send_response(404 if self.command == "GET" else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = reply

    def log_message(self, *_):
        pass


def http(source, method, path, agent, body=b""):
    request = (f"{method} {path} HTTP/1.1\r\nHost: {DC}:5985\r\nUser-Agent: {agent}\r\n"
               f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.bind((source, 0))
        client.settimeout(3)
        client.connect((DC, 5985))
        client.sendall(request)
        while client.recv(4096):
            pass
        return client.getsockname()[1]


def main():
    run = sys.argv[1]
    server = HTTPServer((DC, 5985), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    wsman = b"<s:Envelope><s:Body><wsmid:Identify/></s:Body></s:Envelope>"
    cases = [
        ("NET-01", "positive", lambda: dns_query(CLIENT, DC, f"{run}.unapproved.soc.test", 0x0101)),
        ("NET-01", "control", lambda: dns_query(CLIENT, DC, f"{run}.approved.soc.test", 0x0102)),
        ("NET-02", "positive", lambda: dns_query(CLIENT, ADMIN, f"{run}.resolver.soc.test", 0x0201)),
        ("NET-02", "control", lambda: dns_query(CLIENT, DC, f"{run}.resolver.soc.test", 0x0202)),
        ("NET-03", "positive", lambda: syn(CLIENT, 4444)),
        ("NET-03", "control", lambda: syn(CLIENT, 445)),
        ("NET-04", "positive", lambda: udp(CLIENT, 15941)),
        ("NET-04", "control", lambda: udp(CLIENT, 123)),
        ("NET-05", "positive", lambda: http(CLIENT, "POST", "/wsman", "Microsoft WinRM Client", wsman)),
        ("NET-05", "control", lambda: http(ADMIN, "POST", "/wsman", "Microsoft WinRM Client", wsman)),
        ("NET-07", "control", lambda: [syn(SWEEP_CONTROL, port) for port in range(7001, 7006)][-1]),
        ("NET-07", "positive", lambda: [syn(SWEEP, port) for port in range(8001, 8013)][-1]),
        ("NET-08", "positive", lambda: http(CLIENT, "GET", f"/{run}-p.txt", "CertUtil URL Agent")),
        ("NET-08", "control", lambda: http(
            CLIENT, "GET", f"/{run}-c.txt",
            "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.1")),
    ]
    for case, phase, action in cases:
        started = time.time()
        source_port = action()
        print(json.dumps({"case": case, "phase": phase, "started": started, "source_port": source_port}),
              flush=True)
        time.sleep(0.3)
    server.shutdown()


if __name__ == "__main__":
    main()
