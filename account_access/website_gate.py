"""The only door between one sign-in browser and the internet.

Page rules can miss a kind of connection, such as a shared worker. Chromium
sends every connection here instead, still encrypted end to end, and this
module decides which server it may reach. After a password is typed, only
approved addresses remain reachable and other open connections are cut.
"""

import ipaddress
import selectors
import socket
import threading
import time
from urllib.parse import urlsplit

HEAD_BYTES = 32_768
WAIT_SECONDS = 15
IDLE_SECONDS = 60
MAX_LINKS = 40  # Chromium opens at most 32 through one proxy. Each may hold three open files.


class Gate:
    def __init__(self, allows, *, test_mode=False):
        self.allows, self.test_mode = allows, test_mode
        self.lock, self.links, self.closed = threading.Lock(), {}, False
        self.server = socket.create_server(("127.0.0.1", 0), backlog=128)
        threading.Thread(target=self.accept, daemon=True).start()

    @property
    def proxy(self):
        # Playwright also sends this Mac's own addresses here, where they are refused.
        return {"server": "http://127.0.0.1:%d" % self.server.getsockname()[1]}

    def accept(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                if self.closed:
                    return
                time.sleep(0.05)  # Out of open files for a moment. Nothing goes around this door.
                continue
            with self.lock:
                full = self.closed or len(self.links) >= MAX_LINKS
                if not full:
                    self.links[client] = None
            if full:
                client.close()
            else:
                threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    def serve(self, client):
        upstream = None
        try:
            client.settimeout(WAIT_SECONDS)
            head, rest = self.head(client)
            method, target, version = head.split(b"\r\n", 1)[0].decode("ascii").split(" ")
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                first = b""
            elif self.test_mode and target.startswith("http://"):
                # Only the local test websites use plain HTTP.
                parts = urlsplit(target)
                host, port = parts.hostname, parts.port or 80
                kept = [line for line in head.split(b"\r\n")[1:]
                        if not line.lower().startswith((b"proxy-connection:", b"connection:"))]
                path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
                first = b"\r\n".join([f"{method} {path} {version}".encode(), b"Connection: close", *kept]) + b"\r\n\r\n" + rest
            else:
                return self.refuse(client)
            port = int(port)
            if not self.allows(host, port):
                return self.refuse(client)
            upstream = self.dial(host, port)
            with self.lock:
                self.links[client] = (host, port, upstream)
            # Sealing may have happened while this connection was being made.
            if self.closed or upstream is None or not self.allows(host, port):
                return self.refuse(client)
            upstream.settimeout(WAIT_SECONDS)
            if method == "CONNECT":
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                upstream.sendall(first)
            self.relay(client, upstream)
        except (OSError, ValueError):
            pass  # A broken connection reads as a failed request in the page.
        finally:
            with self.lock:
                self.links.pop(client, None)
            for link in (client, upstream):
                if link is not None:
                    link.close()

    @staticmethod
    def head(client):
        data = b""
        while b"\r\n\r\n" not in data:
            part = client.recv(4096)
            if not part or len(data) > HEAD_BYTES:
                raise ValueError("Expected one request")
            data += part
        head, _, rest = data.partition(b"\r\n\r\n")
        return head, rest

    @staticmethod
    def refuse(client):
        client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def dial(self, host, port):
        """Connect to a checked public address, so a public name cannot lead into this network."""
        for *_, place in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[:6]:
            address = ipaddress.ip_address(place[0].partition("%")[0])
            address = getattr(address, "ipv4_mapped", None) or address
            if address.is_global and not address.is_multicast or self.test_mode and host == str(address) == "127.0.0.1":
                try:
                    return socket.create_connection((str(address), port), timeout=5)
                except OSError:
                    continue
        return None

    @staticmethod
    def relay(client, upstream):
        with selectors.DefaultSelector() as waiting:
            waiting.register(client, selectors.EVENT_READ, upstream)
            waiting.register(upstream, selectors.EVENT_READ, client)
            while ready := waiting.select(IDLE_SECONDS):
                for key, _ in ready:
                    data = key.fileobj.recv(65_536)
                    if not data:
                        return
                    key.data.sendall(data)

    def recheck(self):
        """Cut every open connection that is no longer allowed."""
        with self.lock:
            for client, link in self.links.items():
                if link and not self.allows(link[0], link[1]):
                    for side in (client, link[2]):
                        self.cut(side)

    @staticmethod
    def cut(side):
        try:
            if side is not None:
                side.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # It closed by itself.

    def close(self):
        self.closed = True
        self.server.close()
        with self.lock:
            for client, link in self.links.items():
                self.cut(client)
                self.cut(link[2] if link else None)
