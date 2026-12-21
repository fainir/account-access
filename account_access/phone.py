"""Optional LAN HTTPS ingress for a paired Android phone; accepts login messages only."""

import datetime
import ipaddress
import json
import secrets
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .codes import Codes, match_code
from .errors import AccessError
from .factors import replace_source, source_mutation
from .storage import check_private, private_file


def deliver(store, source_id, data, *, pair_token):
    with store.lock("source:" + source_id):
        source = store.config().code_sources.get(source_id)
        generation = store.get("source-generation:" + source_id)
    if not source or source.kind != "phone_relay":
        raise AccessError("DENIED", "unknown_phone_source")
    if (not isinstance(data, dict) or set(data) != {"id", "sender", "recipient", "body", "received_at"}
            or any(not isinstance(data[x], str) or len(data[x]) > 2048
                   for x in ["id", "sender", "recipient", "body"])
            or not data["id"] or not isinstance(data["received_at"], (int, float))):
        raise AccessError("DENIED", "invalid_phone_message")
    if data["sender"] != source.sender or data["recipient"] != source.recipient:
        raise AccessError("DENIED", "phone_message_mismatch")
    code = match_code(source.template, data["body"])
    if not code:
        raise AccessError("DENIED", "phone_message_mismatch")
    with store.lock("code-window:" + source_id):
        # A request can have passed the HTTP token check before the owner
        # replaced its pairing. Check again at the serialized delivery boundary.
        pair = store.get("phone-pair:" + source_id) or {}
        if (not isinstance(pair_token, str) or not pair.get("token")
                or not secrets.compare_digest(pair["token"], pair_token)):
            raise AccessError("DENIED", "phone_pairing_changed")
        window = store.get("code-window:" + source_id)
        if (not window or window["expires"] < time.time() or window["consumed"]
                or not window["started"] <= data["received_at"] <= time.time() + 5):
            raise AccessError("DENIED", "no_current_login_window")
        current, _, _ = Codes(store, None).check_window(source_id, window["started"])
        if current.model_dump() != source.model_dump():
            raise AccessError("DENIED", "phone_message_mismatch")
        if generation != store.get("source-generation:" + source_id):
            raise AccessError("DENIED", "verification_source_enrollment_changed", "sms")
        seen = window.setdefault("seen", [])
        if data["id"] in seen:
            return {"status": "RECEIVED"}
        if len(seen) >= 8:
            raise AccessError("DENIED", "phone_message_limit")
        seen.append(data["id"])
        window["incoming"].append({"code": code})
        with store.db() as db:
            store.put("code-window:" + source_id, window, db=db)
            if generation:
                # Pairing merely prepared the QR. Only a current matching
                # message proves delivery on this generation of the phone.
                store.put("phone-delivery:" + source_id, generation, db=db)
    return {"status": "RECEIVED"}


class PhoneRelay:
    def __init__(self, store):
        self.store = store
        self.server = None
        self.thread = None
        self.guard = threading.Lock()
        self.requests = {}
        self.closed = False

    def pair(self, source_id):
        source = self.store.config().code_sources.get(source_id)
        if not source or source.kind != "phone_relay":
            raise AccessError("DENIED", "unknown_phone_source")
        with self.guard:
            if self.closed:
                raise AccessError("RETRYABLE", "phone_relay_unavailable", "sms")
            if self.thread is not None:
                self._check_network()
                if self._expired() or not self.thread.is_alive():
                    # Only explicit pairing may create a replacement certificate.
                    self._stop()
            if not self.server:
                self.start()
            token = secrets.token_urlsafe(32)
            with source_mutation(self.store, source_id):
                current = self.store.config().code_sources.get(source_id)
                if current is None or current.model_dump() != source.model_dump():
                    raise AccessError("DENIED", "unknown_phone_source")
                with self.store.db() as db:
                    self.store.put("phone-pair:" + source_id, {"token": token}, db=db)
                    replace_source(self.store, source_id, {"enabled": True}, db=db)
            return {"status": "PAIRING", "version": 1, "source": source_id,
                    "url": f"https://{self.ip}:{self.server.server_port}/v1/login-code/{source_id}",
                    "token": token, "certificate_sha256": self.fingerprint,
                    "sender": source.sender, "recipient": source.recipient,
                    "template": source.template}

    @staticmethod
    def _address():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as discovery:
            discovery.connect(("192.0.2.1", 9))
            address = ipaddress.ip_address(discovery.getsockname()[0])
        if not address.is_private or address.is_loopback:
            raise AccessError("NEEDS_USER", "private_wifi_required", "sms")
        return address

    def start(self, *, restoring=False):
        address = self._address()
        saved = self.store.get("phone-listener")
        valid_endpoint = (isinstance(saved, dict) and type(saved.get("port")) is int
                          and 0 < saved["port"] < 65536)
        if restoring:
            # A different network at boot cannot authorize a new pairing or
            # replace the certificate the phone still trusts.
            if not valid_endpoint:
                raise AccessError("NEEDS_USER", "phone_not_paired", "sms")
            if saved.get("ip") != str(address):
                raise AccessError("RETRYABLE", "phone_relay_unavailable", "sms")
        folder = self.store.root / "phone"
        if not restoring:
            folder.mkdir(mode=0o700, exist_ok=True)
        elif not folder.is_dir():
            raise AccessError("NEEDS_USER", "phone_not_paired", "sms")
        check_private(folder)
        pem, private = folder / "certificate.pem", folder / "private.pem"
        reuse = False
        now = datetime.datetime.now(datetime.timezone.utc)
        if valid_endpoint and saved.get("ip") == str(address) and pem.is_file() and private.is_file():
            check_private(pem)
            check_private(private)
            cert = x509.load_pem_x509_certificate(pem.read_bytes())
            reuse = (cert.not_valid_before_utc <= now < cert.not_valid_after_utc and
                     cert.fingerprint(hashes.SHA256()).hex() == saved.get("fingerprint"))
        if not reuse:
            if restoring:
                raise AccessError("NEEDS_USER", "phone_not_paired", "sms")
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Account Access phone link")])
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(minutes=1))
                    .not_valid_after(now + datetime.timedelta(days=30))
                    .add_extension(x509.SubjectAlternativeName([x509.IPAddress(address)]), critical=False)
                    .sign(key, hashes.SHA256()))
            private_file(pem, cert.public_bytes(serialization.Encoding.PEM), replace=pem.exists())
            private_file(private, key.private_bytes(serialization.Encoding.PEM,
                         serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), replace=private.exists())
        self.fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        self.expires = cert.not_valid_after_utc
        self.ip = str(address)
        owner = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 5

            def handle(self):
                try:
                    self.connection.do_handshake()
                except OSError:
                    return
                super().handle()

            def log_message(self, *args):
                pass

            def do_POST(self):
                self.connection.settimeout(5)
                response = {"status": "DENIED"}
                status = 403
                try:
                    if not self.path.startswith("/v1/login-code/"):
                        raise ValueError()
                    ident = self.path.removeprefix("/v1/login-code/")
                    pair = owner.store.get("phone-pair:" + ident) or {}
                    expected = pair.get("token", "")
                    presented = self.headers.get("Authorization", "").removeprefix("Bearer ")
                    if not expected or not secrets.compare_digest(expected, presented):
                        raise ValueError()
                    with owner.guard:
                        times = [t for t in owner.requests.get(ident, []) if t > time.time() - 60]
                        if len(times) >= 32:
                            raise ValueError()
                        owner.requests[ident] = times + [time.time()]
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= 4096:
                        raise ValueError()
                    response = deliver(owner.store, ident, json.loads(self.rfile.read(length)), pair_token=presented)
                    status = 200
                except (ValueError, AccessError, OSError):
                    pass
                raw = json.dumps(response).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(pem, private)
        server = ThreadingHTTPServer((self.ip, saved["port"] if reuse else 0), Handler)
        try:
            # Perform the handshake with a deadline in the request thread.
            # An idle peer must not prevent shutdown or a later pairing.
            server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
            if not restoring:
                self.store.put("phone-listener", {"ip": self.ip, "port": server.server_port,
                               "fingerprint": self.fingerprint})
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
        except BaseException:
            server.server_close()
            raise
        self.server, self.thread = server, thread

    def restore(self):
        if self.store.get("phone-listener"):
            self.ensure_ready()

    def _check_network(self):
        try:
            if str(self._address()) == self.ip:
                return
        except (AccessError, OSError):
            pass
        raise AccessError("RETRYABLE", "phone_relay_unavailable", "sms")

    def _expired(self):
        return datetime.datetime.now(datetime.timezone.utc) >= self.expires

    def ensure_ready(self):
        """Try the saved endpoint again before the website can request an SMS."""
        with self.guard:
            if self.closed:
                raise AccessError("RETRYABLE", "phone_relay_unavailable", "sms")
            if self.thread is not None and not self.thread.is_alive():
                self._stop()
            if self.server is not None:
                if self._expired():
                    raise AccessError("NEEDS_USER", "phone_not_paired", "sms")
                self._check_network()
                return
            try:
                self.start(restoring=True)
                return
            except AccessError as error:
                if error.reason != "private_wifi_required":
                    raise
            except (ValueError, ssl.SSLError):
                raise AccessError("NEEDS_USER", "phone_not_paired", "sms") from None
            except OSError:
                pass
            raise AccessError("RETRYABLE", "phone_relay_unavailable", "sms")

    def _stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=5)
            self.thread = self.server = None

    def close(self):
        with self.guard:
            self.closed = True
            self._stop()
