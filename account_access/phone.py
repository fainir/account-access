"""Optional LAN HTTPS ingress for a paired Android phone; accepts login messages only."""

import datetime
import hashlib
import ipaddress
import json
import re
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
from .email_codes import website_text_code
from .errors import AccessError
from .factors import replace_source, source_mutation
from .storage import check_private, private_file


LASTS = 730  # Days. The phone trusts exactly this Mac's certificate, and pairing again replaces it.
EVERY = "website-phone"  # The same record as website.PHONE: one pairing for every approved text message source.
READY = "phone-ready"  # The phone reports that it can read sign-in messages. It carries no message.
TYPED = "typed-by-owner"  # The owner entered the code in the phone app. It carries no message.


def connected(store):
    """Whether the one pairing for every website reached the phone and still works. An unscanned QR is not a connection."""
    revision = store.get("source-generation:" + EVERY)
    return bool((store.get("source:" + EVERY) or {}).get("enabled") is True and (store.get("phone-pair:" + EVERY) or {}).get("token")
                and revision and store.get("phone-delivery:" + EVERY) == revision and expires(store) > time.time()
                and _certificate(store) == _listener(store).get("fingerprint"))


def _certificate(store):
    """The fingerprint of the certificate on this Mac. A restored backup has the records but not this file."""
    try:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert((store.root / "phone" / "certificate.pem").read_text())).hexdigest()
    except (OSError, ValueError):
        return ""


def expires(store):
    """When the phone stops trusting this Mac's certificate. Earlier pairings did not record it."""
    return _listener(store).get("expires", 0)


def _listener(store):
    saved = store.get("phone-listener")
    return saved if isinstance(saved, dict) else {}


def authority(store, source_id):
    """What lets a phone deliver to this source: its own pairing, or the current one for every website."""
    if (store.get("phone-pair:" + source_id) or {}).get("token"):
        return source_id if (expires(store) or time.time() + 1) > time.time() else None
    return store.get("source-generation:" + EVERY) if connected(store) else None


def paired(store, source_id):
    return authority(store, source_id) is not None


def serve_approved(store):
    """Let the one pairing serve each exact message the owner already approved but had not paired yet."""
    if not connected(store):
        return
    from .harel_sms_setup import SOURCE as harel
    from .phone_test import SOURCE as test
    for key, source in store.config().code_sources.items():
        if source.kind != "phone_relay" or source.message_purpose or key in (harel, test):
            continue  # Those two have their own reviewed setup.
        with source_mutation(store, key):
            if store.get("source:" + key) is None and store.config().code_sources.get(key) == source:
                with store.db() as db:
                    replace_source(store, key, {"enabled": True}, db=db)


def away(store):
    """Whether this Mac left the network address its phone knows. The pairing works again when it returns."""
    saved = _listener(store).get("ip")
    try:
        return bool(saved) and str(PhoneRelay._address()) != saved
    except (AccessError, OSError):
        return True


def disconnect(store):
    """End text message codes for every website at once, also for a sign-in that already waits."""
    with source_mutation(store, EVERY), store.db() as db:
        replace_source(store, EVERY, {"enabled": False}, db=db)
        for name in ("phone-pair:", "phone-delivery:"):
            store.put(name + EVERY, None, db=db)
    store.audit("owner", "", "", "website_phone_disconnected")
    return {"status": "DISCONNECTED"}


def _check_token(store, pairing, presented):
    saved = (store.get("phone-pair:" + pairing) or {}).get("token")
    if not isinstance(presented, str) or not saved or not secrets.compare_digest(saved, presented):
        raise AccessError("DENIED", "phone_pairing_changed")


def _answered(store, presented):
    """The phone holds one pairing. Once it reports this one, every earlier exact pairing is gone from it."""
    with store.db() as db:
        db.execute("BEGIN IMMEDIATE")  # A new QR must not become a connection through an old one's answer.
        _check_token(store, EVERY, presented)
        db.execute("DELETE FROM records WHERE id LIKE 'phone-pair:%' AND id != ?", ("phone-pair:" + EVERY,))
        revision = store.get("source-generation:" + EVERY)
        store.put("phone-delivery:" + EVERY, revision, db=db)
    if store.get("phone-served:" + EVERY) != revision:
        # The phone also answers each time its app opens. That must not repeat a sign-in.
        serve_approved(store)
        from .website import methods_ready
        methods_ready(store, phone=True)
        store.put("phone-served:" + EVERY, revision)
    return {"status": "RECEIVED"}


def _waiting(store):
    with store.db() as db:
        rows = db.execute("SELECT id,value FROM records WHERE id LIKE 'code-window:%'").fetchall()
    windows = {row["id"].partition(":")[2]: store.unseal(row["id"], row["value"]) for row in rows}
    sources = store.config().code_sources
    return {key: sources[key] for key, window in windows.items()
            if window and not window["consumed"] and window["expires"] > time.time()
            and key in sources and sources[key].kind == "phone_relay"}


def _code(source, data):
    if source.message_purpose:
        return website_text_code(data["sender"], data["body"], source.sender)
    return match_code(source.template, data["body"]) if data["sender"] == source.sender else None


def deliver_any(store, data, *, pair_token):
    """Give a message to the one sign-in that waits for it. Everything else on the phone is refused here."""
    if not _message(data) or data["recipient"] != "paired-android-phone":
        raise AccessError("DENIED", "invalid_phone_message")
    if data["sender"] == READY:
        return _answered(store, pair_token)
    waiting = _waiting(store)
    if data["sender"] == TYPED:
        found = dict.fromkeys(waiting, data["body"]) if re.fullmatch(r"[0-9]{4,8}", data["body"]) else {}
    else:
        found = {key: code for key, source in waiting.items() if (code := _code(source, data))}
    if len(found) != 1:
        raise AccessError("DENIED", "ambiguous_login_code" if found else "phone_message_mismatch")
    (source_id, code), = found.items()
    return _accept(store, source_id, waiting[source_id], store.get("source-generation:" + source_id), code, data,
                   EVERY, pair_token)


def _message(data):
    return (isinstance(data, dict) and set(data) == {"id", "sender", "recipient", "body", "received_at"}
            and all(isinstance(data[x], str) and len(data[x]) <= 2048 for x in ["id", "sender", "recipient", "body"])
            and bool(data["id"]) and isinstance(data["received_at"], (int, float)))


def deliver(store, source_id, data, *, pair_token):
    if source_id == EVERY:
        return deliver_any(store, data, pair_token=pair_token)
    with store.lock("source:" + source_id):
        source = store.config().code_sources.get(source_id)
        generation = store.get("source-generation:" + source_id)
    if not source or source.kind != "phone_relay":
        raise AccessError("DENIED", "unknown_phone_source")
    if source.message_purpose or not _message(data):
        raise AccessError("DENIED", "invalid_phone_message")
    if data["sender"] != source.sender or data["recipient"] != source.recipient:
        raise AccessError("DENIED", "phone_message_mismatch")
    code = match_code(source.template, data["body"])
    if not code:
        raise AccessError("DENIED", "phone_message_mismatch")
    return _accept(store, source_id, source, generation, code, data, source_id, pair_token)


def _accept(store, source_id, source, generation, code, data, pairing, pair_token):
    with store.lock("code-window:" + source_id):
        # A request can have passed the HTTP token check before the owner
        # replaced its pairing. Check again at the serialized delivery boundary.
        _check_token(store, pairing, pair_token)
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
            db.execute("BEGIN IMMEDIATE")
            _check_token(store, pairing, pair_token)
            store.put("code-window:" + source_id, window, db=db)
            revision = store.get("source-generation:" + pairing)
            if revision:
                # Pairing merely prepared the QR. Only a current matching
                # message proves delivery on this generation of the phone.
                store.put("phone-delivery:" + pairing, revision, db=db)
            if pairing != source_id:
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
        every = source_id == EVERY
        if every and source is None:
            pass
        elif every or not source or source.kind != "phone_relay" or source.message_purpose:
            raise AccessError("DENIED", "unknown_phone_source")
        with self.guard:
            if self.closed:
                raise AccessError("RETRYABLE", "phone_relay_unavailable", "sms")
            if self.thread is not None:
                moved = every and away(self.store)
                if not moved:
                    self._check_network()
                if moved or self._expired() or not self.thread.is_alive() or every and self._short():
                    # Only explicit pairing may create a replacement certificate.
                    self._stop()
            if not self.server:
                self.start(lasting=every)
            token = secrets.token_urlsafe(32)
            with source_mutation(self.store, source_id):
                current = self.store.config().code_sources.get(source_id)
                if current != source:
                    raise AccessError("DENIED", "unknown_phone_source")
                with self.store.db() as db:
                    # The phone keeps one pairing, so a new one ends the pairing for every website.
                    for name in ("phone-pair:", "phone-delivery:"):
                        self.store.put(name + EVERY, None, db=db)
                    self.store.put("phone-pair:" + source_id, {"token": token}, db=db)
                    replace_source(self.store, source_id, {"enabled": True}, db=db)
            return {"status": "PAIRING", "version": 2 if every else 1, "source": source_id,
                    "url": f"https://{self.ip}:{self.server.server_port}/v1/login-code/{source_id}",
                    "token": token, "certificate_sha256": self.fingerprint,
                    **({"recipient": "paired-android-phone"} if every else
                       {"sender": source.sender, "recipient": source.recipient, "template": source.template})}

    @staticmethod
    def _address():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as discovery:
            discovery.connect(("192.0.2.1", 9))
            address = ipaddress.ip_address(discovery.getsockname()[0])
        if not address.is_private or address.is_loopback:
            raise AccessError("NEEDS_USER", "private_wifi_required", "sms")
        return address

    def _short(self):
        """One setup should last. Earlier certificates ended after a month."""
        return self.expires - datetime.datetime.now(datetime.timezone.utc) < datetime.timedelta(days=LASTS / 2)

    def start(self, *, restoring=False, lasting=False):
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
                     cert.fingerprint(hashes.SHA256()).hex() == saved.get("fingerprint")
                     and not (lasting and cert.not_valid_after_utc - now < datetime.timedelta(days=LASTS / 2)))
        if not reuse:
            if restoring:
                raise AccessError("NEEDS_USER", "phone_not_paired", "sms")
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Account Access phone link")])
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(minutes=1))
                    .not_valid_after(now + datetime.timedelta(days=LASTS if lasting else 30))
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
                        if ident == EVERY:
                            status = 401  # So the phone can say that it needs a new pairing.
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
                with self.store.db() as db:
                    if not reuse:  # A phone trusts one certificate, so every earlier pairing ends with it.
                        db.execute("DELETE FROM records WHERE id LIKE 'phone-pair:%'")
                    self.store.put("phone-listener", {"ip": self.ip, "port": server.server_port,
                                   "fingerprint": self.fingerprint, "expires": self.expires.timestamp()}, db=db)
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
