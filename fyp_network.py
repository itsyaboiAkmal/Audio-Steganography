"""Framed JSON and WAV transfers over certificate-verified TLS/TCP.

Use one socket connection per request. All file data is sent as raw WAV bytes;
only the command metadata uses JSON. No passwords or passphrases are saved here.
"""
import hashlib
import json
import socket
import ssl
import struct
import time
from pathlib import Path

MAX_JSON = 64 * 1024
MAX_AUDIO = 50 * 1024 * 1024
CHUNK = 64 * 1024
DEFAULT_PORT = 5000


def receive_exact(sock, size):
    if size < 0:
        raise ValueError("Negative receive size.")
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(min(CHUNK, size - len(data)))
        if not chunk:
            raise ConnectionError("Connection closed during transfer.")
        data.extend(chunk)
    return bytes(data)


def send_json(sock, obj):
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_JSON:
        raise ValueError("Network metadata is too large.")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def receive_json(sock):
    count = struct.unpack("!I", receive_exact(sock, 4))[0]
    if count < 1 or count > MAX_JSON:
        raise ValueError("Invalid network metadata length.")
    obj = json.loads(receive_exact(sock, count).decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Expected an object in network metadata.")
    return obj


def file_digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as src:
        while chunk := src.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def stream_file(sock, path):
    with open(path, "rb") as src:
        while chunk := src.read(CHUNK):
            sock.sendall(chunk)


def receive_file(sock, path, size, expected_sha256):
    if not 0 < size <= MAX_AUDIO:
        raise ValueError("WAV file must be between 1 byte and 50 MiB.")
    digest = hashlib.sha256()
    remaining = size
    with open(path, "wb") as output:
        while remaining:
            block = sock.recv(min(CHUNK, remaining))
            if not block:
                raise ConnectionError("Audio transfer was interrupted.")
            output.write(block)
            digest.update(block)
            remaining -= len(block)
    if digest.hexdigest() != expected_sha256:
        raise ValueError("SHA-256 verification FAILED: file mismatch.")


def check_response(resp):
    if not resp.get("ok"):
        raise RuntimeError(str(resp.get("error", "Server request failed.")))
    return resp


class HubClient:
    def __init__(self, host="127.0.0.1", port=DEFAULT_PORT, certificate=None):
        self.host = host
        self.port = int(port)
        self.certificate = Path(certificate) if certificate else (
            Path(__file__).resolve().parent / "fyp_v6_data" / "server_certificate.pem"
        )
        self.token = None
        self.username = None

    def _connect(self):
        if not self.certificate.is_file():
            raise FileNotFoundError(
                "Trusted server certificate not found. Start fyp_server.py first. "
                "For LAN, copy server_certificate.pem from the server into "
                "fyp_v6_data on this computer, using a trusted method."
            )
        ctx = ssl.create_default_context(cafile=str(self.certificate))
        # The exact certificate is explicitly pinned below. This supports
        # connecting through localhost or a manually configured LAN IP.
        ctx.check_hostname = False
        raw = socket.create_connection((self.host, self.port), timeout=12)
        try:
            tls = ctx.wrap_socket(raw, server_hostname="localhost")
            tls.settimeout(90)
            trusted_der = ssl.PEM_cert_to_DER_cert(self.certificate.read_text("ascii"))
            if hashlib.sha256(tls.getpeercert(binary_form=True)).digest() != \
                    hashlib.sha256(trusted_der).digest():
                raise ssl.SSLError("Server certificate does not match pinned certificate.")
            return tls
        except Exception:
            raw.close()
            raise

    def _request(self, action, **kwargs):
        with self._connect() as sock:
            send_json(sock, {"action": action, "token": self.token, **kwargs})
            return check_response(receive_json(sock))

    def register(self, username, password):
        response = self._request("register", username=username, password=password)
        self.username, self.token = response["username"], response["token"]
        return self.username

    def login(self, username, password):
        response = self._request("login", username=username, password=password)
        self.username, self.token = response["username"], response["token"]
        return self.username

    def logout(self):
        try:
            if self.token:
                self._request("logout")
        finally:
            self.username, self.token = None, None

    def users(self):
        return self._request("users")["users"]

    def inbox(self):
        return self._request("inbox")["messages"]

    def upload(self, recipient, mode, wav_path, evaluation=False):
        wav = Path(wav_path)
        size = wav.stat().st_size
        if not 0 < size <= MAX_AUDIO:
            raise ValueError("WAV file size must be between 1 byte and 50 MiB.")
        sha = file_digest(wav)
        t0 = time.perf_counter()
        with self._connect() as sock:
            send_json(sock, {"action": "send", "token": self.token,
                             "recipient": recipient, "mode": mode,
                             "size": size, "sha256": sha,
                             "evaluation": bool(evaluation)})
            check_response(receive_json(sock))  # server explicitly says READY
            stream_file(sock, wav)
            response = check_response(receive_json(sock))
        return {"message_id": response["message_id"], "size": size,
                "sha256": sha, "upload_ms": (time.perf_counter() - t0) * 1000}

    def delete_evaluation_message(self, message_id):
        """Delete only a test message created by this sender account."""
        return self._request(
            "delete_evaluation_message",
            message_id=message_id,
        )

    def download(self, message_id, output_path):
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temp = destination.with_suffix(".part")
        t0 = time.perf_counter()
        try:
            with self._connect() as sock:
                send_json(sock, {"action": "download", "token": self.token,
                                 "message_id": message_id})
                response = check_response(receive_json(sock))
                receive_file(sock, temp, response["size"], response["sha256"])
            temp.replace(destination)
            return {"path": destination, "size": response["size"],
                    "sha256": response["sha256"],
                    "download_ms": (time.perf_counter() - t0) * 1000}
        finally:
            temp.unlink(missing_ok=True)
