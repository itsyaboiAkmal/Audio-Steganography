
"""Central multi-user TCP/TLS message hub and graphical server controller.

Default:
    python fyp_server.py
        Opens the server control window. Use START / STOP buttons.

Optional command-line mode:
    python fyp_server.py --cli --host 127.0.0.1 --port 5000

Run one hub only. Multiple fyp_v57_integrated.py clients connect to it.
The hub stores accounts and routes stego-WAV files; it never extracts messages.
"""

import argparse
import hashlib
import os
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
import uuid
import wave
import queue
import tkinter as tk
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tkinter import messagebox

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from fyp_network import (
    DEFAULT_PORT,
    MAX_AUDIO,
    receive_file,
    receive_json,
    send_json,
    stream_file,
)


BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("FYP_V6_DATA_DIR", str(BASE / "fyp_v6_data")))
CERT = DATA / "server_certificate.pem"
KEY = DATA / "server_private_key.pem"
DATABASE = DATA / "hub_users.sqlite3"
FILES = DATA / "messages"
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,23}$")


# =====================================================================
# TLS CERTIFICATE
# =====================================================================

def create_local_certificate():
    """Create a persistent self-signed TLS certificate on first run."""
    DATA.mkdir(parents=True, exist_ok=True)

    if CERT.exists() and KEY.exists():
        return

    if CERT.exists() != KEY.exists():
        raise RuntimeError(
            "Server TLS key/certificate pair is incomplete. "
            "Restore both files from a backup; do not delete only one."
        )

    private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    now = datetime.now(timezone.utc)
    name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Audio Steganography FYP Local Hub",
        )
    ])

    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(private, hashes.SHA256())
    )

    KEY.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    try:
        KEY.chmod(0o600)
    except OSError:
        pass

    CERT.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )


# =====================================================================
# CENTRAL MESSAGE HUB
# =====================================================================

class MessageHub:
    def __init__(
        self,
        host="127.0.0.1",
        port=DEFAULT_PORT,
        log_callback=None,
        status_callback=None,
    ):
        self.host = host
        self.port = int(port)
        self.log_callback = log_callback
        self.status_callback = status_callback

        self.sessions = {}
        self.session_lock = threading.Lock()

        self.stop_event = threading.Event()
        self.listener = None
        self.listener_lock = threading.Lock()

        self.active_connections = set()
        self.connections_lock = threading.Lock()

        self._init_db()
        create_local_certificate()

        self.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls_context.load_cert_chain(str(CERT), str(KEY))

    def _log(self, text, level="info"):
        if self.log_callback:
            try:
                self.log_callback(str(text), level)
            except Exception:
                pass
        else:
            print(str(text), flush=True)

    def _status(self, status, detail=""):
        if self.status_callback:
            try:
                self.status_callback(status, detail)
            except Exception:
                pass

    @contextmanager
    def db(self):
        connection = sqlite3.connect(DATABASE, timeout=15)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _init_db(self):
        DATA.mkdir(parents=True, exist_ok=True)
        FILES.mkdir(parents=True, exist_ok=True)

        with self.db() as database:
            database.execute(
                """CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    salt BLOB NOT NULL,
                    password_digest BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )"""
            )

            database.execute(
                """CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    sender TEXT NOT NULL REFERENCES users(username),
                    recipient TEXT NOT NULL REFERENCES users(username),
                    mode TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    is_evaluation INTEGER NOT NULL DEFAULT 0
                )"""
            )

            # Migrate existing v6 databases safely.
            message_columns = {
                row["name"]
                for row in database.execute(
                    "PRAGMA table_info(messages)"
                )
            }

            if "is_evaluation" not in message_columns:
                database.execute(
                    "ALTER TABLE messages ADD COLUMN is_evaluation "
                    "INTEGER NOT NULL DEFAULT 0"
                )

            database.execute(
                "CREATE INDEX IF NOT EXISTS idx_inbox "
                "ON messages(recipient, created_at)"
            )

    @staticmethod
    def _hash_password(password, salt):
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
            dklen=32,
        )

    def _session(self, username):
        token = secrets.token_urlsafe(32)
        with self.session_lock:
            self.sessions[token] = (
                username,
                time.time() + 12 * 60 * 60,
            )
        return token

    def _require_user(self, request):
        token = request.get("token")

        with self.session_lock:
            session = (
                self.sessions.get(token)
                if isinstance(token, str)
                else None
            )

            if not session or session[1] < time.time():
                raise PermissionError(
                    "Session missing or expired. Please log in again."
                )

            return session[0]

    def stop(self):
        """Request a graceful stop and close the listening/client sockets."""
        self.stop_event.set()

        with self.listener_lock:
            listener = self.listener
            self.listener = None

        if listener is not None:
            try:
                listener.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                listener.close()
            except OSError:
                pass

        with self.connections_lock:
            connections = list(self.active_connections)

        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                connection.close()
            except OSError:
                pass

    def handle(self, connection, peer):
        with self.connections_lock:
            self.active_connections.add(connection)

        try:
            with connection:
                connection.settimeout(120)

                with self.tls_context.wrap_socket(
                    connection,
                    server_side=True,
                ) as tls_socket:
                    self._handle_tls(tls_socket)

        except (ConnectionError, OSError, ssl.SSLError) as exc:
            if not self.stop_event.is_set():
                self._log(
                    f"[CONNECTION] {peer}: {type(exc).__name__}: {exc}",
                    "warning",
                )

        except Exception as exc:
            self._log(
                f"[SERVER ERROR] {peer}: {type(exc).__name__}: {exc}",
                "error",
            )

        finally:
            with self.connections_lock:
                self.active_connections.discard(connection)

    def _handle_tls(self, sock):
        try:
            request = receive_json(sock)
            action = request.get("action")

            # ---------------------------------------------------------
            # ACCOUNT REGISTRATION
            # ---------------------------------------------------------
            if action == "register":
                username = str(
                    request.get("username", "")
                ).strip().lower()
                password = request.get("password", "")

                if not USERNAME_RE.fullmatch(username):
                    raise ValueError(
                        "Username: 3-24 lowercase letters, digits or "
                        "underscores; start with a letter."
                    )

                if (
                    not isinstance(password, str)
                    or len(password) < 10
                    or len(password) > 256
                ):
                    raise ValueError(
                        "Password must be between 10 and 256 characters."
                    )

                salt = secrets.token_bytes(16)
                digest = self._hash_password(password, salt)

                try:
                    with self.db() as database:
                        database.execute(
                            "INSERT INTO users VALUES (?,?,?,?)",
                            (
                                username,
                                salt,
                                digest,
                                datetime.now(timezone.utc).isoformat(
                                    timespec="seconds"
                                ),
                            ),
                        )
                except sqlite3.IntegrityError as exc:
                    raise ValueError(
                        "Username already exists."
                    ) from exc

                send_json(
                    sock,
                    {
                        "ok": True,
                        "username": username,
                        "token": self._session(username),
                    },
                )

                self._log(f"[REGISTER] {username}", "success")
                return

            # ---------------------------------------------------------
            # ACCOUNT LOGIN - DISTINCT FEEDBACK FOR FYP DEMONSTRATION
            # ---------------------------------------------------------
            if action == "login":
                username = str(
                    request.get("username", "")
                ).strip().lower()
                password = request.get("password", "")

                with self.db() as database:
                    record = database.execute(
                        "SELECT * FROM users WHERE username=?",
                        (username,),
                    ).fetchone()

                if record is None:
                    raise LookupError(
                        "Account does not exist. Please create an account."
                    )

                if (
                    not isinstance(password, str)
                    or not secrets.compare_digest(
                        record["password_digest"],
                        self._hash_password(password, record["salt"]),
                    )
                ):
                    raise PermissionError(
                        "Incorrect password. Please try again."
                    )

                send_json(
                    sock,
                    {
                        "ok": True,
                        "username": username,
                        "token": self._session(username),
                    },
                )

                self._log(f"[LOGIN] {username}", "success")
                return

            # All remaining operations require an authenticated session.
            username = self._require_user(request)

            # ---------------------------------------------------------
            # LOGOUT
            # ---------------------------------------------------------
            if action == "logout":
                with self.session_lock:
                    self.sessions.pop(request["token"], None)

                send_json(sock, {"ok": True})
                self._log(f"[LOGOUT] {username}", "info")
                return

            # ---------------------------------------------------------
            # REGISTERED USER LIST
            # ---------------------------------------------------------
            if action == "users":
                with self.db() as database:
                    users = [
                        row["username"]
                        for row in database.execute(
                            "SELECT username FROM users "
                            "WHERE username<>? ORDER BY username",
                            (username,),
                        )
                    ]

                send_json(sock, {"ok": True, "users": users})
                return

            # ---------------------------------------------------------
            # ACCOUNT INBOX
            # ---------------------------------------------------------
            if action == "inbox":
                with self.db() as database:
                    entries = [
                        dict(row)
                        for row in database.execute(
                            """SELECT message_id, sender, mode, size,
                                      sha256, created_at
                               FROM messages
                               WHERE recipient=?
                               ORDER BY created_at DESC LIMIT 200""",
                            (username,),
                        )
                    ]

                send_json(sock, {"ok": True, "messages": entries})
                return

            # ---------------------------------------------------------
            # SEND / ROUTE STEGO-WAV
            # ---------------------------------------------------------
            if action == "send":
                recipient = request.get("recipient")
                mode = request.get("mode")
                size = request.get("size")
                sha = request.get("sha256")
                is_evaluation = request.get("evaluation", False)
                if not isinstance(is_evaluation, bool):
                    raise ValueError("Invalid evaluation message flag.")

                if (
                    not isinstance(recipient, str)
                    or not USERNAME_RE.fullmatch(recipient)
                ):
                    raise ValueError(
                        "Choose a valid registered recipient."
                    )

                if recipient == username:
                    raise ValueError(
                        "Choose a different account as the recipient."
                    )

                if mode not in ("casual", "confidential"):
                    raise ValueError("Invalid communication mode.")

                if not isinstance(size, int) or not 0 < size <= MAX_AUDIO:
                    raise ValueError(
                        "Audio size must be 1 byte to 50 MiB."
                    )

                if (
                    not isinstance(sha, str)
                    or not re.fullmatch(r"[a-f0-9]{64}", sha)
                ):
                    raise ValueError("Invalid SHA-256 digest.")

                with self.db() as database:
                    recipient_exists = database.execute(
                        "SELECT 1 FROM users WHERE username=?",
                        (recipient,),
                    ).fetchone()

                if not recipient_exists:
                    raise ValueError("Recipient account not found.")

                message_id = uuid.uuid4().hex
                temporary_path = FILES / f"{message_id}.part"
                final_path = FILES / f"{message_id}.wav"

                send_json(sock, {"ok": True, "ready": True})

                try:
                    receive_file(
                        sock,
                        temporary_path,
                        size,
                        sha,
                    )

                    with wave.open(str(temporary_path), "rb") as wav_file:
                        if (
                            wav_file.getcomptype() != "NONE"
                            or wav_file.getsampwidth() != 2
                            or wav_file.getnframes() < 1
                        ):
                            raise ValueError(
                                "Received file is not supported 16-bit PCM WAV."
                            )

                    temporary_path.replace(final_path)

                    with self.db() as database:
                        database.execute(
                            """INSERT INTO messages
                               (message_id, sender, recipient, mode, size,
                                sha256, created_at, is_evaluation)
                               VALUES (?,?,?,?,?,?,?,?)""",
                            (
                                message_id,
                                username,
                                recipient,
                                mode,
                                size,
                                sha,
                                datetime.now(timezone.utc).isoformat(
                                    timespec="seconds"
                                ),
                                1 if is_evaluation else 0,
                            ),
                        )

                    send_json(
                        sock,
                        {"ok": True, "message_id": message_id},
                    )

                    self._log(
                        f"[ROUTED] {username} -> {recipient} "
                        f"({mode}, {size} bytes)",
                        "success",
                    )

                except Exception:
                    final_path.unlink(missing_ok=True)
                    raise

                finally:
                    temporary_path.unlink(missing_ok=True)

                return

            # ---------------------------------------------------------
            # DELETE EVALUATION MESSAGE - SENDER-OWNED TEST RECORDS ONLY
            # ---------------------------------------------------------
            if action == "delete_evaluation_message":
                message_id = request.get("message_id")

                if (
                    not isinstance(message_id, str)
                    or not re.fullmatch(r"[0-9a-f]{32}", message_id)
                ):
                    raise ValueError("Invalid message ID.")

                with self.db() as database:
                    record = database.execute(
                        """SELECT message_id FROM messages
                           WHERE message_id=? AND sender=? AND is_evaluation=1""",
                        (message_id, username),
                    ).fetchone()

                    if record is None:
                        raise PermissionError(
                            "Only the sender can delete its own evaluation test message."
                        )

                    database.execute(
                        "DELETE FROM messages "
                        "WHERE message_id=? AND sender=? AND is_evaluation=1",
                        (message_id, username),
                    )

                (FILES / f"{message_id}.wav").unlink(missing_ok=True)

                send_json(sock, {"ok": True, "deleted": True})

                self._log(
                    f"[EVALUATION CLEANUP] {username} "
                    f"deleted test message {message_id}",
                    "info",
                )

                return

            # ---------------------------------------------------------
            # DOWNLOAD - RECIPIENT ONLY
            # ---------------------------------------------------------
            if action == "download":
                message_id = request.get("message_id")

                if (
                    not isinstance(message_id, str)
                    or not re.fullmatch(r"[0-9a-f]{32}", message_id)
                ):
                    raise ValueError("Invalid message ID.")

                with self.db() as database:
                    record = database.execute(
                        """SELECT * FROM messages
                           WHERE message_id=? AND recipient=?""",
                        (message_id, username),
                    ).fetchone()

                if record is None:
                    raise PermissionError(
                        "Message not found in YOUR inbox."
                    )

                wav_path = FILES / f"{message_id}.wav"

                if not wav_path.is_file():
                    raise FileNotFoundError(
                        "Stored WAV could not be found on server."
                    )

                send_json(
                    sock,
                    {
                        "ok": True,
                        "size": record["size"],
                        "sha256": record["sha256"],
                    },
                )

                stream_file(sock, wav_path)
                self._log(
                    f"[DOWNLOAD] {username} downloaded {message_id}",
                    "info",
                )
                return

            raise ValueError("Unknown network action.")

        except Exception as exc:
            try:
                send_json(
                    sock,
                    {"ok": False, "error": str(exc)},
                )
            except (OSError, ssl.SSLError):
                pass

    def run(self):
        """Run the listener until stop() is called."""
        listener = None
        failure = None

        try:
            if self.stop_event.is_set():
                return

            listener = socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM,
            )

            if sys.platform == "win32":
                listener.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_EXCLUSIVEADDRUSE,
                    1,
                )
            else:
                listener.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_REUSEADDR,
                    1,
                )

            with self.listener_lock:
                self.listener = listener

            if self.stop_event.is_set():
                return

            listener.bind((self.host, self.port))
            listener.listen(20)
            listener.settimeout(0.5)

            fingerprint = hashlib.sha256(
                ssl.PEM_cert_to_DER_cert(CERT.read_text("ascii"))
            ).hexdigest()

            self._log("=" * 58, "info")
            self._log("AUDIO STEGANOGRAPHY FYP - MULTI-USER HUB", "success")
            self._log(
                f"Listening on {self.host}:{self.port}",
                "success",
            )
            self._log(f"Database: {DATABASE}", "info")
            self._log(f"Certificate: {CERT}", "info")
            self._log(f"Certificate SHA-256: {fingerprint}", "info")
            self._log(
                "For LAN, copy ONLY server_certificate.pem to each client. "
                "NEVER copy server_private_key.pem.",
                "warning",
            )
            self._log("=" * 58, "info")

            self._status("RUNNING", "")

            while not self.stop_event.is_set():
                try:
                    connection, peer = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self.stop_event.is_set():
                        break
                    raise

                if self.stop_event.is_set():
                    connection.close()
                    break

                thread = threading.Thread(
                    target=self.handle,
                    args=(connection, peer),
                    daemon=True,
                )
                thread.start()

        except Exception as exc:
            if not self.stop_event.is_set():
                failure = exc
                self._log(
                    f"SERVER ERROR: {type(exc).__name__}: {exc}",
                    "error",
                )
                self._status("ERROR", str(exc))

        finally:
            self.stop_event.set()

            with self.listener_lock:
                current_listener = self.listener
                self.listener = None

            if current_listener is not None:
                try:
                    current_listener.close()
                except OSError:
                    pass

            if listener is not None:
                try:
                    listener.close()
                except OSError:
                    pass

            with self.connections_lock:
                connections = list(self.active_connections)

            for connection in connections:
                try:
                    connection.close()
                except OSError:
                    pass

            if failure is None:
                self._log("Server stopped; listening socket released.", "success")
                self._status("STOPPED", "")

        if failure is not None:
            raise failure


# =====================================================================
# GRAPHICAL SERVER CONTROL WINDOW
# =====================================================================

class ServerControlWindow:
    BG = "#0b1324"
    CARD = "#14223d"
    FG = "#eef4ff"
    MUTED = "#9db0cc"
    CYAN = "#5ecbff"
    GREEN = "#168b58"
    RED = "#b83e48"

    def __init__(self, root):
        self.root = root
        self.hub = None
        self.server_thread = None
        self.events = queue.Queue()
        self.closing = False

        self.host_mode = tk.StringVar(value="local")
        self.status_var = tk.StringVar(value="STOPPED")
        self.connection_var = tk.StringVar(value="")

        root.title("Audio Steganography FYP - Server Control")
        root.geometry("760x590")
        root.minsize(680, 520)
        root.configure(bg=self.BG)

        self._build()
        root.protocol("WM_DELETE_WINDOW", self._close)
        root.after(120, self._poll_events)

    def _build(self):
        tk.Label(
            self.root,
            text="AUDIO STEGANOGRAPHY FYP",
            bg=self.BG,
            fg=self.CYAN,
            font=("Segoe UI", 19, "bold"),
        ).pack(anchor="w", padx=22, pady=(18, 2))

        tk.Label(
            self.root,
            text="MULTI-USER TCP/TLS SERVER CONTROL PANEL",
            bg=self.BG,
            fg=self.MUTED,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", padx=24, pady=(0, 14))

        panel = tk.Frame(
            self.root,
            bg=self.CARD,
            padx=17,
            pady=14,
        )
        panel.pack(fill="x", padx=20, pady=(0, 12))

        status_row = tk.Frame(panel, bg=self.CARD)
        status_row.pack(fill="x")

        tk.Label(
            status_row,
            text="SERVER STATUS",
            bg=self.CARD,
            fg=self.FG,
            font=("Segoe UI", 11, "bold"),
        ).pack(side="left")

        self.status_badge = tk.Label(
            status_row,
            textvariable=self.status_var,
            bg="#59323a",
            fg="white",
            font=("Segoe UI", 11, "bold"),
            padx=13,
            pady=5,
        )
        self.status_badge.pack(side="right")

        tk.Label(
            panel,
            text="Listening interface",
            bg=self.CARD,
            fg=self.MUTED,
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", pady=(13, 4))

        for label, value in (
            ("This computer only (127.0.0.1)", "local"),
            ("Allow other laptops on the same LAN (0.0.0.0)", "lan"),
        ):
            tk.Radiobutton(
                panel,
                text=label,
                variable=self.host_mode,
                value=value,
                command=self._update_connection,
                bg=self.CARD,
                fg=self.FG,
                selectcolor=self.BG,
                activebackground=self.CARD,
                activeforeground=self.FG,
                font=("Segoe UI", 10),
            ).pack(anchor="w", pady=2)

        tk.Label(
            panel,
            text=f"TCP Port: {DEFAULT_PORT}",
            bg=self.CARD,
            fg=self.FG,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(10, 4))

        tk.Label(
            panel,
            textvariable=self.connection_var,
            bg=self.CARD,
            fg=self.CYAN,
            font=("Segoe UI", 10, "bold"),
            wraplength=680,
            justify="left",
        ).pack(anchor="w", pady=(7, 4))

        buttons = tk.Frame(panel, bg=self.CARD)
        buttons.pack(fill="x", pady=(10, 0))

        self.start_button = tk.Button(
            buttons,
            text="START SERVER",
            command=self._start,
            bg=self.GREEN,
            fg="white",
            activebackground="#20a66c",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            font=("Segoe UI", 10, "bold"),
            padx=18,
            pady=10,
        )
        self.start_button.pack(side="left", padx=(0, 10))

        self.stop_button = tk.Button(
            buttons,
            text="STOP SERVER",
            command=self._stop,
            bg=self.RED,
            fg="white",
            activebackground="#d94d58",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            font=("Segoe UI", 10, "bold"),
            padx=18,
            pady=10,
            state="disabled",
        )
        self.stop_button.pack(side="left")

        log_frame = tk.Frame(
            self.root,
            bg=self.CARD,
            padx=13,
            pady=11,
        )
        log_frame.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=(0, 12),
        )

        tk.Label(
            log_frame,
            text="SERVER ACTIVITY LOG",
            bg=self.CARD,
            fg=self.FG,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(0, 7))

        log_container = tk.Frame(log_frame, bg=self.CARD)
        log_container.pack(fill="both", expand=True)

        scrollbar = tk.Scrollbar(log_container)
        scrollbar.pack(side="right", fill="y")

        self.log_text = tk.Text(
            log_container,
            bg="#08101e",
            fg="#dce8f7",
            insertbackground="white",
            relief="flat",
            wrap="word",
            font=("Consolas", 9),
            yscrollcommand=scrollbar.set,
            state="disabled",
        )
        self.log_text.pack(side="left", fill="both", expand=True)
        scrollbar.configure(command=self.log_text.yview)

        self.log_text.tag_configure("success", foreground="#4ade80")
        self.log_text.tag_configure("error", foreground="#f87171")
        self.log_text.tag_configure("warning", foreground="#fbbf24")
        self.log_text.tag_configure("info", foreground=self.CYAN)

        tk.Label(
            self.root,
            text=(
                "Accounts and received messages are stored in fyp_v6_data. "
                "Keep this window open while users are communicating."
            ),
            bg=self.BG,
            fg=self.MUTED,
            font=("Segoe UI", 8),
        ).pack(anchor="w", padx=22, pady=(0, 12))

        self._update_connection()
        self._append("Server control opened. Server is stopped.", "info")

    @staticmethod
    def _lan_ip():
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 80))
            return probe.getsockname()[0]
        except OSError:
            try:
                return socket.gethostbyname(socket.gethostname())
            except OSError:
                return "Open ipconfig to find the server IPv4 address"
        finally:
            probe.close()

    def _update_connection(self):
        if self.host_mode.get() == "lan":
            self.connection_var.set(
                f"Other laptops should connect to {self._lan_ip()}:{DEFAULT_PORT}."
            )
        else:
            self.connection_var.set(
                f"Local clients should connect to 127.0.0.1:{DEFAULT_PORT}."
            )

    def _append(self, text, level="info"):
        self.log_text.configure(state="normal")
        self.log_text.insert(
            "end",
            f"{time.strftime('%H:%M:%S')}  {text}\n",
            level,
        )
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _queue_log(self, text, level="info"):
        self.events.put(("log", (text, level)))

    def _queue_status(self, status, detail=""):
        self.events.put(("status", (status, detail)))

    def _start(self):
        if self.server_thread and self.server_thread.is_alive():
            return

        host = (
            "127.0.0.1"
            if self.host_mode.get() == "local"
            else "0.0.0.0"
        )

        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status_var.set("STARTING...")
        self.status_badge.configure(bg="#8a6a20")

        try:
            self.hub = MessageHub(
                host=host,
                port=DEFAULT_PORT,
                log_callback=self._queue_log,
                status_callback=self._queue_status,
            )
        except Exception as exc:
            self.hub = None
            self.start_button.configure(state="normal")
            self.stop_button.configure(state="disabled")
            self.status_var.set("ERROR")
            self.status_badge.configure(bg="#8b2525")
            self._append(f"Cannot prepare server: {exc}", "error")
            messagebox.showerror(
                "Server setup error",
                str(exc),
                parent=self.root,
            )
            return

        self.server_thread = threading.Thread(
            target=self._run_hub,
            args=(self.hub,),
            daemon=True,
        )
        self.server_thread.start()
        self._append(f"Starting server on {host}:{DEFAULT_PORT}...", "info")
        self._update_connection()

    def _run_hub(self, hub):
        try:
            hub.run()
        except Exception as exc:
            self._queue_log(
                f"Server failed: {type(exc).__name__}: {exc}",
                "error",
            )

    def _stop(self):
        if self.hub is None:
            self._set_stopped()
            return

        self.status_var.set("STOPPING...")
        self.status_badge.configure(bg="#8a6a20")
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="disabled")
        self._append("Stop requested. Closing listener and active connections...", "warning")
        self.hub.stop()

    def _set_stopped(self):
        self.status_var.set("STOPPED")
        self.status_badge.configure(bg="#59323a")
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.hub = None

    def _poll_events(self):
        if self.closing:
            return

        try:
            while True:
                event, payload = self.events.get_nowait()

                if event == "log":
                    text, level = payload
                    self._append(text, level)

                elif event == "status":
                    status, detail = payload

                    if status == "RUNNING":
                        self.status_var.set("RUNNING")
                        self.status_badge.configure(bg=self.GREEN)
                        self.start_button.configure(state="disabled")
                        self.stop_button.configure(state="normal")
                        self._append("Server is ready for user connections.", "success")

                    elif status == "STOPPED":
                        self._set_stopped()

                    elif status == "ERROR":
                        self.status_var.set("ERROR")
                        self.status_badge.configure(bg="#8b2525")
                        self.start_button.configure(state="normal")
                        self.stop_button.configure(state="disabled")
                        self.hub = None
                        self._append(detail, "error")
                        messagebox.showerror(
                            "Cannot start server",
                            f"{detail}\n\nCheck whether another application is already using Port {DEFAULT_PORT}.",
                            parent=self.root,
                        )

        except queue.Empty:
            pass

        if self.root.winfo_exists():
            self.root.after(120, self._poll_events)

    def _close(self):
        if self.hub is not None:
            if not messagebox.askyesno(
                "Stop server?",
                "The server is running. Stop it and close this window?",
                parent=self.root,
            ):
                return
            self.hub.stop()
            if self.server_thread and self.server_thread.is_alive():
                self.server_thread.join(timeout=2.0)

        self.closing = True
        self.root.destroy()


# =====================================================================
# ENTRY POINT
# =====================================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="FYP multi-user stego-audio message hub"
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Run without the graphical server controller",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Open the graphical server controller explicitly",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="127.0.0.1 for local tests; 0.0.0.0 for LAN tests",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
    )
    args = parser.parse_args()

    # Preserve compatibility with automated tests and existing CLI commands:
    # explicitly supplying --host or --port means command-line server mode.
    # Running the file with no arguments opens the GUI controller.
    cli_requested = (
        args.cli or "--host" in sys.argv or "--port" in sys.argv
    ) and not args.gui

    if cli_requested:
        hub = MessageHub(args.host, args.port)
        try:
            hub.run()
        except KeyboardInterrupt:
            hub.stop()
            print("\nServer stopped.", flush=True)
    else:
        root = tk.Tk()
        ServerControlWindow(root)
        root.mainloop()
