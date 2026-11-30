
"""FYP integrated edition: ORIGINAL v5.7 visual UI + v6 user accounts + AES.

Run:
    python fyp_server.py
    python fyp_v57_integrated.py

Original main_app_v5_7.py is imported, NOT edited or replaced.
Its original tabs, audio preview, LSB animation, explorers and metrics remain.
"""

import json
import queue
import re
import threading
import time
import tkinter as tk

from pathlib import Path
from tkinter import messagebox, simpledialog, ttk

import psutil

import main_app_v5_7 as legacy
from extract_message import extract_message
from fyp_network import HubClient
from fyp_security import PREFIX, decrypt_text, encrypt_text


class OriginalGUIWithAccounts(legacy.AudioSteganographyApp):

    def __init__(self, root):

        self.session_user = None
        self.client = None
        self.addon_events = queue.Queue()
        self.inbox_records = {}
        self.current_send = None
        self.encryption_ms = 0.0
        self._pending_decrypt = None

        self.account_window = None
        self.auth_busy = False

        self.recipient_var = tk.StringVar(value="")
        self.security_mode = tk.StringVar(value="casual")
        self.secret_phrase = tk.StringVar(value="")

        self.account_text = tk.StringVar(value="Not logged in")
        self.inbox_text = tk.StringVar(
            value="Log in to access your inbox."
        )

        super().__init__(root)

        root.title(
            "Audio Steganography FYP | Original v5.7 GUI + Multi-User & AES"
        )

        root.after(80, self._poll_addon)
        root.after(160, self._open_login)

    # ============================================================
    # ORIGINAL RECEIVER INTEGRATION
    # ============================================================

    def _auto_start_receiver(self):

        self.receiver_status.set(
            "Hub-based inbox: use REFRESH INBOX to receive"
        )

        self.receiver_status_label.configure(
            fg=legacy.CYAN
        )

        self.start_button.configure(
            text="REFRESH MY INBOX",
            state="normal"
        )

        self.stop_button.configure(
            text="HUB OWNS PORT 5000",
            state="disabled"
        )

        self._append_log(
            self.receiver_log,
            "Multi-user mode: central hub owns Port 5000."
        )

    def _start_receiver(self):
        self._refresh_inbox()

    def _stop_receiver(self):
        return

    # ============================================================
    # SENDER TAB
    # ============================================================

    def _build_sender_tab(self, frame):

        super()._build_sender_tab(frame)

        parent = self.message_input.master

        self._label(
            parent,
            "Registered recipient",
            bold=True
        ).pack(anchor="w", pady=(5, 4))

        row = tk.Frame(
            parent,
            bg=parent.cget("bg")
        )

        row.pack(fill="x", pady=(0, 10))

        self.recipient_menu = ttk.Combobox(
            row,
            textvariable=self.recipient_var,
            state="readonly",
            width=34,
            font=("Segoe UI", 10),
            values=[]
        )

        self.recipient_menu.pack(
            side="left",
            fill="x",
            expand=True,
            padx=(0, 10)
        )

        self._button(
            row,
            "REFRESH USERS",
            self._refresh_users,
            variant="secondary",
            padx=11,
            pady=7
        ).pack(side="left")

        self._label(
            parent,
            "Communication security level",
            bold=True
        ).pack(anchor="w", pady=(2, 4))

        modes = tk.Frame(
            parent,
            bg=parent.cget("bg")
        )

        modes.pack(fill="x", pady=(0, 6))

        for name, label in [
            ("casual", "Casual - LSB only"),
            ("confidential", "Confidential - AES-GCM + LSB")
        ]:

            tk.Radiobutton(
                modes,
                text=label,
                variable=self.security_mode,
                value=name,
                command=self._update_mode,
                bg=modes.cget("bg"),
                fg=legacy.FG,
                activebackground=modes.cget("bg"),
                activeforeground=legacy.FG,
                selectcolor=legacy.BUTTON_NEUTRAL,
                font=("Segoe UI", 10)
            ).pack(side="left", padx=(0, 18))

        self.phrase_label = self._label(
            parent,
            "Shared confidential passphrase (12+ characters; agree separately)",
            size=9
        )

        self.phrase_entry = self._entry_widget(
            parent,
            textvariable=self.secret_phrase,
            show="*",
            font=("Segoe UI", 10)
        )

        self._update_mode()

    # ============================================================
    # RECEIVER TAB
    # ============================================================

    def _build_receiver_tab(self, frame):

        super()._build_receiver_tab(frame)

        self.start_button.configure(
            text="REFRESH MY INBOX"
        )

        self.stop_button.configure(
            text="HUB OWNS PORT 5000",
            state="disabled"
        )

        self.receiver_status.set(
            "Account inbox mode - no local TCP listener"
        )

    @staticmethod
    def _labels_under(widget):

        for child in widget.winfo_children():

            if isinstance(child, tk.Label):
                yield child

            yield from OriginalGUIWithAccounts._labels_under(child)

    # ============================================================
    # MAIN INTERFACE
    # ============================================================

    def _build_interface(self):

        super()._build_interface()

        replacements = {

            "Receiver IPv4 Address":
                "TCP Message Hub IPv4 Address",

            "Start TCP Receiver":
                "Refresh Account Inbox (TCP Hub)",

            "Choose where to send the stego-audio over TCP/IP.":
                "Address of the account hub (localhost 127.0.0.1 for one-PC tests).",

            "Listen for incoming stego-audio and save the WAV without extracting it.":
                "Download account-directed stego-WAV files using MY INBOX; extract them manually here.",

            "Green receiver status means THIS application owns TCP port 5000.":
                "The central message hub owns TCP port 5000; this window uses a logged-in account.",

            "TCP Port: 5000  |  For this laptop use 127.0.0.1":
                "Message hub port: 5000 | Received files appear after inbox download",

            "TCP Port: 5000 | Use 127.0.0.1 for one-laptop testing":
                "Hub port: 5000 | Set or change the IP address when logging in"
        }

        for item in self._labels_under(self.notebook):

            try:

                original = item.cget("text")

                if original in replacements:
                    item.configure(
                        text=replacements[original]
                    )

            except tk.TclError:
                pass

        def fix_ip_entries(parent):

            for child in parent.winfo_children():

                if (
                    isinstance(child, tk.Entry)
                    and child.cget("textvariable") in (
                        str(self.sender_ip_var),
                        str(self.receiver_ip_var)
                    )
                ):

                    child.configure(
                        state="readonly",
                        bg=legacy.READONLY_BG,
                        fg=legacy.READONLY_FG,
                        readonlybackground=legacy.READONLY_BG
                    )

                fix_ip_entries(child)

        fix_ip_entries(self.notebook)

        # Account toolbar

        topbar = tk.Frame(
            self.root,
            bg=legacy.CARD_BG
        )

        topbar.pack(
            fill="x",
            padx=15,
            pady=(0, 6),
            before=self.notebook
        )

        self._label(
            topbar,
            "  Account:",
            color=legacy.CYAN,
            bold=True
        ).pack(side="left", padx=(8, 5))

        self.account_badge = tk.Label(
            topbar,
            textvariable=self.account_text,
            bg=legacy.BUTTON_PRIMARY,
            fg="#ffffff",
            font=("Segoe UI", 15, "bold"),
            padx=15,
            pady=6,
            relief="flat"
        )

        self.account_badge.pack(
            side="left",
            padx=(2, 0),
            pady=4
        )

        self._button(
            topbar,
            "LOG OUT / SWITCH USER",
            self._logout,
            variant="secondary",
            padx=10,
            pady=6
        ).pack(side="right", padx=8, pady=5)

        self._button(
            topbar,
            "MY INBOX",
            self._show_inbox,
            variant="primary",
            padx=10,
            pady=6
        ).pack(side="right", pady=5)

        # Inbox tab

        page = legacy.ScrollablePage(
            self.notebook,
            padx=13,
            pady=11
        )

        self.notebook.insert(
            2,
            page,
            text="✉  MY ACCOUNT INBOX"
        )

        self.inbox_page = page

        self.scroll_pages[str(page)] = page

        self._build_inbox(page.content)

        legacy.emphasize_interactive_descendants(
            self.notebook
        )

    # ============================================================
    # COMMUNICATION MODE
    # ============================================================

    def _update_mode(self):

        if self.security_mode.get() == "confidential":

            self.phrase_label.pack(
                fill="x",
                pady=(4, 3)
            )

            self.phrase_entry.pack(
                fill="x",
                pady=(0, 10)
            )

        else:

            self.phrase_label.pack_forget()
            self.phrase_entry.pack_forget()

            self.secret_phrase.set("")

    # ============================================================
    # INBOX
    # ============================================================

    def _build_inbox(self, frame):

        card = self._card(frame)

        card.pack(
            fill="both",
            expand=True
        )

        self._step_heading(
            card,
            1,
            "My Received Stego-Audio",
            "Messages are addressed to your logged-in account, "
            "not every local receiver window."
        )

        row = tk.Frame(
            card,
            bg=card.cget("bg")
        )

        row.pack(fill="x", pady=(0, 10))

        self._button(
            row,
            "REFRESH MY INBOX",
            self._refresh_inbox,
            variant="primary",
            padx=12,
            pady=9
        ).pack(side="left", padx=(0, 8))

        self._button(
            row,
            "DOWNLOAD SELECTED WAV",
            self._download_selected,
            variant="secondary",
            padx=12,
            pady=9
        ).pack(side="left")

        self._label(
            card,
            "After download, RECEIVE & EXTRACT opens with the WAV ready. "
            "Press EXTRACT HIDDEN MESSAGE there to recover it.",
            size=9,
            color=legacy.MUTED
        ).pack(anchor="w", pady=(0, 10))

        fields = ("when", "from", "mode", "bytes", "id")

        self.inbox_tree = ttk.Treeview(
            card,
            columns=fields,
            show="headings",
            height=12
        )

        widths = (185, 140, 180, 110, 230)

        for key, width in zip(fields, widths):

            self.inbox_tree.heading(
                key,
                text=key.upper()
            )

            self.inbox_tree.column(
                key,
                width=width,
                anchor="w",
                stretch=key == "id"
            )

        self.inbox_tree.pack(
            fill="both",
            expand=True,
            pady=(0, 12)
        )

        tk.Label(
            card,
            textvariable=self.inbox_text,
            bg=card.cget("bg"),
            fg=legacy.FG,
            font=("Segoe UI", 10),
            anchor="w",
            justify="left",
            wraplength=1050
        ).pack(fill="x")

    # ============================================================
    # LOGIN WINDOW - IMPROVED STATUS INDICATORS
    # ============================================================

    def _open_login(self):

        if self.closing or self.account_window is not None:
            return

        dlg = tk.Toplevel(self.root)

        self.account_window = dlg

        dlg.title("FYP - Login / Create Account")
        dlg.configure(bg=legacy.BG)
        dlg.resizable(False, False)
        dlg.transient(self.root)
        dlg.grab_set()

        dlg.protocol(
            "WM_DELETE_WINDOW",
            self._cancel_login
        )

        width, height = 540, 475

        self.root.update_idletasks()

        x = max(
            0,
            self.root.winfo_rootx()
            + (self.root.winfo_width() - width) // 2
        )

        y = max(
            0,
            self.root.winfo_rooty()
            + (self.root.winfo_height() - height) // 2
        )

        dlg.geometry(
            f"{width}x{height}+{x}+{y}"
        )

        dlg.minsize(width, height)

        outer = tk.Frame(
            dlg,
            bg=legacy.BG,
            padx=26,
            pady=22
        )

        outer.pack(
            fill="both",
            expand=True
        )

        self._label(
            outer,
            "MULTI-USER ACCOUNT",
            size=18,
            color=legacy.CYAN,
            bold=True
        ).pack(anchor="w")

        self._label(
            outer,
            "Connect to the FYP server, then log in or create an account.",
            size=9,
            color=legacy.MUTED
        ).pack(anchor="w", pady=(4, 15))

        self._label(
            outer,
            "Hub IPv4 address"
        ).pack(anchor="w")

        self.login_host_entry = self._entry_widget(
            outer,
            textvariable=self.sender_ip_var
        )

        self.login_host_entry.pack(
            fill="x",
            pady=(3, 10)
        )

        self._label(
            outer,
            "Username (3-24 letters/digits/underscores)"
        ).pack(anchor="w")

        self.login_username_var = tk.StringVar()

        self.login_username_entry = self._entry_widget(
            outer,
            textvariable=self.login_username_var
        )

        self.login_username_entry.pack(
            fill="x",
            pady=(3, 10)
        )

        self._label(
            outer,
            "Account password (minimum 10 characters for registration)"
        ).pack(anchor="w")

        self.login_password_var = tk.StringVar()

        self.login_password_entry = self._entry_widget(
            outer,
            textvariable=self.login_password_var,
            show="*"
        )

        self.login_password_entry.pack(
            fill="x",
            pady=(3, 10)
        )

        # PROMINENT STATUS PANEL

        self.auth_status = tk.StringVar(
            value="Enter your details, or create a new account."
        )

        self.auth_status_frame = tk.Frame(
            outer,
            bg="#142b45",
            padx=11,
            pady=9
        )

        self.auth_status_frame.pack(
            fill="x",
            pady=(5, 12)
        )

        tk.Label(
            self.auth_status_frame,
            text="ACCOUNT STATUS",
            bg="#142b45",
            fg=legacy.MUTED,
            font=("Segoe UI", 8, "bold"),
            anchor="w"
        ).pack(fill="x")

        self.auth_status_label = tk.Label(
            self.auth_status_frame,
            textvariable=self.auth_status,
            bg="#142b45",
            fg=legacy.CYAN,
            font=("Segoe UI", 10, "bold"),
            wraplength=465,
            justify="left",
            anchor="w",
            height=2
        )

        self.auth_status_label.pack(
            fill="x",
            pady=(3, 0)
        )

        # LOGIN BUTTONS

        buttons = tk.Frame(
            outer,
            bg=legacy.BG
        )

        buttons.pack(
            fill="x",
            pady=(0, 5)
        )

        self.login_button = self._button(
            buttons,
            "LOG IN",
            lambda: self._authenticate(
                False,
                self.login_username_var.get(),
                self.login_password_var.get()
            ),
            variant="primary",
            padx=17,
            pady=9
        )

        self.login_button.pack(
            side="left",
            padx=(0, 10)
        )

        self.register_button = self._button(
            buttons,
            "CREATE ACCOUNT",
            lambda: self._authenticate(
                True,
                self.login_username_var.get(),
                self.login_password_var.get()
            ),
            variant="secondary",
            padx=17,
            pady=9
        )

        self.register_button.pack(
            side="left"
        )

        self._label(
            outer,
            "Passwords are stored as salted hashes on the server. "
            "Use test credentials for your FYP demonstration.",
            size=8,
            color=legacy.MUTED
        ).pack(anchor="w", pady=(8, 0))

        self._set_auth_status(
            "READY — Enter your username and password.",
            "info"
        )

        self.login_password_entry.bind(
            "<Return>",
            lambda _: self._authenticate(
                False,
                self.login_username_var.get(),
                self.login_password_var.get()
            )
        )

        self.login_username_entry.focus_set()

        dlg.lift()
        dlg.focus_force()

    def _cancel_login(self):

        if self.account_window is not None:

            try:
                self.account_window.grab_release()
                self.account_window.destroy()
            except tk.TclError:
                pass

            self.account_window = None

        if self.session_user is None:
            self._on_close()

    # ============================================================
    # STATUS INDICATOR COLOURS
    # ============================================================

    def _set_auth_status(self, text, level="info"):

        self.auth_status.set(str(text))

        styles = {
            "info": ("#142b45", legacy.CYAN),
            "success": ("#123b2c", "#4ade80"),
            "error": ("#48232a", "#ff7b86"),
            "warning": ("#49391c", "#fbbf24")
        }

        background, foreground = styles.get(
            level,
            styles["info"]
        )

        try:

            if (
                self.account_window is not None
                and self.account_window.winfo_exists()
            ):

                self.auth_status_frame.configure(
                    bg=background
                )

                for widget in self.auth_status_frame.winfo_children():
                    widget.configure(bg=background)

                self.auth_status_label.configure(
                    fg=foreground
                )

                self.account_window.update_idletasks()

        except (AttributeError, tk.TclError):
            pass

    # ============================================================
    # ERROR MESSAGE TRANSLATION
    # ============================================================

    @staticmethod
    def _friendly_auth_error(error):

        message = str(error)
        lowered = message.lower()

        if (
            "username already exists" in lowered
            or "unique constraint failed: users.username" in lowered
        ):
            return (
                "USERNAME ALREADY EXISTS — "
                "Choose another username or log in."
            )

        if (
            "account does not exist" in lowered
            or "account not found" in lowered
        ):
            return (
                "ACCOUNT NOT FOUND — "
                "Check the username or create a new account."
            )

        if "incorrect password" in lowered:
            return (
                "INCORRECT PASSWORD — "
                "Check your password and try again."
            )

        if (
            "incorrect username or password" in lowered
            or "invalid credentials" in lowered
        ):
            return (
                "LOGIN FAILED — "
                "The username or password is incorrect."
            )

        if (
            "username:" in lowered
            or "lowercase letters" in lowered
            or "invalid username" in lowered
        ):
            return (
                "INVALID USERNAME — Use 3-24 characters, "
                "start with a letter, and use lowercase letters, "
                "numbers or underscores."
            )

        if (
            "password must be between" in lowered
            or "password must contain" in lowered
        ):
            return (
                "INVALID PASSWORD — "
                "Use between 10 and 256 characters."
            )

        if (
            "actively refused" in lowered
            or "connection refused" in lowered
            or "10061" in lowered
        ):
            return (
                "SERVER OFFLINE — Start the server control window "
                "and check Port 5000."
            )

        if "timed out" in lowered or "timeout" in lowered:
            return (
                "CONNECTION TIMEOUT — "
                "Check the server and network connection."
            )

        if "trusted server certificate not found" in lowered:
            return (
                "CERTIFICATE MISSING — Copy server_certificate.pem "
                "into this computer's fyp_v6_data folder."
            )

        if (
            "certificate does not match" in lowered
            or "certificate verify failed" in lowered
        ):
            return (
                "CERTIFICATE ERROR — The server certificate does not "
                "match the trusted certificate."
            )

        if (
            "getaddrinfo failed" in lowered
            or "name or service not known" in lowered
        ):
            return (
                "INVALID SERVER ADDRESS — "
                "Enter the server computer's IPv4 address."
            )

        return "REQUEST FAILED — " + message

    # ============================================================
    # LOGIN / REGISTRATION PROCESS
    # ============================================================

    def _authenticate(self, create, username, password):

        if getattr(self, "auth_busy", False):
            return

        username = username.strip().lower()
        host = self.sender_ip_var.get().strip()

        if not host:

            self._set_auth_status(
                "SERVER ADDRESS REQUIRED — Enter the hub IP address.",
                "error"
            )

            return

        if not username:

            self._set_auth_status(
                "USERNAME REQUIRED — Enter your username.",
                "error"
            )

            return

        if not re.fullmatch(r"[a-z][a-z0-9_]{2,23}", username):

            self._set_auth_status(
                "INVALID USERNAME — Use 3-24 characters, start with "
                "a letter, then use lowercase letters, numbers or underscores.",
                "error"
            )

            return

        if not password:

            self._set_auth_status(
                "PASSWORD REQUIRED — Enter your password.",
                "error"
            )

            return

        if create and not 10 <= len(password) <= 256:

            self._set_auth_status(
                "PASSWORD TOO SHORT OR TOO LONG — Use 10-256 characters.",
                "error"
            )

            return

        self.auth_busy = True

        self.login_button.configure(
            state="disabled"
        )

        self.register_button.configure(
            state="disabled"
        )

        self._set_auth_status(
            "CREATING ACCOUNT — Connecting securely to the server..."
            if create
            else "CHECKING LOGIN — Connecting securely to the server...",
            "info"
        )

        def work():

            client = None

            try:

                client = HubClient(host=host)

                name = (
                    client.register(username, password)
                    if create
                    else client.login(username, password)
                )

                self.addon_events.put(
                    ("logged_in", (client, name, create))
                )

            except Exception as exc:

                if client is not None:

                    try:
                        client.logout()
                    except Exception:
                        pass

                self.addon_events.put(
                    ("login_error", (str(exc), create))
                )

        threading.Thread(
            target=work,
            daemon=True
        ).start()

    def _finish_login_window(self, dialog):

        if self.account_window is dialog:

            try:
                dialog.grab_release()
                dialog.destroy()
            except tk.TclError:
                pass

            self.account_window = None

    # ============================================================
    # LOGOUT
    # ============================================================

    def _logout(self):

        if not self.session_user:
            return

        if str(self.send_button.cget("state")) == "disabled":

            messagebox.showinfo(
                "Message in progress",
                "Finish or cancel the current send first."
            )

            return

        previous = self.client

        self.client = None
        self.session_user = None

        self.account_text.set("Not logged in")

        self.inbox_records.clear()

        self.inbox_tree.delete(
            *self.inbox_tree.get_children()
        )

        self.recipient_menu.configure(values=[])
        self.recipient_var.set("")

        self.secret_phrase.set("")

        self._stop_preview()

        self.current_send = None

        self.message_input.delete("1.0", "end")

        self.selected_stego_var.set("")

        self.last_received_var.set("No saved WAV found")

        self.latest_received_path = None

        self.last_sender_cover = None
        self.last_sender_message = None

        self.extracted_message = None
        self.extracted_path = None

        self.sender_quick_metrics.set(
            "Waiting for first embedding..."
        )

        self._clear_recovered_message()

        for log in (
            self.sender_log,
            self.receiver_log
        ):

            log.configure(state="normal")
            log.delete("1.0", "end")
            log.configure(state="disabled")

        self._invalidate_extraction_results()

        self.inbox_text.set(
            "Log in to access your inbox."
        )

        self.receiver_status.set("Not logged in")

        if previous:

            threading.Thread(
                target=self._silent_logout,
                args=(previous,),
                daemon=True
            ).start()

        self._open_login()

    @staticmethod
    def _silent_logout(client):

        try:
            client.logout()
        except Exception:
            pass

    # ============================================================
    # REFRESH REGISTERED USERS
    # ============================================================

    def _refresh_users(self):

        if self.client is None:
            return

        owner = self.session_user
        client = self.client

        def work():

            try:

                users = client.users()

                self.addon_events.put(
                    ("users", (owner, users))
                )

            except Exception as exc:

                self.addon_events.put(
                    ("notice", f"User list: {exc}")
                )

        threading.Thread(
            target=work,
            daemon=True
        ).start()

    # ============================================================
    # REFRESH INBOX
    # ============================================================

    def _refresh_inbox(self):

        if self.client is None:
            return

        owner = self.session_user
        client = self.client

        self.inbox_text.set(
            "Checking your account's inbox..."
        )

        def work():

            try:

                records = client.inbox()

                self.addon_events.put(
                    ("inbox", (owner, records))
                )

            except Exception as exc:

                self.addon_events.put(
                    ("notice", f"Inbox: {exc}")
                )

        threading.Thread(
            target=work,
            daemon=True
        ).start()

    def _show_inbox(self):

        if self.session_user:

            self.notebook.select(
                self.inbox_page
            )

            self._refresh_inbox()

        else:

            self._open_login()

    # ============================================================
    # DOWNLOAD WAV FROM INBOX
    # ============================================================

    def _download_selected(self):

        if not self.client:

            messagebox.showinfo(
                "Sign in",
                "Log in first."
            )

            return

        selected = self.inbox_tree.selection()

        if not selected:

            messagebox.showinfo(
                "Choose message",
                "Select a message from MY INBOX first."
            )

            return

        info = self.inbox_records.get(
            selected[0]
        )

        if not info:

            messagebox.showerror(
                "Selection lost",
                "Refresh your inbox and choose a message."
            )

            return

        owner = self.session_user
        client = self.client

        path = (
            legacy.RECEIVED_DIR
            / f"received_{info['message_id']}.wav"
        )

        self.inbox_text.set(
            "Downloading selected WAV through TLS/TCP and checking SHA-256..."
        )

        def work():

            try:

                result = client.download(
                    info["message_id"],
                    path
                )

                metadata = {
                    "sender": info["sender"],
                    "recipient": owner,
                    "mode": info["mode"],
                    "message_id": info["message_id"]
                }

                path.with_suffix(".json").write_text(
                    json.dumps(metadata, indent=2),
                    encoding="utf-8"
                )

                self.addon_events.put(
                    ("download", (owner, result, info))
                )

            except Exception as exc:

                self.addon_events.put(
                    ("notice", f"Download failed: {exc}")
                )

        threading.Thread(
            target=work,
            daemon=True
        ).start()

    @staticmethod
    def _metadata_for(path):

        sidecar = path.with_suffix(".json")

        if not sidecar.is_file():
            return None

        try:

            data = json.loads(
                sidecar.read_text(encoding="utf-8")
            )

            if data.get("mode") in (
                "casual",
                "confidential"
            ):
                return data

        except (ValueError, OSError):
            pass

        return None

    # ============================================================
    # SENDING MESSAGE
    # ============================================================

    def _start_sending(self):

        if not self.client or not self.session_user:

            messagebox.showerror(
                "Not logged in",
                "Log in first to send to another account."
            )

            return

        recipient = self.recipient_var.get().strip()

        if not recipient or recipient == self.session_user:

            messagebox.showerror(
                "Missing recipient",
                "Choose another registered user."
            )

            return

        audio = Path(
            self.audio_var.get().strip()
        )

        text = self.message_input.get(
            "1.0",
            "end-1c"
        )

        if not audio.is_file() or audio.suffix.lower() != ".wav":

            messagebox.showerror(
                "Invalid WAV",
                "Select an existing WAV cover audio file."
            )

            return

        if audio.resolve() == legacy.STEGO_FILE.resolve():

            messagebox.showerror(
                "Invalid WAV",
                "Use an original WAV, not your stego output."
            )

            return

        if not text.strip():

            messagebox.showerror(
                "Empty message",
                "Enter a text message first."
            )

            return

        mode = self.security_mode.get()

        passphrase = (
            self.secret_phrase.get()
            if mode == "confidential"
            else ""
        )

        if mode == "confidential" and len(passphrase) < 12:

            messagebox.showerror(
                "Passphrase",
                "Choose a shared secret of at least 12 characters."
            )

            return

        if (
            self.preview_path
            and self.preview_path.resolve()
            == legacy.STEGO_FILE.resolve()
        ):
            self._stop_preview()

        self.current_send = {
            "recipient": recipient,
            "mode": mode,
            "passphrase": passphrase,
            "sender": self.session_user,
            "client": self.client
        }

        self.secret_phrase.set("")

        self.send_button.configure(
            state="disabled"
        )

        self.sender_status.set(
            "Embedding and sending to " + recipient + "..."
        )

        self.sender_status_label.configure(
            fg=legacy.CYAN
        )

        # Always display the original v5.7 LSB animation.

        threading.Thread(
            target=self._embed_worker,
            args=(
                audio,
                text,
                self.sender_ip_var.get().strip(),
                True
            ),
            daemon=True
        ).start()

    # ============================================================
    # LSB EMBEDDING + AES-GCM
    # ============================================================

    def _embed_worker(self, audio, message, host, animate):

        context = self.current_send

        try:

            t0 = time.perf_counter()

            payload = (
                encrypt_text(
                    message,
                    context["passphrase"],
                    context["sender"],
                    context["recipient"]
                )
                if context["mode"] == "confidential"
                else message
            )

            self.encryption_ms = (
                time.perf_counter() - t0
            ) * 1000

            context["passphrase"] = ""

            # Reuse the original v5.7 embedding worker.

            super()._embed_worker(
                audio,
                payload,
                host,
                animate
            )

        except Exception as exc:

            self.events.put(
                ("send_error", str(exc))
            )

    # ============================================================
    # ORIGINAL LSB ANIMATION POPUP
    # ============================================================

    def _show_embedding_animation(
        self,
        audio,
        message,
        host,
        stats
    ):

        """Restore the original v5.7 bit-by-bit animation popup.

        Preserves:
        - Character display
        - UTF-8 byte position
        - Bit position
        - Audio sample index
        - Original sample binary
        - Modified sample binary
        - NEXT BIT
        - AUTO PLAY
        - PAUSE
        - SKIP ANIMATION / SEND NOW
        - Progress bar

        Confidential mode displays the encrypted payload bits actually
        embedded into the WAV samples.
        """

        return legacy.AudioSteganographyApp._show_embedding_animation(
            self,
            audio,
            message,
            host,
            stats
        )

    # ============================================================
    # TCP TRANSMISSION
    # ============================================================

    def _transmit_prepared_worker(self, host, stats):

        context = self.current_send

        try:

            if (
                context is None
                or context["sender"] != self.session_user
            ):

                raise ValueError(
                    "Account changed before transmission finished."
                )

            result = context["client"].upload(
                context["recipient"],
                context["mode"],
                legacy.STEGO_FILE
            )

            self.events.put(
                (
                    "send_success",
                    {
                        "text": (
                            f"SENT to @{context['recipient']} | "
                            f"{context['mode'].upper()} | "
                            f"Hub message ID: {result['message_id']} | "
                            f"AES encryption: {self.encryption_ms:.2f} ms"
                        ),
                        "send_ms": result["upload_ms"],
                        "throughput": (
                            result["size"]
                            / (1024 ** 2)
                            / (result["upload_ms"] / 1000)
                        ),
                        "embed_ms": stats["embed_ms"],
                        "cpu_pct": stats["cpu_single_core_pct"],
                        "rss_mib": stats["rss_mib"]
                    }
                )
            )

        except Exception as exc:

            self.events.put(
                ("send_error", str(exc))
            )

    # ============================================================
    # MANUAL EXTRACTION
    # ============================================================

    def _start_extraction(self):

        if not self.session_user:

            messagebox.showinfo(
                "Sign in",
                "Log in before extracting an inbox message."
            )

            return

        path_str = self.selected_stego_var.get().strip()

        if not path_str:
            return super()._start_extraction()

        path = Path(path_str)

        meta = self._metadata_for(path)

        self._pending_decrypt = None

        if meta and meta.get("mode") == "confidential":

            if meta.get("recipient") != self.session_user:

                messagebox.showerror(
                    "Wrong account",
                    "This WAV was downloaded by another account."
                )

                return

            passphrase = simpledialog.askstring(
                "AES-GCM decryption",
                f"Message from @{meta['sender']}. "
                "Enter the shared secret passphrase:",
                show="*",
                parent=self.root
            )

            if passphrase is None:
                return

            if len(passphrase) < 12:

                messagebox.showerror(
                    "Passphrase",
                    "Use the same passphrase of at least 12 characters."
                )

                return

            self._pending_decrypt = (
                path.resolve(),
                meta,
                passphrase
            )

        return super()._start_extraction()

    # ============================================================
    # AES-GCM EXTRACTION
    # ============================================================

    def _extract_worker(self, path, token):

        meta = self._pending_decrypt

        if not meta or path.resolve() != meta[0]:

            return super()._extract_worker(
                path,
                token
            )

        _, record, passphrase = meta

        try:

            process = psutil.Process()

            cpu0 = process.cpu_times()

            t0 = time.perf_counter()

            embedded = extract_message(path)

            if not embedded.startswith(PREFIX):

                raise ValueError(
                    "Inbox marks this as encrypted, "
                    "but WAV has no AES-GCM payload."
                )

            t1 = time.perf_counter()

            original = decrypt_text(
                embedded,
                passphrase,
                record["sender"],
                record["recipient"]
            )

            t2 = time.perf_counter()

            elapsed = (t2 - t0) * 1000

            cpu1 = process.cpu_times()

            cpu_ms = 1000 * (
                (cpu1.user + cpu1.system)
                - (cpu0.user + cpu0.system)
            )

            rss = (
                process.memory_info().rss
                / (1024 ** 2)
            )

            self.events.put(
                (
                    "extract_success",
                    (
                        token,
                        path,
                        original,
                        elapsed,
                        100 * cpu_ms / elapsed
                        if elapsed >= 100
                        else None,
                        rss
                    )
                )
            )

            self.events.put(
                (
                    "receiver_log",
                    (
                        f"AES-GCM decrypted: "
                        f"LSB {1000 * (t1 - t0):.2f} ms, "
                        f"AES+key derivation {1000 * (t2 - t1):.2f} ms"
                    )
                )
            )

        except Exception as exc:

            self.events.put(
                ("extract_error", (token, path, str(exc)))
            )

        finally:

            self._pending_decrypt = None

    # ============================================================
    # RECEIVER BIT EXPLORER
    # ============================================================

    def _inspect_receiver_bits(self):

        path_str = self.selected_stego_var.get().strip()

        if (
            path_str
            and self._metadata_for(Path(path_str))
            and self._metadata_for(Path(path_str)).get("mode")
            == "confidential"
        ):

            path = Path(path_str)

            if (
                not self.extracted_path
                or path.resolve()
                != self.extracted_path.resolve()
            ):

                messagebox.showinfo(
                    "Extract first",
                    "Extract and decrypt this WAV first."
                )

                return

            try:

                actual_embedded_text = extract_message(path)

                self._append_log(
                    self.receiver_log,
                    "Encrypted mode explorer: showing real encoded "
                    "ciphertext bits, not the decrypted plaintext."
                )

                self._open_character_explorer(
                    "receiver",
                    path,
                    None,
                    actual_embedded_text
                )

            except Exception as exc:

                messagebox.showerror(
                    "Explorer failed",
                    str(exc)
                )

            return

        return super()._inspect_receiver_bits()

    # ============================================================
    # BACKGROUND EVENT HANDLER
    # ============================================================

    def _poll_addon(self):

        if self.closing:
            return

        try:

            while True:

                action, payload = self.addon_events.get_nowait()

                # ------------------------------------------------
                # SUCCESSFUL LOGIN / REGISTRATION
                # ------------------------------------------------

                if action == "logged_in":

                    self.client, self.session_user, was_created = payload

                    self.account_text.set(
                        "@" + self.session_user
                    )

                    if hasattr(self, "account_badge"):

                        self.account_badge.configure(
                            bg=legacy.BUTTON_PRIMARY,
                            fg="#ffffff"
                        )

                    self.receiver_ip_var.set(
                        self.client.host
                    )

                    if self.account_window is not None:

                        dialog = self.account_window

                        self.auth_busy = False

                        success_text = (
                            f"ACCOUNT CREATED — Welcome, @{self.session_user}!"
                            if was_created
                            else f"LOGIN SUCCESSFUL — Welcome back, @{self.session_user}!"
                        )

                        self._set_auth_status(
                            success_text,
                            "success"
                        )

                        self.root.after(
                            1100,
                            lambda d=dialog: self._finish_login_window(d)
                        )

                    legacy.RECEIVED_DIR = (
                        legacy.AUDIO_DIR
                        / "received"
                        / self.session_user
                    )

                    legacy.RECEIVED_DIR.mkdir(
                        parents=True,
                        exist_ok=True
                    )

                    legacy.STEGO_FILE = (
                        legacy.AUDIO_DIR
                        / f"gui_stego_{self.session_user}.wav"
                    )

                    self.latest_received_path = None

                    self.last_received_var.set(
                        "No saved WAV found"
                    )

                    self._restore_latest_saved_wav()

                    self.receiver_status.set(
                        f"Logged in @{self.session_user} | Inbox ready"
                    )

                    self.receiver_status_label.configure(
                        fg=legacy.GREEN
                    )

                    self._append_log(
                        self.receiver_log,
                        (
                            f"Account created successfully. "
                            f"Logged in as @{self.session_user}."
                            if was_created
                            else f"Logged in successfully as @{self.session_user}."
                        )
                    )

                    self._refresh_users()
                    self._refresh_inbox()

                # ------------------------------------------------
                # LOGIN / REGISTRATION FAILURE
                # ------------------------------------------------

                elif action == "login_error":

                    if self.account_window is not None:

                        raw_error, was_create = (
                            payload if isinstance(payload, tuple)
                            else (payload, False)
                        )

                        friendly = self._friendly_auth_error(
                            raw_error
                        )

                        self.auth_busy = False

                        self._set_auth_status(
                            friendly,
                            "error"
                        )

                        self.login_button.configure(
                            state="normal"
                        )

                        self.register_button.configure(
                            state="normal"
                        )

                        # Popup provides additional feedback.
                        # Red status panel remains visible afterwards.

                        try:

                            messagebox.showerror(
                                (
                                    "Account creation failed"
                                    if was_create
                                    else "Login failed"
                                ),
                                friendly,
                                parent=self.account_window
                            )

                        except tk.TclError:
                            pass

                # ------------------------------------------------
                # USER LIST
                # ------------------------------------------------

                elif action == "users":

                    owner, users = payload

                    if owner != self.session_user:
                        continue

                    self.recipient_menu.configure(
                        values=users
                    )

                    if self.recipient_var.get() not in users:
                        self.recipient_var.set("")

                # ------------------------------------------------
                # INBOX
                # ------------------------------------------------

                elif action == "inbox":

                    owner, records = payload

                    if owner != self.session_user:
                        continue

                    self.inbox_records = {
                        entry["message_id"]: entry
                        for entry in records
                    }

                    self.inbox_tree.delete(
                        *self.inbox_tree.get_children()
                    )

                    for entry in records:

                        message_id = entry["message_id"]

                        self.inbox_tree.insert(
                            "",
                            "end",
                            iid=message_id,
                            values=(
                                entry["created_at"],
                                entry["sender"],
                                entry["mode"],
                                f"{entry['size']:,}",
                                message_id
                            )
                        )

                    self.inbox_text.set(
                        f"Logged in as @{owner}: "
                        f"{len(records)} message(s) in your inbox."
                    )

                # ------------------------------------------------
                # DOWNLOAD
                # ------------------------------------------------

                elif action == "download":

                    owner, result, info = payload

                    if owner != self.session_user:
                        continue

                    path = result["path"]
                    size = result["size"]
                    ms = result["download_ms"]

                    rate = (
                        size / (1024 ** 2) / (ms / 1000)
                        if ms > 0
                        else 0
                    )

                    self.events.put(
                        ("receiver_saved", (path, size, ms, rate))
                    )

                    self.root.after(
                        230,
                        lambda: self._use_latest_received()
                        if (
                            self.session_user == owner
                            and self.latest_received_path
                        )
                        else None
                    )

                    self.root.after(
                        250,
                        lambda: self.receiver_status.set(
                            "WAV downloaded from your inbox - "
                            "ready for manual extraction"
                        )
                        if self.session_user == owner
                        else None
                    )

                    self.inbox_text.set(
                        f"Downloaded {path.name}. "
                        "Go to RECEIVE & EXTRACT and click Extract."
                    )

                    self.notebook.select(
                        self.receiver_page
                    )

                # ------------------------------------------------
                # GENERAL NOTICE
                # ------------------------------------------------

                elif action == "notice":

                    self.inbox_text.set(payload)

                    if self.session_user:

                        self._append_log(
                            self.receiver_log,
                            payload
                        )

        except queue.Empty:
            pass

        self.root.after(
            80,
            self._poll_addon
        )

    # ============================================================
    # APPLICATION CLOSE
    # ============================================================

    def _on_close(self):

        client = self.client
        self.client = None

        if client:

            threading.Thread(
                target=self._silent_logout,
                args=(client,),
                daemon=True
            ).start()

        return super()._on_close()


# ================================================================
# MAIN
# ================================================================

if __name__ == "__main__":

    legacy.ensure_example_cover()

    window = tk.Tk()

    OriginalGUIWithAccounts(window)

    window.mainloop()
