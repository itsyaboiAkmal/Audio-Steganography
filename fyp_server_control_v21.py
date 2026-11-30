
"""Stage 2.1 isolated TCP/TLS server controller.

Run:
    python fyp_server_control_v21.py

The GUI runs in the parent process.
MessageHub runs in a dedicated child process.
"""

import json
import multiprocessing as mp
import os
import queue
import socket
import threading
import time
import tkinter as tk
from tkinter import messagebox

import psutil

from fyp_server import DATA, MessageHub
from fyp_network import DEFAULT_PORT

PID_FILE = DATA / "server.pid"


def _write_pid_file(host, port):
    DATA.mkdir(parents=True, exist_ok=True)
    process = psutil.Process(os.getpid())

    record = {
        "pid": os.getpid(),
        "process_create_time": process.create_time(),
        "host": host,
        "port": int(port),
        "started_at": time.time(),
        "role": "fyp_tcp_hub_worker",
    }

    temporary = PID_FILE.with_suffix(".pid.tmp")
    temporary.write_text(
        json.dumps(record, indent=2),
        encoding="utf-8"
    )
    os.replace(temporary, PID_FILE)


def _remove_pid_file():
    try:
        if PID_FILE.is_file():
            record = json.loads(
                PID_FILE.read_text(encoding="utf-8")
            )

            if int(record.get("pid", -1)) == os.getpid():
                PID_FILE.unlink(missing_ok=True)

    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        pass


def _server_worker(host, port, stop_event, event_queue):
    """Multiprocessing target; must remain at module level."""

    hub = None

    def log_callback(text, level="info"):
        event_queue.put(("log", (str(text), level)))

    def status_callback(status, detail=""):
        if status == "RUNNING":
            _write_pid_file(host, port)

        elif status in ("STOPPED", "ERROR"):
            _remove_pid_file()

        event_queue.put(("status", (status, detail)))

    try:
        hub = MessageHub(
            host=host,
            port=port,
            log_callback=log_callback,
            status_callback=status_callback,
        )

        def watch_stop():
            stop_event.wait()
            if hub is not None:
                hub.stop()

        threading.Thread(
            target=watch_stop,
            daemon=True
        ).start()

        event_queue.put((
            "log",
            (f"Hub worker PID: {os.getpid()}", "info")
        ))

        hub.run()

    except Exception as exc:
        event_queue.put((
            "status",
            ("ERROR", f"{type(exc).__name__}: {exc}")
        ))

        event_queue.put((
            "log",
            (f"Server worker error: {type(exc).__name__}: {exc}", "error")
        ))

    finally:
        _remove_pid_file()
        event_queue.put(("worker_exit", os.getpid()))


class ServerControlWindowV21:

    BG = "#0b1324"
    CARD = "#14223d"
    FG = "#eef4ff"
    MUTED = "#9db0cc"
    CYAN = "#5ecbff"
    GREEN = "#168b58"
    RED = "#b83e48"

    def __init__(self, root):

        self.root = root
        self.ctx = mp.get_context("spawn")

        self.process = None
        self.stop_event = None
        self.event_queue = None
        self.closing = False

        self.host_mode = tk.StringVar(value="local")
        self.status_var = tk.StringVar(value="STOPPED")
        self.connection_var = tk.StringVar(value="")
        self.pid_var = tk.StringVar(value="Server worker PID: --")

        root.title(
            "Audio Steganography FYP - Server Control v2.1"
        )

        root.geometry("760x600")
        root.minsize(680, 520)
        root.configure(bg=self.BG)

        self._build()

        root.protocol("WM_DELETE_WINDOW", self._close)
        root.after(100, self._poll_events)

    def _build(self):

        tk.Label(
            self.root,
            text="AUDIO STEGANOGRAPHY FYP",
            bg=self.BG,
            fg=self.CYAN,
            font=("Segoe UI", 19, "bold")
        ).pack(anchor="w", padx=22, pady=(18, 2))

        tk.Label(
            self.root,
            text="ISOLATED TCP/TLS SERVER CONTROL PANEL - STAGE 2.1",
            bg=self.BG,
            fg=self.MUTED,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", padx=24, pady=(0, 14))

        panel = tk.Frame(
            self.root,
            bg=self.CARD,
            padx=17,
            pady=14
        )

        panel.pack(fill="x", padx=20, pady=(0, 12))

        status_row = tk.Frame(panel, bg=self.CARD)
        status_row.pack(fill="x")

        tk.Label(
            status_row,
            text="SERVER STATUS",
            bg=self.CARD,
            fg=self.FG,
            font=("Segoe UI", 11, "bold")
        ).pack(side="left")

        self.status_badge = tk.Label(
            status_row,
            textvariable=self.status_var,
            bg="#59323a",
            fg="white",
            font=("Segoe UI", 11, "bold"),
            padx=13,
            pady=5
        )

        self.status_badge.pack(side="right")

        tk.Label(
            panel,
            text="Listening interface",
            bg=self.CARD,
            fg=self.MUTED,
            font=("Segoe UI", 9, "bold")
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
                font=("Segoe UI", 10)
            ).pack(anchor="w", pady=2)

        tk.Label(
            panel,
            text=f"TCP Port: {DEFAULT_PORT}",
            bg=self.CARD,
            fg=self.FG,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(10, 4))

        tk.Label(
            panel,
            textvariable=self.connection_var,
            bg=self.CARD,
            fg=self.CYAN,
            font=("Segoe UI", 10, "bold"),
            wraplength=680,
            justify="left"
        ).pack(anchor="w", pady=(7, 4))

        tk.Label(
            panel,
            textvariable=self.pid_var,
            bg=self.CARD,
            fg=self.MUTED,
            font=("Segoe UI", 9)
        ).pack(anchor="w", pady=(2, 4))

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
            pady=10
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
            state="disabled"
        )

        self.stop_button.pack(side="left")

        log_frame = tk.Frame(
            self.root,
            bg=self.CARD,
            padx=13,
            pady=11
        )

        log_frame.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=(0, 12)
        )

        tk.Label(
            log_frame,
            text="SERVER ACTIVITY LOG",
            bg=self.CARD,
            fg=self.FG,
            font=("Segoe UI", 10, "bold")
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
            state="disabled"
        )

        self.log_text.pack(side="left", fill="both", expand=True)
        scrollbar.configure(command=self.log_text.yview)

        for tag, color in (
            ("success", "#4ade80"),
            ("error", "#f87171"),
            ("warning", "#fbbf24"),
            ("info", self.CYAN)
        ):
            self.log_text.tag_configure(tag, foreground=color)

        tk.Label(
            self.root,
            text=(
                "The TCP hub runs in a separate process. "
                "Its verified PID is saved to fyp_v6_data/server.pid."
            ),
            bg=self.BG,
            fg=self.MUTED,
            font=("Segoe UI", 8)
        ).pack(anchor="w", padx=22, pady=(0, 12))

        self._update_connection()
        self._append(
            "Stage 2.1 server controller opened. Server is stopped.",
            "info"
        )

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
                return "Use ipconfig to find the server IPv4 address"

        finally:
            probe.close()

    def _update_connection(self):

        if self.host_mode.get() == "lan":

            self.connection_var.set(
                f"LAN clients connect to {self._lan_ip()}:{DEFAULT_PORT}."
            )

        else:

            self.connection_var.set(
                f"Local clients connect to 127.0.0.1:{DEFAULT_PORT}."
            )

    def _append(self, text, level="info"):

        self.log_text.configure(state="normal")

        self.log_text.insert(
            "end",
            f"{time.strftime('%H:%M:%S')}  {text}\n",
            level
        )

        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _start(self):

        if self.process is not None and self.process.is_alive():
            return

        host = (
            "127.0.0.1"
            if self.host_mode.get() == "local"
            else "0.0.0.0"
        )

        self.stop_event = self.ctx.Event()
        self.event_queue = self.ctx.Queue()

        self.process = self.ctx.Process(
            target=_server_worker,
            args=(
                host,
                DEFAULT_PORT,
                self.stop_event,
                self.event_queue
            ),
            name="FYP-TCP-Hub-Worker",
            daemon=True
        )

        self.process.start()

        self.status_var.set("STARTING...")
        self.status_badge.configure(bg="#8a6a20")

        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")

        self.pid_var.set(
            f"Server worker PID: {self.process.pid}"
        )

        self._append(
            f"Starting isolated hub worker PID {self.process.pid} "
            f"on {host}:{DEFAULT_PORT}...",
            "info"
        )

        self._update_connection()

    def _stop(self):

        if self.process is None or not self.process.is_alive():
            self._set_stopped()
            return

        self.status_var.set("STOPPING...")
        self.status_badge.configure(bg="#8a6a20")

        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="disabled")

        self._append(
            "Stop requested. Closing hub listener and active connections...",
            "warning"
        )

        self.stop_event.set()

    def _set_stopped(self):

        if self.process is not None:

            try:
                if self.process.is_alive():
                    self.process.join(timeout=0.2)

                if not self.process.is_alive():
                    self.process.close()

            except (ValueError, OSError):
                pass

        self.process = None
        self.stop_event = None

        self.status_var.set("STOPPED")
        self.status_badge.configure(bg="#59323a")

        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")

        self.pid_var.set("Server worker PID: --")

    def _poll_events(self):

        if self.closing:
            return

        if self.event_queue is not None:

            try:

                while True:

                    event, payload = self.event_queue.get_nowait()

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

                            self._append(
                                "Hub is ready. PID file created.",
                                "success"
                            )

                        elif status == "ERROR":

                            self.status_var.set("ERROR")
                            self.status_badge.configure(bg="#8b2525")
                            self._append(detail, "error")

                    elif event == "worker_exit":

                        self._append(
                            f"Hub worker {payload} exited.",
                            "info"
                        )

            except queue.Empty:
                pass

        if self.process is not None and not self.process.is_alive():

            exit_code = self.process.exitcode

            self._append(
                f"Hub worker stopped (exit code {exit_code}).",
                "success" if exit_code == 0 else "warning"
            )

            self._set_stopped()

        if self.root.winfo_exists():
            self.root.after(100, self._poll_events)

    def _close(self):

        if self.process is not None and self.process.is_alive():

            if not messagebox.askyesno(
                "Stop server?",
                "The hub is running. Stop it and close the controller?",
                parent=self.root
            ):
                return

            self.stop_event.set()
            self.process.join(timeout=4.0)

            if self.process.is_alive():

                self._append(
                    "Graceful stop timed out; terminating worker.",
                    "warning"
                )

                self.process.terminate()
                self.process.join(timeout=2.0)

            self._set_stopped()

        self.closing = True
        self.root.destroy()


def main():

    mp.freeze_support()

    root = tk.Tk()
    ServerControlWindowV21(root)
    root.mainloop()


if __name__ == "__main__":
    main()
