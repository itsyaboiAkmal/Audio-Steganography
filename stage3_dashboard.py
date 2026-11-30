
"""Stage 3 Evaluation & Results tab for the original v5.7 FYP GUI."""

import csv
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import webbrowser
import wave
import hashlib
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
import tkinter as tk

import main_app_v5_7 as legacy
from fyp_network import DEFAULT_PORT
from fyp_v57_integrated import OriginalGUIWithAccounts
from evaluation_engine import COVER as DEFAULT_COVER
from evaluation_engine import OUTPUT as DEFAULT_OUTPUT
from evaluation_engine import get_verified_server_process


MODE_LABELS = {
    "casual": "LSB Only",
    "confidential": "AES-GCM + LSB",
}

METRICS = {
    "Extraction accuracy (%)": ("extraction_accuracy_pct", "%", True),
    "MSE": ("mse_mean", "", False),
    "SNR (dB)": ("snr_db_mean", " dB", True),
    "PSNR (dB)": ("psnr_db_mean", " dB", True),
    "Embedding time (ms)": ("embedding_ms_mean", " ms", False),
    "Extraction time (ms)": ("extraction_ms_mean", " ms", False),
    "Encryption + KDF time (ms)": ("encryption_ms_mean", " ms", False),
    "Decryption + KDF time (ms)": ("decryption_ms_mean", " ms", False),
    "TCP upload time (ms)": ("upload_ms_mean", " ms", False),
    "TCP download time (ms)": ("download_ms_mean", " ms", False),
    "Total TCP time (ms)": ("tcp_total_ms_mean", " ms", False),
    "End-to-end time (ms)": ("end_to_end_ms_mean", " ms", False),
    "Client CPU (one-core %)": ("condition_client_cpu_one_core_pct", "%", False),
    "Server CPU (one-core %)": ("condition_server_cpu_one_core_pct", "%", False),
    "Client peak RAM (MiB)": ("condition_client_peak_ram_mib", " MiB", False),
    "Server peak RAM (MiB)": ("condition_server_peak_ram_mib", " MiB", False),
    "Client RAM increase (MiB)": ("condition_client_ram_increase_mib", " MiB", False),
    "Server RAM increase (MiB)": ("condition_server_ram_increase_mib", " MiB", False),
    "CPU batch: LSB embedding (ms/op)": ("cpu_batch_lsb_embedding_average_cpu_ms_per_operation", " ms/op", False),
    "CPU batch: LSB extraction (ms/op)": ("cpu_batch_lsb_extraction_average_cpu_ms_per_operation", " ms/op", False),
    "CPU batch: AES encryption (ms/op)": ("cpu_batch_encryption_total_average_cpu_ms_per_operation", " ms/op", False),
    "CPU batch: AES decryption (ms/op)": ("cpu_batch_decryption_total_average_cpu_ms_per_operation", " ms/op", False),
}


class Stage3GUI(OriginalGUIWithAccounts):
    """Original multi-user v5.7 application plus Evaluation & Results tab."""

  
    def __init__(self, root):

        self.eval_events = queue.Queue()
        self.eval_cancel_event = threading.Event()
        self.eval_process = None
        self.eval_process_lock = threading.Lock()
        self.eval_stdin_lock = threading.Lock()
        self.eval_running = False

        self.eval_dataset = None
        self.eval_run_folder = None
        self.eval_page = None

        self.eval_metric_var = tk.StringVar(
            value="PSNR (dB)"
        )

        self.eval_cover_var = tk.StringVar(
            value=str(DEFAULT_COVER)
        )

        self.eval_runs_var = tk.IntVar(value=30)
        self.eval_warmups_var = tk.IntVar(value=3)

        self.eval_status_var = tk.StringVar(
            value="Loading saved evaluation results..."
        )

        self.eval_progress_var = tk.DoubleVar(value=0.0)

        self.eval_progress_text = tk.StringVar(
            value="No new evaluation running"
        )

        self.eval_kpis = {}
        self.eval_chart = None
        self.eval_table = None
        self.eval_findings = None
        self.eval_log = None

        self.eval_run_button = None
        self.eval_cancel_button = None
        self.eval_progressbar = None
        self.eval_metric_combo = None
        self.eval_loaded_label = None

        self._stage3_login_requested = False

        # Initialize the original v5.7 application.
        super().__init__(root)

        root.title(
            "Audio Steganography FYP | v5.7 + Multi-User + Evaluation & Results"
        )

        # Start background event monitoring.
        root.after(
            120,
            self._poll_eval_events
        )

        # Load the latest valid original-cover dataset.
        root.after(
            450,
            self._auto_load_latest_dataset
        )

        # Automatically display the login window.
        # Delayed slightly to allow the original GUI to finish loading.
        root.after(
            900,
            self._show_login_dialog
        )


    # ============================================================
    # OPTIONAL MESSAGING LOGIN
    # ============================================================

    def _open_login(self):
        # Do not force login just to view saved research results.
        if not getattr(self, "_stage3_login_requested", False):
            return

        self._stage3_login_requested = False
        return super()._open_login()

   
    def _show_login_dialog(self):

        if getattr(self, "closing", False):
            return

        # Check whether a login window is already open.
        dialog = getattr(
            self,
            "account_window",
            None
        )

        if dialog is not None:

            try:

                if dialog.winfo_exists():

                    dialog.lift()
                    dialog.focus_force()

                    return

            except tk.TclError:
                pass

            self.account_window = None

        # Request login through the original v5.7 authentication system.
        self._stage3_login_requested = True

        self._open_login()


    def _cancel_login(self):
        # Cancelling optional messaging login must not close the dashboard.
        dialog = self.account_window

        if dialog is not None:
            try:
                dialog.grab_release()
                dialog.destroy()
            except tk.TclError:
                pass

        self.account_window = None
        self.auth_busy = False

    def _logout(self):
        if not getattr(self, "session_user", None):
            self._show_login_dialog()
            return

        self._stage3_login_requested = True
        return super()._logout()

    # ============================================================
    # ORIGINAL GUI + NEW EVALUATION TAB
    # ============================================================

    def _build_interface(self):
        super()._build_interface()
        self._build_evaluation_tab()

    def _build_evaluation_tab(self):

        page = legacy.ScrollablePage(
            self.notebook,
            padx=14,
            pady=12
        )

        self.notebook.add(
            page,
            text="▦  EVALUATION & RESULTS"
        )

        self.eval_page = page
        self.scroll_pages[str(page)] = page

        content = page.content

        self._label(
            content,
            "EVALUATION & RESULTS DASHBOARD",
            size=18,
            color=legacy.CYAN,
            bold=True,
        ).pack(anchor="w", pady=(0, 3))

        self._label(
            content,
            "Compare LSB-only and AES-GCM + LSB using recorded experimental data.",
            size=9,
            color=legacy.MUTED,
        ).pack(anchor="w", pady=(0, 12))

        # --------------------------------------------------------
        # DATASET CONTROLS
        # --------------------------------------------------------

        controls = self._card(content, alt=True)
        controls.pack(fill="x", pady=(0, 10))

        self._step_heading(
            controls,
            1,
            "DATASET",
            "Saved results can be viewed without starting the server or logging into a messaging account."
        )

        button_row = tk.Frame(
            controls,
            bg=controls.cget("bg")
        )

        button_row.pack(fill="x", pady=(0, 8))

        self._button(
            button_row,
            "LOAD LATEST RESULTS",
            self._auto_load_latest_dataset,
            variant="primary",
            padx=12,
            pady=8
        ).pack(side="left", padx=(0, 7))

        self._button(
            button_row,
            "CHOOSE RUN FOLDER",
            self._choose_dataset_folder,
            variant="secondary",
            padx=12,
            pady=8
        ).pack(side="left", padx=(0, 7))

        self._button(
            button_row,
            "OPEN RESULTS FOLDER",
            self._open_dataset_folder,
            variant="secondary",
            padx=12,
            pady=8
        ).pack(side="left", padx=(0, 7))

        self._button(
            button_row,
            "LOGIN TO MESSAGING",
            self._show_login_dialog,
            variant="success",
            padx=12,
            pady=8
        ).pack(side="left")

        self.eval_loaded_label = tk.Label(
            controls,
            text="No dataset loaded yet.",
            bg=controls.cget("bg"),
            fg=legacy.MUTED,
            font=("Segoe UI", 9),
            anchor="w",
            justify="left",
            wraplength=1050,
        )

        self.eval_loaded_label.pack(
            fill="x",
            pady=(2, 0)
        )

        # --------------------------------------------------------
        # RUN NEW EVALUATION
        # --------------------------------------------------------

        run_card = self._card(content)
        run_card.pack(fill="x", pady=(0, 10))

        self._step_heading(
            run_card,
            2,
            "RUN NEW EVALUATION",
            "This runs the validated standalone engine in the background. Existing datasets are never overwritten."
        )

        
        cover_row = tk.Frame(
            run_card,
            bg=run_card.cget("bg")
        )

        cover_row.pack(fill="x", pady=(0, 8))

        self._label(
            cover_row,
            "Cover WAV",
            size=9,
            bold=True
        ).pack(side="left", padx=(0, 10))

        # Three WAV selection actions.
        self._button(
            cover_row,
            "LATEST RECEIVED WAV",
            self._use_latest_received_eval_wav,
            variant="success",
            padx=10,
            pady=7
        ).pack(side="right", padx=(5, 0))

        self._button(
            cover_row,
            "USE ORIGINAL COVER",
            self._use_original_eval_cover,
            variant="secondary",
            padx=10,
            pady=7
        ).pack(side="right", padx=(5, 0))

        self._button(
            cover_row,
            "BROWSE",
            self._browse_eval_cover,
            variant="secondary",
            padx=10,
            pady=7
        ).pack(side="right", padx=(5, 0))

        cover_entry = tk.Entry(
            cover_row,
            textvariable=self.eval_cover_var,
            font=("Segoe UI", 9),
            bg=legacy.READONLY_BG,
            fg=legacy.READONLY_FG,
            readonlybackground=legacy.READONLY_BG,
            relief="flat",
        )

        cover_entry.pack(
            side="left",
            fill="x",
            expand=True,
            padx=(0, 8),
            ipady=5
        )

        cover_entry.configure(state="readonly")

        tk.Label(
            run_card,
            text=(
                "Latest Received searches only the currently logged-in "
                "user's received WAV folder."
            ),
            bg=run_card.cget("bg"),
            fg=legacy.MUTED,
            font=("Segoe UI", 8),
            anchor="w"
        ).pack(fill="x", pady=(0, 8))

        
        # ========================================================
        # EVALUATION SETTINGS
        # ========================================================

        settings_row = tk.Frame(
            run_card,
            bg=run_card.cget("bg")
        )

        settings_row.pack(
            fill="x",
            pady=(0, 8)
        )

        self._label(
            settings_row,
            "Recorded repetitions per condition",
            size=9
        ).pack(side="left")

        tk.Spinbox(
            settings_row,
            from_=1,
            to=1000,
            width=6,
            textvariable=self.eval_runs_var,
            font=("Segoe UI", 10)
        ).pack(side="left", padx=(7, 22))

        self._label(
            settings_row,
            "Warm-up repetitions",
            size=9
        ).pack(side="left")

        tk.Spinbox(
            settings_row,
            from_=0,
            to=20,
            width=5,
            textvariable=self.eval_warmups_var,
            font=("Segoe UI", 10)
        ).pack(side="left", padx=(7, 0))

        # ========================================================
        # START / CANCEL BUTTONS
        # ========================================================

        run_buttons = tk.Frame(
            run_card,
            bg=run_card.cget("bg")
        )

        run_buttons.pack(
            fill="x",
            pady=(2, 6)
        )

        self.eval_run_button = self._button(
            run_buttons,
            "RUN EVALUATION",
            self._start_gui_evaluation,
            variant="success",
            padx=15,
            pady=9
        )

        self.eval_run_button.pack(
            side="left",
            padx=(0, 8)
        )

        self.eval_cancel_button = self._button(
            run_buttons,
            "CANCEL",
            self._cancel_gui_evaluation,
            variant="danger",
            padx=15,
            pady=9
        )

        self.eval_cancel_button.pack(side="left")

        self.eval_cancel_button.configure(
            state="disabled"
        )

        # ========================================================
        # PROGRESS AND STATUS
        # ========================================================

        self.eval_progressbar = ttk.Progressbar(
            run_card,
            variable=self.eval_progress_var,
            maximum=100,
            mode="determinate",
            style="Modern.Horizontal.TProgressbar",
        )

        self.eval_progressbar.pack(
            fill="x",
            pady=(5, 3)
        )

        tk.Label(
            run_card,
            textvariable=self.eval_progress_text,
            bg=run_card.cget("bg"),
            fg=legacy.MUTED,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x")

        tk.Label(
            run_card,
            textvariable=self.eval_status_var,
            bg=run_card.cget("bg"),
            fg=legacy.CYAN,
            font=("Segoe UI", 9, "bold"),
            anchor="w",
            wraplength=1050,
        ).pack(fill="x", pady=(5, 0))



        # --------------------------------------------------------
        # KPI CARDS
        # --------------------------------------------------------

        kpi_frame = tk.Frame(
            content,
            bg=legacy.BG
        )

        kpi_frame.pack(fill="x", pady=(0, 10))

        for index, (key, title) in enumerate((
            ("trials", "RECORDED TRIALS"),
            ("success", "SUCCESSFUL TRIALS"),
            ("accuracy", "EXTRACTION ACCURACY"),
            ("conditions", "EXPERIMENT CONDITIONS"),
        )):

            card = tk.Frame(
                kpi_frame,
                bg=legacy.CARD_BG,
                padx=12,
                pady=10,
                highlightthickness=1,
                highlightbackground=legacy.BORDER,
            )

            card.grid(
                row=0,
                column=index,
                sticky="nsew",
                padx=(0 if index == 0 else 6, 0)
            )

            kpi_frame.grid_columnconfigure(
                index,
                weight=1,
                uniform="eval_kpi"
            )

            tk.Label(
                card,
                text=title,
                bg=legacy.CARD_BG,
                fg=legacy.MUTED,
                font=("Segoe UI", 8, "bold"),
                anchor="w"
            ).pack(fill="x")

            value = tk.StringVar(value="--")
            self.eval_kpis[key] = value

            tk.Label(
                card,
                textvariable=value,
                bg=legacy.CARD_BG,
                fg=legacy.CYAN,
                font=("Segoe UI", 20, "bold"),
                anchor="w"
            ).pack(fill="x", pady=(4, 0))

        # --------------------------------------------------------
        # COMPARISON CHART
        # --------------------------------------------------------

        chart_card = self._card(content, alt=True)
        chart_card.pack(fill="x", pady=(0, 10))

        chart_header = tk.Frame(
            chart_card,
            bg=chart_card.cget("bg")
        )

        chart_header.pack(fill="x", pady=(0, 7))

        self._label(
            chart_header,
            "MODE COMPARISON",
            bold=True
        ).pack(side="left")

        self.eval_metric_combo = ttk.Combobox(
            chart_header,
            textvariable=self.eval_metric_var,
            values=list(METRICS.keys()),
            state="readonly",
            width=34,
            font=("Segoe UI", 9),
        )

        self.eval_metric_combo.pack(side="right")

        self.eval_metric_combo.bind(
            "<<ComboboxSelected>>",
            lambda _event: self._draw_eval_chart()
        )

        self.eval_chart = tk.Canvas(
            chart_card,
            height=300,
            bg="#0b1425",
            highlightthickness=1,
            highlightbackground=legacy.BORDER,
        )

        self.eval_chart.pack(fill="x", expand=True)

        chart_actions = tk.Frame(
            chart_card,
            bg=chart_card.cget("bg")
        )

        chart_actions.pack(fill="x", pady=(8, 0))

        self._button(
            chart_actions,
            "EXPORT CHART PNG",
            self._export_chart_png,
            variant="secondary",
            padx=11,
            pady=7
        ).pack(side="left")

        self._button(
            chart_actions,
            "EXPORT ALL CSVs",
            self._export_all_csvs,
            variant="secondary",
            padx=11,
            pady=7
        ).pack(side="left", padx=(7, 0))

        # --------------------------------------------------------
        # SUMMARY TABLE
        # --------------------------------------------------------

        table_card = self._card(content)
        table_card.pack(fill="x", pady=(0, 10))

        self._step_heading(
            table_card,
            3,
            "EXPERIMENT SUMMARY",
            "Each row represents one communication mode and message-size condition."
        )

        table_wrap = tk.Frame(
            table_card,
            bg=table_card.cget("bg")
        )

        table_wrap.pack(fill="x", expand=True)

        columns = (
            "mode", "category", "trials", "passed", "accuracy",
            "mse", "snr", "psnr", "e2e", "tcp"
        )

        
        # ========================================================
        # STAGE 3.1 - DARK TABLE THEME
        # ========================================================

        style = ttk.Style(self.root)

        # Clam supports custom Treeview background and heading colours.
        style.theme_use("clam")

        style.configure(
            "Stage3.Treeview",
            background="#0B1425",
            foreground="#EAF2FF",
            fieldbackground="#0B1425",
            rowheight=32,
            borderwidth=0,
            font=("Segoe UI", 9),
        )

        style.configure(
            "Stage3.Treeview.Heading",
            background="#173052",
            foreground="#5EC BFF".replace(" ", ""),
            relief="flat",
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
            padding=(7, 9),
        )

        style.map(
            "Stage3.Treeview",
            background=[
                ("selected", "#087EAE")
            ],
            foreground=[
                ("selected", "#FFFFFF")
            ],
        )

        style.configure(
            "Stage3.TCombobox",
            fieldbackground="#172A46",
            background="#173052",
            foreground="#EAF2FF",
            arrowcolor="#5ECBFF",
            padding=5,
        )

        style.map(
            "Stage3.TCombobox",
            fieldbackground=[
                ("readonly", "#172A46")
            ],
            foreground=[
                ("readonly", "#EAF2FF")
            ],
            selectbackground=[
                ("readonly", "#087EAE")
            ],
            selectforeground=[
                ("readonly", "#FFFFFF")
            ],
        )

        self.eval_table = ttk.Treeview(
            table_wrap,
            columns=columns,
            show="headings",
            height=7,
            style="Stage3.Treeview",
        )


        headings = {
            "mode": ("MODE", 145),
            "category": ("MESSAGE", 85),
            "trials": ("TRIALS", 65),
            "passed": ("PASSED", 65),
            "accuracy": ("ACCURACY", 85),
            "mse": ("MSE", 105),
            "snr": ("SNR (dB)", 90),
            "psnr": ("PSNR (dB)", 90),
            "e2e": ("END-TO-END (ms)", 130),
            "tcp": ("TCP TOTAL (ms)", 115),
        }

        for col, (label, width) in headings.items():
            self.eval_table.heading(col, text=label)
            self.eval_table.column(
                col,
                width=width,
                anchor="center",
                stretch=True
            )

        table_scroll = ttk.Scrollbar(
            table_wrap,
            orient="vertical",
            command=self.eval_table.yview
        )

        self.eval_table.configure(
            yscrollcommand=table_scroll.set
        )

        self.eval_table.pack(
            side="left",
            fill="x",
            expand=True
        )

        table_scroll.pack(side="right", fill="y")

        # --------------------------------------------------------
        # AUTOMATIC FINDINGS
        # --------------------------------------------------------

        findings_card = self._card(content, alt=True)
        findings_card.pack(fill="x", pady=(0, 10))

        self._step_heading(
            findings_card,
            4,
            "AUTOMATIC RESEARCH FINDINGS",
            "Interpretations are generated from the currently loaded CSV summary."
        )

        
        # ========================================================
        # SCROLLABLE RESEARCH FINDINGS
        # ========================================================

        findings_container = tk.Frame(
            findings_card,
            bg=findings_card.cget("bg")
        )

        findings_container.pack(
            fill="both",
            expand=True
        )

        findings_scrollbar = ttk.Scrollbar(
            findings_container,
            orient="vertical"
        )

        findings_scrollbar.pack(
            side="right",
            fill="y"
        )

        self.eval_findings = tk.Text(
            findings_container,
            height=18,
            wrap="word",
            bg="#0b1425",
            fg=legacy.FG,
            insertbackground="white",
            relief="flat",
            font=("Segoe UI", 9),
            padx=12,
            pady=10,
            yscrollcommand=findings_scrollbar.set,
        )

        self.eval_findings.pack(
            side="left",
            fill="both",
            expand=True
        )

        findings_scrollbar.configure(
            command=self.eval_findings.yview
        )

        self.eval_findings.configure(
            state="disabled"
        )


        # --------------------------------------------------------
        # ACTIVITY LOG
        # --------------------------------------------------------

        log_card = self._card(content)
        log_card.pack(fill="x", pady=(0, 10))

        self._label(
            log_card,
            "EVALUATION ACTIVITY",
            bold=True
        ).pack(anchor="w", pady=(0, 6))

        self.eval_log = tk.Text(
            log_card,
            height=5,
            wrap="word",
            bg="#0b1425",
            fg=legacy.MUTED,
            relief="flat",
            font=("Consolas", 8),
            padx=9,
            pady=8,
        )

        self.eval_log.pack(fill="x")
        self.eval_log.configure(state="disabled")

        self._draw_eval_chart()

        legacy.emphasize_interactive_descendants(
            self.eval_page
        )

    # ============================================================
    # DATASET LOADING AND VALIDATION
    # ============================================================

    @staticmethod
    def _read_csv(path):
        with Path(path).open(
            "r",
            newline="",
            encoding="utf-8-sig"
        ) as handle:
            return list(csv.DictReader(handle))

    @staticmethod
    def _to_float(value):
        if value is None or value == "":
            return None

        try:
            number = float(value)

            if number != number or number in (
                float("inf"),
                float("-inf")
            ):
                return None

            return number

        except (TypeError, ValueError):
            return None

    @staticmethod
    def _is_true(value):
        return str(value).strip().lower() in (
            "true", "1", "yes"
        )

    def _auto_load_latest_dataset(self):

        if self.eval_running:
            return

        root = Path(DEFAULT_OUTPUT)

        if not root.is_dir():
            self.eval_status_var.set(
                "No saved evaluation folder found. Run an evaluation or choose a dataset folder."
            )
            return

        # The main RO3 comparison must use the same original carrier
        # audio as the current audio/cover.wav. A received stego-WAV can
        # still be loaded manually for a supplementary re-embedding test,
        # but must not silently replace the primary baseline dataset.
        try:
            baseline_cover_hash = hashlib.sha256(
                Path(DEFAULT_COVER).read_bytes()
            ).hexdigest()
        except OSError:
            baseline_cover_hash = None

        candidates = []

        for folder in root.iterdir():

            if not folder.is_dir():
                continue

            required = (
                "evaluation_runs.csv",
                "evaluation_summary.csv",
                "evaluation_resources.csv",
                "evaluation_cpu_batches.csv",
                "experiment_metadata.json",
            )

            if not all(
                (folder / name).is_file()
                for name in required
            ):
                continue

            try:
                meta = json.loads(
                    (folder / "experiment_metadata.json").read_text(
                        encoding="utf-8"
                    )
                )

                # Only auto-load a run measured against the current
                # original cover.wav. Other carriers remain available
                # through CHOOSE RUN FOLDER.
                if (
                    baseline_cover_hash is not None
                    and meta.get("cover_sha256") != baseline_cover_hash
                ):
                    continue

                recorded = int(meta.get("recorded_trials", 0))
                failed = int(meta.get("failed_trials", 999999))
                completed = str(meta.get("completed_at", ""))

                # Prefer the largest fully successful baseline experiment,
                # then the newest run using that exact carrier file.
                candidates.append(
                    ((recorded, -failed, completed), folder)
                )

            except (OSError, ValueError, TypeError):
                continue

        if not candidates:
            self.eval_status_var.set(
                "No complete dataset using the current original cover.wav was found. "
                "Use CHOOSE RUN FOLDER to inspect supplementary carrier experiments."
            )
            return

        folder = max(
            candidates,
            key=lambda item: item[0]
        )[1]

        self._load_dataset(folder, quiet=True)

    def _choose_dataset_folder(self):

        folder = filedialog.askdirectory(
            parent=self.root,
            title="Select an evaluation run folder",
            initialdir=(
                str(DEFAULT_OUTPUT)
                if Path(DEFAULT_OUTPUT).exists()
                else str(Path.cwd())
            ),
        )

        if folder:
            self._load_dataset(Path(folder), quiet=False)

    def _load_dataset(self, folder, quiet=False):

        folder = Path(folder).resolve()

        required = (
            "evaluation_runs.csv",
            "evaluation_summary.csv",
            "evaluation_resources.csv",
            "evaluation_cpu_batches.csv",
            "experiment_metadata.json",
        )

        missing = [
            name for name in required
            if not (folder / name).is_file()
        ]

        if missing:
            message = (
                "Incomplete evaluation folder. Missing: "
                + ", ".join(missing)
            )

            self.eval_status_var.set(message)

            if not quiet:
                messagebox.showerror(
                    "Dataset incomplete",
                    message,
                    parent=self.root
                )

            return False

        try:

            data = {
                "folder": folder,
                "runs": self._read_csv(
                    folder / "evaluation_runs.csv"
                ),
                "summary": self._read_csv(
                    folder / "evaluation_summary.csv"
                ),
                "resources": self._read_csv(
                    folder / "evaluation_resources.csv"
                ),
                "cpu_batches": self._read_csv(
                    folder / "evaluation_cpu_batches.csv"
                ),
                "metadata": json.loads(
                    (folder / "experiment_metadata.json").read_text(
                        encoding="utf-8"
                    )
                ),
            }

            if not data["runs"] or not data["summary"]:
                raise ValueError(
                    "The selected dataset has no trial or summary records."
                )

            if len(data["summary"]) != 6:
                raise ValueError(
                    f"Expected six summary groups; found {len(data['summary'])}."
                )

            groups = {
                (row.get("mode"), row.get("message_category"))
                for row in data["summary"]
            }

            expected = {
                (mode, category)
                for mode in ("casual", "confidential")
                for category in ("Short", "Medium", "Long")
            }

            if groups != expected:
                raise ValueError(
                    "The summary does not contain all six expected mode/message groups."
                )

            self.eval_dataset = data
            self.eval_run_folder = folder

            self._refresh_dataset_view()

            self.eval_status_var.set(
                "Dataset loaded and six experiment groups verified."
            )

            self._log_eval(
                f"Loaded dataset: {folder}"
            )

            if not quiet:
                self.notebook.select(self.eval_page)

            return True

        except Exception as exc:

            self.eval_status_var.set(
                f"Dataset could not be loaded: {exc}"
            )

            if not quiet:
                messagebox.showerror(
                    "Dataset loading failed",
                    str(exc),
                    parent=self.root
                )

            return False

    def _refresh_dataset_view(self):

        data = self.eval_dataset

        if not data:
            return

        runs = data["runs"]
        summary = data["summary"]
        metadata = data["metadata"]

        successes = sum(
            self._is_true(row.get("success"))
            for row in runs
        )

        accuracy_values = [
            self._to_float(row.get("extraction_accuracy_pct"))
            for row in summary
        ]

        accuracy_values = [
            value for value in accuracy_values
            if value is not None
        ]

        overall_accuracy = (
            sum(accuracy_values) / len(accuracy_values)
            if accuracy_values else None
        )

        self.eval_kpis["trials"].set(
            f"{len(runs):,}"
        )

        self.eval_kpis["success"].set(
            f"{successes:,}/{len(runs):,}"
        )

        self.eval_kpis["accuracy"].set(
            f"{overall_accuracy:.1f}%"
            if overall_accuracy is not None
            else "--"
        )

        self.eval_kpis["conditions"].set(
            str(len(summary))
        )

        run_id = metadata.get(
            "run_id",
            data["folder"].name
        )

        self.eval_loaded_label.configure(
            text=(
                f"Loaded: {run_id}    |    {data['folder']}\n"
                f"Network: {metadata.get('network', 'Not recorded')}    |    "
                f"Recorded trials: {metadata.get('recorded_trials', len(runs))}    |    "
                f"Failed: {metadata.get('failed_trials', 'Not recorded')}"
            ),
            fg=legacy.GREEN,
        )

        self._populate_summary_table(summary)
        self._write_findings(data)
        self._draw_eval_chart()

    
    def _populate_summary_table(self, summary):

        self.eval_table.delete(
            *self.eval_table.get_children()
        )

        # ========================================================
        # ROW COLOURS
        # ========================================================

        self.eval_table.tag_configure(
            "casual_even",
            background="#10243B",
            foreground="#DDEEFF"
        )

        self.eval_table.tag_configure(
            "casual_odd",
            background="#172F4C",
            foreground="#EAF2FF"
        )

        self.eval_table.tag_configure(
            "confidential_even",
            background="#302719",
            foreground="#FFE0B2"
        )

        self.eval_table.tag_configure(
            "confidential_odd",
            background="#40301D",
            foreground="#FFF0D5"
        )

        # ========================================================
        # ORDER RESULTS
        # ========================================================

        ordered = sorted(
            summary,
            key=lambda row: (
                0 if row.get("mode") == "casual" else 1,
                {
                    "Short": 0,
                    "Medium": 1,
                    "Long": 2
                }.get(row.get("message_category"), 9),
            ),
        )

        for index, row in enumerate(ordered):

            def fmt(key, digits=2):

                value = self._to_float(
                    row.get(key)
                )

                return (
                    "--"
                    if value is None
                    else f"{value:.{digits}f}"
                )

            mode = MODE_LABELS.get(
                row.get("mode"),
                row.get("mode", "--")
            )

            accuracy = fmt(
                "extraction_accuracy_pct",
                1
            )

            # Distinguish the two communication modes.
            if row.get("mode") == "casual":

                tag = (
                    "casual_even"
                    if index % 2 == 0
                    else "casual_odd"
                )

            else:

                tag = (
                    "confidential_even"
                    if index % 2 == 0
                    else "confidential_odd"
                )

            self.eval_table.insert(
                "",
                "end",
                iid=f"summary_{index}",
                values=(
                    mode,
                    row.get("message_category", "--"),
                    row.get("recorded_trials", "--"),
                    row.get("successful_trials", "--"),
                    accuracy + "%" if accuracy != "--" else "--",
                    fmt("mse_mean", 6),
                    fmt("snr_db_mean", 2),
                    fmt("psnr_db_mean", 2),
                    fmt("end_to_end_ms_mean", 2),
                    fmt("tcp_total_ms_mean", 2),
                ),
                tags=(tag,)
            )


    # ============================================================
    # CHARTS
    # ============================================================

    def _chart_values(self):

        if not self.eval_dataset:
            return [], [], []

        field, suffix, higher_better = METRICS.get(
            self.eval_metric_var.get(),
            METRICS["PSNR (dB)"]
        )

        summary = self.eval_dataset["summary"]
        categories = ["Short", "Medium", "Long"]

        casual = []
        confidential = []

        for category in categories:

            casual_row = next(
                (
                    row for row in summary
                    if row.get("mode") == "casual"
                    and row.get("message_category") == category
                ),
                None
            )

            confidential_row = next(
                (
                    row for row in summary
                    if row.get("mode") == "confidential"
                    and row.get("message_category") == category
                ),
                None
            )

            casual.append(
                self._to_float(casual_row.get(field))
                if casual_row else None
            )

            confidential.append(
                self._to_float(confidential_row.get(field))
                if confidential_row else None
            )

        return categories, casual, confidential

    def _draw_eval_chart(self):

        canvas = self.eval_chart

        if canvas is None or not canvas.winfo_exists():
            return

        canvas.delete("all")

        width = max(canvas.winfo_width(), 720)
        height = max(canvas.winfo_height(), 280)

        canvas.configure(height=height)

        canvas.create_rectangle(
            0, 0, width, height,
            fill="#0b1425",
            outline=""
        )

        metric_name = self.eval_metric_var.get()

        field, suffix, higher_better = METRICS.get(
            metric_name,
            METRICS["PSNR (dB)"]
        )

        categories, casual, confidential = self._chart_values()

        values = [
            value
            for value in casual + confidential
            if value is not None
        ]

        if not values:

            canvas.create_text(
                width / 2,
                height / 2,
                text="Load an evaluation dataset to view comparisons.",
                fill=legacy.MUTED,
                font=("Segoe UI", 11)
            )

            return

        max_value = max(values)
        min_value = min(0.0, min(values))

        if max_value <= min_value:
            max_value = min_value + 1.0

        plot_left = 72
        plot_right = width - 35
        plot_top = 35
        plot_bottom = height - 62

        plot_height = plot_bottom - plot_top

        for tick in range(5):

            fraction = tick / 4
            y = plot_bottom - fraction * plot_height

            value = min_value + fraction * (
                max_value - min_value
            )

            canvas.create_line(
                plot_left, y,
                plot_right, y,
                fill="#263b58",
                dash=(2, 4)
            )

            canvas.create_text(
                plot_left - 9,
                y,
                text=f"{value:.2g}",
                fill=legacy.MUTED,
                font=("Segoe UI", 8),
                anchor="e"
            )

        group_width = (
            plot_right - plot_left
        ) / 3

        bar_width = min(
            55,
            group_width * 0.23
        )

        for index, category in enumerate(categories):

            center = (
                plot_left
                + group_width * (index + 0.5)
            )

            for value, offset, color in (
                (
                    casual[index],
                    -bar_width * 0.62,
                    "#26a6df"
                ),
                (
                    confidential[index],
                    bar_width * 0.62,
                    "#f2a541"
                ),
            ):

                if value is None:
                    continue

                y = plot_bottom - (
                    (value - min_value)
                    / (max_value - min_value)
                ) * plot_height

                x0 = center + offset - bar_width / 2
                x1 = center + offset + bar_width / 2

                canvas.create_rectangle(
                    x0, y,
                    x1, plot_bottom,
                    fill=color,
                    outline=""
                )

                label = f"{value:.3g}{suffix}"

                canvas.create_text(
                    (x0 + x1) / 2,
                    max(plot_top - 3, y - 12),
                    text=label,
                    fill=legacy.FG,
                    font=("Segoe UI", 8),
                    anchor="s"
                )

            canvas.create_text(
                center,
                plot_bottom + 22,
                text=category,
                fill=legacy.FG,
                font=("Segoe UI", 9, "bold")
            )

        # Legend

        legend_y = height - 20

        canvas.create_rectangle(
            width / 2 - 145,
            legend_y - 6,
            width / 2 - 131,
            legend_y + 7,
            fill="#26a6df",
            outline=""
        )

        canvas.create_text(
            width / 2 - 124,
            legend_y,
            text="LSB Only",
            fill=legacy.FG,
            anchor="w",
            font=("Segoe UI", 8)
        )

        canvas.create_rectangle(
            width / 2 + 10,
            legend_y - 6,
            width / 2 + 24,
            legend_y + 7,
            fill="#f2a541",
            outline=""
        )

        canvas.create_text(
            width / 2 + 31,
            legend_y,
            text="AES-GCM + LSB",
            fill=legacy.FG,
            anchor="w",
            font=("Segoe UI", 8)
        )

        canvas.create_text(
            plot_left,
            13,
            text=metric_name,
            fill=legacy.CYAN,
            font=("Segoe UI", 9, "bold"),
            anchor="w"
        )

    # ============================================================
    # AUTOMATIC RESEARCH FINDINGS
    # ============================================================

    
    def _write_findings(self, data):

        summary = data["summary"]
        rows = data["runs"]

        lines = []

        # ========================================================
        # HELPER FUNCTIONS
        # ========================================================

        def avg(mode, field):

            values = [

                self._to_float(row.get(field))

                for row in summary

                if row.get("mode") == mode
            ]

            values = [
                value for value in values
                if value is not None
            ]

            return (
                sum(values) / len(values)
                if values else None
            )

        def fmt(value, digits=2, suffix=""):

            if value is None:
                return "Not available"

            return f"{value:.{digits}f}{suffix}"

        def group(mode, category):

            return next(
                (
                    row for row in summary

                    if row.get("mode") == mode

                    and row.get("message_category") == category
                ),
                None
            )

        # ========================================================
        # 1. OVERALL RELIABILITY
        # ========================================================

        total = len(rows)

        passed = sum(
            self._is_true(row.get("success"))
            for row in rows
        )

        failed = total - passed

        success_rate = (
            100.0 * passed / total
            if total else 0
        )

        lines.append(
            "1. OVERALL SYSTEM RELIABILITY\n"
            f"The system successfully completed {passed}/{total} "
            f"recorded trials, achieving a success rate of "
            f"{success_rate:.1f}%. There were {failed} failed trials."
        )

        # ========================================================
        # 2. MESSAGE EXTRACTION ACCURACY
        # ========================================================

        casual_accuracy = avg(
            "casual",
            "extraction_accuracy_pct"
        )

        confidential_accuracy = avg(
            "confidential",
            "extraction_accuracy_pct"
        )

        lines.append(
            "2. MESSAGE EXTRACTION ACCURACY\n"
            f"LSB-only achieved an average extraction accuracy of "
            f"{fmt(casual_accuracy, 1, '%')}, while AES-GCM + LSB "
            f"achieved {fmt(confidential_accuracy, 1, '%')} "
            "across the three message categories."
        )

        # ========================================================
        # 3. AUDIO FIDELITY
        # ========================================================

        short_lsb = group("casual", "Short")
        long_lsb = group("casual", "Long")

        short_aes = group("confidential", "Short")
        long_aes = group("confidential", "Long")

        audio_lines = []

        if short_lsb and long_lsb:

            short_mse = self._to_float(
                short_lsb.get("mse_mean")
            )

            long_mse = self._to_float(
                long_lsb.get("mse_mean")
            )

            if short_mse is not None and long_mse is not None:

                audio_lines.append(
                    f"LSB-only MSE changed from {short_mse:.6g} "
                    f"for Short messages to {long_mse:.6g} "
                    "for Long messages."
                )

        if short_aes and long_aes:

            short_mse = self._to_float(
                short_aes.get("mse_mean")
            )

            long_mse = self._to_float(
                long_aes.get("mse_mean")
            )

            if short_mse is not None and long_mse is not None:

                audio_lines.append(
                    f"AES-GCM + LSB MSE changed from {short_mse:.6g} "
                    f"for Short messages to {long_mse:.6g} "
                    "for Long messages."
                )

        if audio_lines:

            lines.append(
                "3. AUDIO FIDELITY\n"
                + " ".join(audio_lines)
                + " Higher MSE indicates greater sample distortion, "
                "while higher SNR and PSNR indicate better fidelity."
            )

        # ========================================================
        # 4. PROCESSING TIME
        # ========================================================

        lsb_time = avg(
            "casual",
            "end_to_end_ms_mean"
        )

        aes_time = avg(
            "confidential",
            "end_to_end_ms_mean"
        )

        processing_text = (
            f"Average end-to-end time was "
            f"{fmt(lsb_time, 2, ' ms')} for LSB-only and "
            f"{fmt(aes_time, 2, ' ms')} for AES-GCM + LSB."
        )

        if lsb_time is not None and lsb_time > 0 and aes_time is not None:

            overhead = (
                (aes_time - lsb_time) / lsb_time
            ) * 100

            processing_text += (
                f" The relative difference was {overhead:.1f}%."
            )

        processing_text += (
            " The confidential mode includes encryption, "
            "key derivation and decryption operations."
        )

        lines.append(
            "4. PROCESSING TIME\n" + processing_text
        )

        # ========================================================
        # 5. TCP TRANSMISSION PERFORMANCE
        # ========================================================

        lsb_upload = avg(
            "casual",
            "upload_ms_mean"
        )

        aes_upload = avg(
            "confidential",
            "upload_ms_mean"
        )

        lsb_download = avg(
            "casual",
            "download_ms_mean"
        )

        aes_download = avg(
            "confidential",
            "download_ms_mean"
        )

        lines.append(
            "5. TCP TRANSMISSION PERFORMANCE\n"
            f"Average upload time was {fmt(lsb_upload, 2, ' ms')} "
            f"for LSB-only and {fmt(aes_upload, 2, ' ms')} "
            f"for AES-GCM + LSB. Average download time was "
            f"{fmt(lsb_download, 2, ' ms')} and "
            f"{fmt(aes_download, 2, ' ms')}, respectively. "
            "These are application-level localhost TLS/TCP "
            "transaction measurements."
        )

        # ========================================================
        # 6. CPU UTILIZATION
        # ========================================================

        client_lsb = avg(
            "casual",
            "condition_client_cpu_one_core_pct"
        )

        client_aes = avg(
            "confidential",
            "condition_client_cpu_one_core_pct"
        )

        server_lsb = avg(
            "casual",
            "condition_server_cpu_one_core_pct"
        )

        server_aes = avg(
            "confidential",
            "condition_server_cpu_one_core_pct"
        )

        lines.append(
            "6. CPU UTILIZATION\n"
            f"Average client CPU utilization was "
            f"{fmt(client_lsb, 2, '%')} for LSB-only and "
            f"{fmt(client_aes, 2, '%')} for AES-GCM + LSB. "
            f"Server CPU utilization was "
            f"{fmt(server_lsb, 2, '%')} and "
            f"{fmt(server_aes, 2, '%')}, respectively. "
            "CPU percentages use a one-logical-core basis."
        )

        # ========================================================
        # 7. MEMORY CONSUMPTION
        # ========================================================

        client_lsb_ram = avg(
            "casual",
            "condition_client_peak_ram_mib"
        )

        client_aes_ram = avg(
            "confidential",
            "condition_client_peak_ram_mib"
        )

        server_lsb_ram = avg(
            "casual",
            "condition_server_peak_ram_mib"
        )

        server_aes_ram = avg(
            "confidential",
            "condition_server_peak_ram_mib"
        )

        lines.append(
            "7. MEMORY CONSUMPTION\n"
            f"Average observed client peak RAM was "
            f"{fmt(client_lsb_ram, 2, ' MiB')} for LSB-only and "
            f"{fmt(client_aes_ram, 2, ' MiB')} for AES-GCM + LSB. "
            f"Server peak RAM was "
            f"{fmt(server_lsb_ram, 2, ' MiB')} and "
            f"{fmt(server_aes_ram, 2, ' MiB')}, respectively. "
            "RAM values represent sampled peak memory."
        )

        # ========================================================
        # EXPERIMENTAL SCOPE NOTE
        # ========================================================

        lines.append(
            "EXPERIMENTAL SCOPE\n"
            "All results are based on the loaded dataset and its "
            "recorded experimental environment. Localhost results "
            "should not be generalised to LAN or internet conditions. "
            "Additional cover audio and hardware configurations "
            "would be required for broader conclusions."
        )

        # ========================================================
        # DISPLAY FROM THE TOP
        # ========================================================

        self.eval_findings.configure(
            state="normal"
        )

        self.eval_findings.delete(
            "1.0",
            "end"
        )

        self.eval_findings.insert(
            "1.0",
            "\n\n".join(lines)
        )

        self.eval_findings.mark_set(
            "insert",
            "1.0"
        )

        self.eval_findings.yview_moveto(0)

        self.eval_findings.configure(
            state="disabled"
        )



    # ============================================================
    # EXPORT AND FOLDER ACTIONS
    # ============================================================

    def _open_dataset_folder(self):

        if (
            not self.eval_run_folder
            or not self.eval_run_folder.is_dir()
        ):

            messagebox.showinfo(
                "No dataset",
                "Load an evaluation dataset first.",
                parent=self.root
            )

            return

        try:

            if hasattr(os, "startfile"):
                os.startfile(str(self.eval_run_folder))
            else:
                webbrowser.open(self.eval_run_folder.as_uri())

        except Exception as exc:

            messagebox.showerror(
                "Unable to open folder",
                str(exc),
                parent=self.root
            )

    def _export_all_csvs(self):

        if not self.eval_run_folder:

            messagebox.showinfo(
                "No dataset",
                "Load an evaluation dataset first.",
                parent=self.root
            )

            return

        destination = filedialog.askdirectory(
            parent=self.root,
            title="Choose destination for evaluation CSV files"
        )

        if not destination:
            return

        if Path(destination).resolve() == self.eval_run_folder.resolve():

            messagebox.showinfo(
                "Already in results folder",
                "The original CSV files are already in this folder.",
                parent=self.root
            )

            return

        names = (
            "evaluation_runs.csv",
            "evaluation_summary.csv",
            "evaluation_resources.csv",
            "evaluation_cpu_batches.csv",
            "experiment_metadata.json",
        )

        copied = 0

        for name in names:

            source = self.eval_run_folder / name

            if source.is_file():

                shutil.copy2(
                    source,
                    Path(destination) / name
                )

                copied += 1

        self._log_eval(
            f"Exported {copied} result files to {destination}"
        )

        messagebox.showinfo(
            "Export complete",
            f"Exported {copied} result files.",
            parent=self.root
        )

    def _export_chart_png(self):

        if not self.eval_dataset:

            messagebox.showinfo(
                "No dataset",
                "Load an evaluation dataset first.",
                parent=self.root
            )

            return

        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Export comparison chart",
            defaultextension=".png",
            filetypes=[("PNG image", "*.png")],
            initialfile="evaluation_comparison.png",
        )

        if not path:
            return

        try:

            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt

            categories, casual, confidential = self._chart_values()

            x = list(range(len(categories)))
            width = 0.34

            fig, ax = plt.subplots(
                figsize=(9, 5.2),
                dpi=160
            )

            casual_x = [
                i - width / 2
                for i, value in enumerate(casual)
                if value is not None
            ]

            casual_y = [
                value for value in casual
                if value is not None
            ]

            confidential_x = [
                i + width / 2
                for i, value in enumerate(confidential)
                if value is not None
            ]

            confidential_y = [
                value for value in confidential
                if value is not None
            ]

            ax.bar(
                casual_x,
                casual_y,
                width,
                label="LSB Only"
            )

            ax.bar(
                confidential_x,
                confidential_y,
                width,
                label="AES-GCM + LSB"
            )

            ax.set_xticks(x, categories)
            ax.set_title(self.eval_metric_var.get())
            ax.set_xlabel("Message category")
            ax.set_ylabel(self.eval_metric_var.get())
            ax.grid(axis="y", alpha=0.25)
            ax.legend()

            fig.tight_layout()

            fig.savefig(
                path,
                format="png",
                bbox_inches="tight"
            )

            plt.close(fig)

            self._log_eval(
                f"Chart exported: {path}"
            )

            messagebox.showinfo(
                "Chart exported",
                f"PNG saved to:\n{path}",
                parent=self.root
            )

        except ImportError:

            messagebox.showerror(
                "Matplotlib required",
                "PNG chart export requires matplotlib. Install it with:\n\n"
                ".\\.venv_v6\\Scripts\\python.exe -m pip install matplotlib",
                parent=self.root,
            )

        except Exception as exc:

            messagebox.showerror(
                "Chart export failed",
                str(exc),
                parent=self.root
            )

    # ============================================================
    # NEW EVALUATION FROM GUI
    # ============================================================

    # ============================================================
    # STAGE 3.1 - SMART COVER WAV SELECTION
    # ============================================================

    def _use_original_eval_cover(self):

        original = Path(DEFAULT_COVER).resolve()

        if not original.is_file():

            messagebox.showerror(
                "Original cover unavailable",
                f"Original cover WAV was not found:\n\n{original}",
                parent=self.root
            )

            return

        self.eval_cover_var.set(str(original))

        self.eval_status_var.set(
            "Original cover.wav selected for standard evaluation."
        )

        self._log_eval(
            f"Selected original cover: {original}"
        )

    def _use_latest_received_eval_wav(self):

        # Require a currently authenticated messaging account.
        username = getattr(
            self,
            "session_user",
            None
        )

        if not username:

            messagebox.showinfo(
                "Messaging login required",
                "Please click LOGIN TO MESSAGING and log in first.\n\n"
                "The application will only search the currently "
                "logged-in user's received WAV folder.",
                parent=self.root
            )

            return

        # Use the same account-specific folder as the original
        # v5.7 multi-user inbox download implementation.
        received_dir = (
            Path(legacy.AUDIO_DIR)
            / "received"
            / username
        )

        if not received_dir.is_dir():

            messagebox.showinfo(
                "No received audio",
                f"No received WAV folder exists for @{username}.\n\n"
                "Download a WAV from MY INBOX first.",
                parent=self.root
            )

            return

        # Inspect only WAV files directly inside this user's folder.
        # Do not search other users' folders or subdirectories.
        candidates = []

        for path in received_dir.iterdir():

            if (
                not path.is_file()
                or path.suffix.lower() != ".wav"
            ):
                continue

            # Validate that it is a usable uncompressed 16-bit PCM WAV.
            try:

                with wave.open(str(path), "rb") as wav_file:

                    valid = (
                        wav_file.getcomptype() == "NONE"
                        and wav_file.getsampwidth() == 2
                        and wav_file.getnframes() > 0
                        and wav_file.getframerate() > 0
                    )

                if valid:
                    candidates.append(path)

            except (
                OSError,
                EOFError,
                wave.Error
            ):
                continue

        if not candidates:

            messagebox.showinfo(
                "No valid received WAV",
                f"No valid 16-bit PCM WAV was found for @{username}.\n\n"
                "Download a WAV through MY INBOX first.",
                parent=self.root
            )

            return

        # Select the newest file using its modification timestamp.
        latest = max(
            candidates,
            key=lambda path: path.stat().st_mtime_ns
        ).resolve()

        # Update the evaluation input only.
        self.eval_cover_var.set(str(latest))

        self.eval_status_var.set(
            f"Latest received WAV selected for @{username}: "
            f"{latest.name}"
        )

        self._log_eval(
            f"Selected latest received WAV for @{username}: {latest}"
        )

        # Explain the difference from the original cover baseline.
        messagebox.showinfo(
            "Received WAV selected",
            f"Successfully selected the newest WAV belonging to "
            f"@{username}.\n\n"
            f"File: {latest.name}\n\n"
            "IMPORTANT: This received WAV may already contain a hidden "
            "message. If used as a new carrier, audio fidelity will be "
            "measured against this received file, not the original "
            "cover.wav.\n\n"
            "No evaluation has started. Click RUN EVALUATION when ready.",
            parent=self.root
        )

    def _browse_eval_cover(self):

        path = filedialog.askopenfilename(
            parent=self.root,
            title="Select cover WAV",
            initialdir=str(
                Path(self.eval_cover_var.get()).parent
            ),
            filetypes=[("WAV audio", "*.wav")],
        )

        if path:
            self.eval_cover_var.set(path)

    def _start_gui_evaluation(self):

        if self.eval_running:
            return

        cover = Path(
            self.eval_cover_var.get().strip()
        )

        if not cover.is_file() or cover.suffix.lower() != ".wav":

            messagebox.showerror(
                "Cover WAV required",
                "Select an existing WAV cover file.",
                parent=self.root
            )

            return

        try:

            runs = int(self.eval_runs_var.get())
            warmups = int(self.eval_warmups_var.get())

            if not 1 <= runs <= 1000 or not 0 <= warmups <= 20:
                raise ValueError

        except (ValueError, tk.TclError):

            messagebox.showerror(
                "Invalid settings",
                "Recorded repetitions must be 1-1000 and warm-ups 0-20.",
                parent=self.root
            )

            return

        # The resource evaluator requires the isolated server PID.
        try:

            get_verified_server_process()

        except Exception as exc:

            messagebox.showerror(
                "Evaluation server is not ready",
                "Start fyp_server_control_v21.py and click START SERVER first.\n\n"
                f"Details: {exc}",
                parent=self.root,
            )

            return

        sender_password = simpledialog.askstring(
            "Evaluation account",
            "Password for eval_sender (minimum 10 characters):",
            show="*",
            parent=self.root
        )

        if sender_password is None:
            return

        receiver_password = simpledialog.askstring(
            "Evaluation account",
            "Password for eval_receiver (minimum 10 characters):",
            show="*",
            parent=self.root
        )

        if receiver_password is None:
            return

        aes_phrase = simpledialog.askstring(
            "Confidential mode",
            "Shared AES evaluation passphrase (minimum 12 characters):",
            show="*",
            parent=self.root
        )

        if aes_phrase is None:
            return

        confirm = simpledialog.askstring(
            "Confirm passphrase",
            "Re-enter the AES evaluation passphrase:",
            show="*",
            parent=self.root
        )

        if confirm is None:
            return

        if len(sender_password) < 10 or len(receiver_password) < 10:

            messagebox.showerror(
                "Invalid password",
                "Both evaluation account passwords must contain at least 10 characters.",
                parent=self.root
            )

            return

        if len(aes_phrase) < 12 or aes_phrase != confirm:

            messagebox.showerror(
                "Invalid passphrase",
                "The AES passphrases must match and contain at least 12 characters.",
                parent=self.root
            )

            return

        host = (
            self.sender_ip_var.get() or "127.0.0.1"
        ).strip()

        if not host:
            host = "127.0.0.1"

        self.eval_cancel_event.clear()
        self.eval_running = True

        self.eval_run_button.configure(state="disabled")
        self.eval_cancel_button.configure(state="disabled")

        self.eval_progress_var.set(0)

        self.eval_progress_text.set(
            "Connecting to evaluation accounts..."
        )

        self.eval_status_var.set(
            "Evaluation started. Keep this application open until it finishes or cancellation completes."
        )

        self._log_eval(
            f"Starting GUI evaluation: {runs} repetitions per condition, "
            f"{warmups} warm-ups, hub {host}:{DEFAULT_PORT}."
        )

        self.notebook.select(self.eval_page)

        worker_script = (
            Path(__file__).resolve().parent
            / "stage3_eval_worker.py"
        )

        if not worker_script.is_file():

            messagebox.showerror(
                "Worker file missing",
                "stage3_eval_worker.py must be in the same folder as stage3_dashboard.py.",
                parent=self.root,
            )

            self.eval_running = False
            self.eval_run_button.configure(state="normal")
            self.eval_cancel_button.configure(state="disabled")

            return

        config = {
            "host": host,
            "port": DEFAULT_PORT,
            "sender_password": sender_password,
            "receiver_password": receiver_password,
            "aes_phrase": aes_phrase,
            "cover": str(cover),
            "runs": runs,
            "warmups": warmups,
            "output_root": str(DEFAULT_OUTPUT),
            "network": (
                "localhost"
                if host in ("127.0.0.1", "localhost")
                else "remote"
            ),
            "seed": 65021,
            "cpu_target_ms": 1000.0,
            "cpu_max_wall_seconds": 20.0,
        }

        def worker():

            process = None
            terminal_event_seen = False

            try:

                process = subprocess.Popen(
                    [sys.executable, str(worker_script)],
                    cwd=str(Path(__file__).resolve().parent),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    bufsize=1,
                )

                with self.eval_process_lock:
                    self.eval_process = process

                # Credentials travel through the worker's private stdin pipe.
                # They are not written to a file or exposed in process arguments.
                with self.eval_stdin_lock:

                    process.stdin.write(
                        json.dumps(config) + "\n"
                    )

                    process.stdin.flush()

                    if self.eval_cancel_event.is_set():

                        process.stdin.write(
                            json.dumps({"event": "cancel"}) + "\n"
                        )

                        process.stdin.flush()

                self.eval_events.put(
                    ("worker_started", None)
                )

                for line in process.stdout:

                    line = line.strip()

                    if not line:
                        continue

                    try:
                        event = json.loads(line)

                    except json.JSONDecodeError:

                        self.eval_events.put(
                            ("log", line)
                        )

                        continue

                    event_type = event.get("event")

                    if event_type == "progress":

                        self.eval_events.put((
                            "progress",
                            (
                                event.get("done", 0),
                                event.get("total", 1),
                                event.get("detail", "")
                            )
                        ))

                        if (
                            event.get("total")
                            and event.get("done", 0) >= event.get("total")
                        ):

                            self.eval_events.put((
                                "status",
                                "All recorded trials are complete. Running CPU batches and preparing summary files..."
                            ))

                    elif event_type == "log":

                        self.eval_events.put((
                            "log",
                            event.get("message", "")
                        ))

                    elif event_type == "completed":

                        terminal_event_seen = True

                        self.eval_events.put((
                            "completed",
                            event.get("folder", "")
                        ))

                    elif event_type == "cancelled":

                        terminal_event_seen = True

                        self.eval_events.put((
                            "cancelled",
                            event.get("message", "Evaluation cancelled.")
                        ))

                    elif event_type == "failed":

                        terminal_event_seen = True

                        self.eval_events.put((
                            "failed",
                            event.get("message", "Evaluation failed.")
                        ))

                return_code = process.wait()

                if not terminal_event_seen and return_code != 0:

                    self.eval_events.put((
                        "failed",
                        f"Evaluation worker exited with code {return_code} without a completion record."
                    ))

                elif not terminal_event_seen and return_code == 0:

                    self.eval_events.put((
                        "failed",
                        "Evaluation worker exited without a completion record."
                    ))

            except Exception as exc:

                self.eval_events.put((
                    "failed",
                    f"{type(exc).__name__}: {exc}"
                ))

            finally:

                if process is not None:

                    try:

                        if process.stdin:

                            with self.eval_stdin_lock:
                                process.stdin.close()

                    except OSError:
                        pass

                    try:

                        if process.stdout:
                            process.stdout.close()

                    except OSError:
                        pass

                with self.eval_process_lock:
                    self.eval_process = None

        threading.Thread(
            target=worker,
            name="FYP-Evaluation-Worker",
            daemon=True,
        ).start()

    # ============================================================
    # PROGRESS, CANCELLATION AND EVENTS
    # ============================================================

    def _queue_eval_progress(self, done, total, detail):

        self.eval_events.put((
            "progress",
            (done, total, detail)
        ))

        if total and done >= total:

            self.eval_events.put((
                "status",
                "All recorded trials are complete. Running CPU batches and preparing summary files..."
            ))

    def _cancel_gui_evaluation(self):

        if not self.eval_running:
            return

        self.eval_cancel_event.set()

        with self.eval_process_lock:
            process = self.eval_process

        if process is not None and process.stdin:

            try:

                with self.eval_stdin_lock:

                    process.stdin.write(
                        json.dumps({"event": "cancel"}) + "\n"
                    )

                    process.stdin.flush()

            except (OSError, ValueError):
                pass

        self.eval_cancel_button.configure(
            state="disabled"
        )

        self.eval_status_var.set(
            "Cancellation requested. Finishing the current safe cleanup step..."
        )

        self._log_eval(
            "Cancellation requested by user."
        )

    def _poll_eval_events(self):

        if getattr(self, "closing", False):
            return

        try:

            while True:

                action, payload = self.eval_events.get_nowait()

                if action == "progress":

                    done, total, detail = payload

                    self.eval_progressbar.configure(
                        maximum=max(1, total)
                    )

                    self.eval_progress_var.set(done)

                    self.eval_progress_text.set(
                        f"{done}/{total}  |  {detail}"
                    )

                elif action == "log":

                    self._log_eval(payload)

                elif action == "worker_started":

                    if self.eval_running:
                        self.eval_cancel_button.configure(
                            state="normal"
                        )

                elif action == "status":

                    self.eval_status_var.set(payload)
                    self.eval_progress_text.set(payload)

                elif action == "completed":

                    self.eval_running = False

                    self.eval_run_button.configure(
                        state="normal"
                    )

                    self.eval_cancel_button.configure(
                        state="disabled"
                    )

                    self.eval_progress_text.set(
                        "Evaluation completed."
                    )

                    self.eval_progress_var.set(
                        self.eval_progressbar.cget("maximum")
                    )

                    self.eval_status_var.set(
                        "New evaluation completed. Loading its results..."
                    )

                    self._log_eval(
                        f"Evaluation completed: {payload}"
                    )

                    self._load_dataset(
                        Path(payload),
                        quiet=False
                    )

                elif action == "cancelled":

                    self.eval_running = False

                    self.eval_run_button.configure(
                        state="normal"
                    )

                    self.eval_cancel_button.configure(
                        state="disabled"
                    )

                    self.eval_status_var.set(
                        "Evaluation cancelled. Check the run folder for partial records."
                    )

                    self.eval_progress_text.set("Cancelled")

                    self._log_eval(payload)

                    messagebox.showwarning(
                        "Evaluation cancelled",
                        payload,
                        parent=self.root
                    )

                elif action == "failed":

                    self.eval_running = False

                    self.eval_run_button.configure(
                        state="normal"
                    )

                    self.eval_cancel_button.configure(
                        state="disabled"
                    )

                    self.eval_status_var.set(
                        "Evaluation failed. See activity log for details."
                    )

                    self.eval_progress_text.set(
                        "Evaluation failed"
                    )

                    self._log_eval(payload)

                    messagebox.showerror(
                        "Evaluation failed",
                        payload,
                        parent=self.root
                    )

        except queue.Empty:
            pass

        if self.root.winfo_exists():

            self.root.after(
                120,
                self._poll_eval_events
            )

    def _log_eval(self, message):

        if self.eval_log is None:
            return

        try:

            self.eval_log.configure(state="normal")

            self.eval_log.insert(
                "end",
                str(message) + "\n"
            )

            self.eval_log.see("end")
            self.eval_log.configure(state="disabled")

        except tk.TclError:
            pass

    # ============================================================
    # APPLICATION CLOSE
    # ============================================================

    def _on_close(self):

        if self.eval_running:

            cancel = messagebox.askyesno(
                "Evaluation is running",
                "A new evaluation is still running. Request cancellation and keep the GUI open until it finishes cleaning up?",
                parent=self.root,
            )

            if cancel:

                self._cancel_gui_evaluation()

                messagebox.showinfo(
                    "Wait for cancellation",
                    "The evaluation is stopping safely. Close the application after the status changes to Cancelled.",
                    parent=self.root,
                )

            return

        return super()._on_close()
