r"""Audio Steganography FYP — modern workspace, live metrics, letter explorer and LSB animation v5.7.

Workflow:
    Sender: select 16-bit PCM WAV -> enter text -> embed -> TCP send.
    Receiver: receive TCP WAV -> verify SHA-256 -> SAVE WAV (NO extraction).
    Extractor: user selects a saved WAV -> clicks Extract -> LSB/CRC32 recovery.
    WAV preview: sender can play cover or stego WAV; receiver can play
    the saved/selected WAV BEFORE choosing whether to extract its message.

Place this script in the same folder as the existing tested FYP modules:
    sender.py, receiver.py, lsb_steganography.py, extract_message.py,
    audio_processing.py

Run (PowerShell):
    .\.venv\Scripts\python.exe main_app_v5_7.py

Controlled-environment research prototype only. LSB does not encrypt the text,
TCP is unencrypted, and the receiver does not authenticate remote clients.
"""

import bisect
import errno
import hashlib
import ipaddress
import math
import os
import shutil
import queue
import socket
import sys
import threading
import time
import tkinter as tk
import uuid
import wave
import numpy as np
import psutil
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from tkinter import font as tkfont

import sender
from extract_message import extract_message
from lsb_steganography import embed_message
from receiver import MAGIC, MAX_FILE_SIZE, receive_exact

# Built into Python on Windows. No additional library installation is needed.
# This project is being developed on Windows; the rest of the GUI still imports
# on other platforms, with a clear message when preview playback is requested.
if sys.platform == "win32":
    import winsound
else:
    winsound = None

# Keep received WAV files on disk even when packaged as a one-file EXE.
# A PyInstaller one-file program is extracted to a temporary directory, so
# saving next to __file__ would lose received audio after closing the app.
if getattr(sys, "frozen", False):
    BASE_DIR = (
        Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
        / "AudioSteganographyFYP"
    )
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    BASE_DIR = Path(__file__).resolve().parent
    BUNDLE_DIR = BASE_DIR

AUDIO_DIR = BASE_DIR / "audio"
RECEIVED_DIR = AUDIO_DIR / "received"
STEGO_FILE = AUDIO_DIR / "gui_stego.wav"
PORT = 5000


def ensure_example_cover():
    """Install bundled demo WAV once, without overwriting user audio."""
    destination = AUDIO_DIR / "cover.wav"
    bundled = BUNDLE_DIR / "audio" / "cover.wav"
    if destination.exists() or not bundled.is_file():
        return
    AUDIO_DIR.mkdir(parents=True, exist_ok=True)
    if bundled.resolve() != destination.resolve():
        shutil.copy2(bundled, destination)

BG = "#0b1324"
FG = "#eef4ff"
MUTED = "#8fa4c4"
CYAN = "#5ecbff"
GREEN = "#22c55e"
RED = "#f87171"
BLUE = "#38bdf8"

CARD_BG = "#101b31"
CARD_BG_ALT = "#14223d"
CARD_BG_SOFT = "#172946"
PANEL_BG = "#12203a"
BORDER = "#223554"
BUTTON_NEUTRAL = "#28547c"
BUTTON_NEUTRAL_HOVER = "#3675ab"
BUTTON_PRIMARY = "#0a86c7"
BUTTON_PRIMARY_HOVER = "#15b2ef"
BUTTON_SUCCESS = "#0eab81"
BUTTON_SUCCESS_HOVER = "#12d49f"
BUTTON_DANGER = "#c94761"
BUTTON_DANGER_HOVER = "#ee6880"
INPUT_BG = "#ffffff"
INPUT_FG = "#10233d"
READONLY_BG = "#203653"
READONLY_FG = "#dce9fa"
INPUT_BORDER = "#8ab8d7"
INPUT_HOVER_BORDER = "#20bafa"
TRACK_BG = "#1c3652"


def _hover_color(widget, color, fraction=0.23):
    """Lighten a Tk color slightly; preserve all existing button commands."""
    try:
        rgb = widget.winfo_rgb(color)
    except tk.TclError:
        return BUTTON_NEUTRAL_HOVER
    c = [int(v / 257 + (255 - v / 257) * fraction) for v in rgb]
    return "#%02x%02x%02x" % tuple(min(255, x) for x in c)


def emphasize_standard_button(button):
    """Hover/focus feedback for ordinary Tk buttons, including animated popup."""
    if not isinstance(button, tk.Button) or getattr(button, '_interactive_styled', False):
        return
    button._interactive_styled = True
    normal_bg = button.cget('background')
    hover_bg = _hover_color(button, normal_bg)
    normal_border = button.master.cget('background')
    button.configure(
        relief='flat', bd=1, highlightthickness=2,
        highlightbackground=normal_border, highlightcolor=CYAN,
        cursor='hand2', activebackground=hover_bg,
        activeforeground='white', takefocus=1,
    )

    def set_visual(active):
        try:
            if button.cget('state') == 'disabled':
                button.configure(bg=normal_bg, highlightbackground=normal_border, cursor='arrow')
            else:
                button.configure(
                    bg=hover_bg if active else normal_bg,
                    highlightbackground=CYAN if active else normal_border,
                    cursor='hand2',
                )
        except tk.TclError:
            return

    button.bind('<Enter>', lambda _e: set_visual(True), add='+')
    button.bind('<Leave>', lambda _e: set_visual(False), add='+')
    button.bind('<FocusIn>', lambda _e: set_visual(True), add='+')
    button.bind('<FocusOut>', lambda _e: set_visual(False), add='+')


def emphasize_interactive_descendants(parent):
    """Give nested explorer/popup buttons a clear visual affordance."""
    for child in parent.winfo_children():
        if isinstance(child, tk.Button):
            emphasize_standard_button(child)
        elif isinstance(child, tk.Checkbutton):
            child.configure(cursor='hand2', takefocus=1)
        elif isinstance(child, ttk.Treeview):
            child.configure(cursor='hand2', takefocus=1)
        emphasize_interactive_descendants(child)


def validate_pcm_wav(file_path):
    """Check that a received file is a complete, supported 16-bit PCM WAV.

    This validates the AUDIO CONTAINER only. It never extracts a secret message.
    """
    with wave.open(str(file_path), "rb") as wav_file:
        channels = wav_file.getnchannels()
        width = wav_file.getsampwidth()
        frames = wav_file.getnframes()
        rate = wav_file.getframerate()
        if wav_file.getcomptype() != "NONE" or width != 2:
            raise ValueError("Receiver supports uncompressed 16-bit PCM WAV only.")
        if channels < 1 or frames < 1 or rate < 1:
            raise ValueError("Received WAV contains invalid audio properties.")
        data = wav_file.readframes(frames)
        if len(data) != frames * channels * width:
            raise ValueError("Received WAV audio frames are incomplete.")



def get_pcm_sample_count(path):
    """One 16-bit PCM sample stores exactly one payload bit."""
    with wave.open(str(path), "rb") as wav:
        if wav.getcomptype() != "NONE" or wav.getsampwidth() != 2:
            raise ValueError("LSB explorer requires uncompressed 16-bit PCM WAV.")
        return wav.getnframes() * wav.getnchannels()


def read_pcm_sample_window(path, start_sample, sample_count):
    """Read a few interleaved PCM samples without loading a long song into RAM."""
    if start_sample < 0 or sample_count < 0:
        raise ValueError("Invalid audio sample offset.")
    with wave.open(str(path), "rb") as wav:
        if wav.getcomptype() != "NONE" or wav.getsampwidth() != 2:
            raise ValueError("LSB explorer requires uncompressed 16-bit PCM WAV.")
        channels = wav.getnchannels()
        available = wav.getnframes() * channels
        if start_sample >= available:
            return np.array([], dtype="<i2")
        frame_index, skip = divmod(start_sample, channels)
        count = min(sample_count, available - start_sample)
        wav.setpos(frame_index)
        needed_frames = (skip + count + channels - 1) // channels
        data = wav.readframes(needed_frames)
        arr = np.frombuffer(data, dtype="<i2")
        return arr[skip:skip + count].copy()


def compare_pcm_audio(reference_path, stego_path):
    """True sample-level MSE / SNR / PSNR for the SAME PCM WAV.

    The reference MUST be the corresponding original cover; unrelated
    recordings do not produce meaningful steganography distortion metrics.
    This function performs no hidden-message extraction.
    """
    energy = 0
    error_energy = 0
    changed = 0
    maximum_difference = 0
    total_samples = 0
    chunk_frames = 65536
    with wave.open(str(reference_path), "rb") as original, \
            wave.open(str(stego_path), "rb") as stego:
        attributes = lambda w: (w.getnchannels(), w.getsampwidth(),
                                w.getframerate(), w.getnframes(), w.getcomptype())
        if attributes(original) != attributes(stego):
            raise ValueError("Reference WAV and stego WAV must have identical PCM properties.")
        if original.getsampwidth() != 2 or original.getcomptype() != "NONE":
            raise ValueError("Audio quality comparison supports 16-bit PCM WAV only.")
        while True:
            old_bytes = original.readframes(chunk_frames)
            new_bytes = stego.readframes(chunk_frames)
            if not old_bytes and not new_bytes:
                break
            if len(old_bytes) != len(new_bytes):
                raise ValueError("Original and stego WAV lengths do not match.")
            old = np.frombuffer(old_bytes, dtype="<i2").astype(np.int64)
            new = np.frombuffer(new_bytes, dtype="<i2").astype(np.int64)
            diff = old - new
            energy += int(np.sum(old * old))
            error_energy += int(np.sum(diff * diff))
            changed += int(np.count_nonzero(diff))
            if diff.size:
                maximum_difference = max(maximum_difference, int(np.max(np.abs(diff))))
            total_samples += old.size
    if total_samples == 0:
        raise ValueError("No samples in the selected WAV files.")
    if maximum_difference > 1:
        raise ValueError(
            "Reference does not match this 1-bit LSB stego-audio: sample difference exceeds 1."
        )
    mse = error_energy / total_samples
    signal = energy / total_samples
    snr = float("inf") if mse == 0 else (10 * math.log10(signal / mse) if signal else float("-inf"))
    psnr = float("inf") if mse == 0 else 10 * math.log10((32768.0 ** 2) / mse)
    return {
        "mse": mse, "snr_db": snr, "psnr_db": psnr,
        "changed": changed, "total": total_samples,
        "max_difference": maximum_difference,
    }


def format_cpu_estimate(value):
    """Only show single-run CPU percentages when the window is long enough."""
    return f"{value:.1f}% of 1 core" if value is not None else "see 500-run benchmark"


def character_bit_offsets(message):
    """Sample offsets for each Unicode code point in a UTF-8 LSB payload.

    Offset 96 follows the 12-byte ASG1/length/CRC32 header. Every UTF-8
    *byte* occupies eight samples; a non-ASCII character can occupy 2-4 bytes.
    Returns N+1 offsets, so item i uses [offsets[i], offsets[i+1]).
    """
    offsets = [96]
    for character in message:
        offsets.append(offsets[-1] + 8 * len(character.encode("utf-8")))
    return offsets


def friendly_character(character):
    """Readable labels for whitespace without changing its stored bytes."""
    return {" ": "[space]", "\n": "[newline]", "\r": "[CR]",
            "\t": "[tab]"}.get(character, character)



def _round_path(x0, y0, x1, y1, radius, steps=7):
    """List of points for a true rounded rectangle (Canvas polygon)."""
    radius = max(0.0, min(float(radius), (x1-x0)/2.0, (y1-y0)/2.0))
    points = []
    for cx, cy, a0 in ((x1-radius, y0+radius, -90),
                       (x1-radius, y1-radius, 0),
                       (x0+radius, y1-radius, 90),
                       (x0+radius, y0+radius, 180)):
        for i in range(steps+1):
            a = math.radians(a0 + i*90.0/steps)
            points.extend((cx+radius*math.cos(a), cy+radius*math.sin(a)))
    return points


class RoundedCard(tk.Frame):
    """A Tkinter Frame with masked rounded corners and a quiet outline."""
    def __init__(self, parent, *, color=CARD_BG, padx=17, pady=15, radius=14):
        super().__init__(parent, bg=color, padx=padx, pady=pady,
                         highlightthickness=1, highlightbackground=BORDER)
        self._corner_radius = radius
        self._corner_backdrop = parent.cget("bg")
        self._corner_color = color
        self._corners = []
        for i in range(4):
            c = tk.Canvas(self, bg=self._corner_backdrop, highlightthickness=0,
                          bd=0, width=radius, height=radius)
            c.place(relx=(1 if i % 2 else 0), rely=(1 if i // 2 else 0),
                    anchor=("nw", "ne", "sw", "se")[i])
            self._corners.append(c)
            # Mask outside the corner; the section contents retain their real widgets.
            corner_points = []
            r = radius
            arc = [(r-r*math.sin(t*math.pi/2/10),
                    r-r*math.cos(t*math.pi/2/10)) for t in range(11)]
            pts = [(r,0), (r,r), (0,r)] + arc[::-1]
            for x,y in pts:
                if i % 2: x = r-x
                if i//2: y = r-y
                corner_points.extend((x,y))
            c.create_polygon(corner_points, fill=color, outline="")


class RoundedButton(tk.Canvas):
    """Accessible-by-mouse/keyboard button with rounded corners, state support."""
    def __init__(self, parent, text, command, *, variant="secondary",
                 font=("Segoe UI", 10, "bold"), padx=13, pady=8,
                 state="normal", **kwargs):
        self._variant = variant
        self._palette = {
            "primary": (BUTTON_PRIMARY, BUTTON_PRIMARY_HOVER),
            "secondary": (BUTTON_NEUTRAL, BUTTON_NEUTRAL_HOVER),
            "success": (BUTTON_SUCCESS, BUTTON_SUCCESS_HOVER),
            "danger": (BUTTON_DANGER, BUTTON_DANGER_HOVER),
        }[variant]
        self._caption = text
        self._command = command
        self._font = tkfont.Font(font=font)
        self._disabled = state == "disabled"
        self._hovered = False
        self._vertical = pady
        self._width = self._font.measure(text) + 2*padx + 16
        self._height = max(34, self._font.metrics("linespace") + 2*pady + 5)
        self._focused = False
        super().__init__(parent, bg=parent.cget("bg"), width=self._width,
                         height=self._height, highlightthickness=0, bd=0,
                         relief="flat", takefocus=1, cursor="hand2")
        self.bind("<Configure>", self._render)
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<Button-1>", self._invoke)
        self.bind("<Return>", self._invoke)
        self.bind("<space>", self._invoke)
        self.bind("<FocusIn>", self._on_focus)
        self.bind("<FocusOut>", self._on_blur)
        self.after_idle(self._render)

    def cget(self, key):
        if key == "state":
            return "disabled" if self._disabled else "normal"
        return super().cget(key)

    def _on_focus(self, _event):
        self._focused = True
        self._render()

    def _on_blur(self, _event):
        self._focused = False
        self._render()

    def _on_enter(self, _event):
        self._hovered = True
        self._render()

    def _on_leave(self, _event):
        self._hovered = False
        self._render()

    def _invoke(self, _event):
        if not self._disabled and self._command:
            self._command()

    def configure(self, cnf=None, **kw):
        data = dict(cnf or {})
        data.update(kw)
        if "state" in data:
            self._disabled = data.pop("state") == "disabled"
            self._render()
        if "text" in data:
            self._caption = data.pop("text")
            self._render()
        if data:
            return super().configure(**data)

    config = configure

    def _render(self, _event=None):
        if not self.winfo_exists():
            return
        self.delete("all")
        width, height = max(self.winfo_width(), self._width), max(self.winfo_height(), self._height)
        active = (self._hovered or self._focused) and not self._disabled
        color = ("#26334a" if self._disabled else
                 self._palette[1] if active else self._palette[0])
        outlines = {
            "primary": ("#409bc4", "#a6f1ff"),
            "secondary": ("#477cac", "#91e5ff"),
            "success": ("#339777", "#9dffe1"),
            "danger": ("#965c70", "#ffc1d1"),
        }
        idle_border, glow = outlines[self._variant]
        border = "#34435a" if self._disabled else glow if active else idle_border
        # A narrow luminous outline at rest becomes a clear neon focus ring
        # on hover/keyboard focus, without covering the white button text.
        self.create_polygon(_round_path(1, 1, width-1, height-1, 11),
                            fill=border, outline="")
        inset = 4 if active else 3
        self.create_polygon(_round_path(inset, inset, width-inset, height-inset, 9),
                            fill=color, outline="")
        if active:
            self.create_polygon(_round_path(2, 2, width-2, height-2, 10),
                                fill="", outline=glow, width=2)
        self.create_text(width/2, height/2, text=self._caption,
                         font=self._font, fill="#8294ad" if self._disabled else "#ffffff",
                         anchor="center")
        self.configure_cursor()

    def configure_cursor(self):
        # Use the base configure method to avoid re-entering _render().
        super().configure(cursor="arrow" if self._disabled else "hand2")


class AudioHeader(tk.Canvas):
    """Decorative but restrained audio waveform behind the real app title."""
    def __init__(self, parent):
        super().__init__(parent, bg=BG, height=102, bd=0, highlightthickness=0)
        self.bind("<Configure>", self._draw)

    def _draw(self, event=None):
        self.delete("all")
        width = max(self.winfo_width(), 780)
        height = max(self.winfo_height(), 102)
        # Darkened blue strip distinguishes the header from the working pages.
        self.create_rectangle(0, 0, width, height, fill="#0b1c31", outline="")
        for row in range(0, height, 2):
            col = "#0c2038" if row < 24 else "#0b1c31"
            self.create_line(0, row, width, row, fill=col)
        for edge in ("left", "right"):
            for step in range(1, 65):
                x = (34+step*4 if edge == "left" else width-34-step*4)
                if x < 0 or x > width:
                    continue
                decay = (1-step/72)
                amp = (3+16*abs(math.sin(step*.31))**3)*decay
                self.create_line(x, height/2-amp, x, height/2+amp,
                                 fill="#153854", width=2)
        tx = width/2
        for i, h in enumerate((12, 27, 42, 26, 12)):
            x = tx - 310 + i*11
            self.create_line(x, height/2-h/2, x, height/2+h/2,
                             fill=CYAN, width=5, capstyle="round")
        title_size = 20 if width >= 980 else 17
        self.create_text(tx+20, 35, text="AUDIO STEGANOGRAPHY SYSTEM",
                         font=("Segoe UI", title_size, "bold"), fill=CYAN)
        self.create_text(tx+20, 70,
                         text="LSB Covert Communication over TCP/IP   |   Manual Message Extraction",
                         font=("Segoe UI", 10), fill="#a5c0df")

class ScrollablePage(tk.Frame):
    """Notebook page with full-height vertical scrolling, including on laptops.

    A real Canvas viewport is used instead of clipping children inside a Frame.
    The contents keep their natural height, so the evaluation values at the
    bottom are reachable by the right scrollbar or a mouse-wheel/trackpad.
    """

    def __init__(self, parent, *, padx=14, pady=12):
        super().__init__(parent, bg=BG)
        self.canvas = tk.Canvas(
            self, bg=BG, highlightthickness=0, borderwidth=0,
            yscrollincrement=24,
        )
        self.scrollbar = ttk.Scrollbar(
            self, orient="vertical", command=self.canvas.yview
        )
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.content = tk.Frame(self.canvas, bg=BG, padx=padx, pady=pady)
        self.canvas_window = self.canvas.create_window(
            (0, 0), window=self.content, anchor="nw"
        )
        self.content.bind("<Configure>", self._update_scroll_region)
        self.canvas.bind("<Configure>", self._fit_content_to_viewport)

    def _update_scroll_region(self, _event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _fit_content_to_viewport(self, event):
        self.canvas.itemconfigure(self.canvas_window, width=event.width)

    def show_widget(self, widget, margin=16):
        """Bring a nested control into view without hiding the final rows."""
        self.update_idletasks()
        bbox = self.canvas.bbox("all")
        if not bbox or not bbox[3]:
            return
        top = widget.winfo_rooty() - self.content.winfo_rooty()
        max_offset = max(0, bbox[3] - self.canvas.winfo_height())
        desired = min(max_offset, max(0, top - margin))
        self.canvas.yview_moveto(desired / bbox[3])


class LSBEmbeddingAnimation(tk.Toplevel):
    """Interactive replay of REAL cover/stego changes, before TCP transmission.

    The tested embed_message() creates the WAV *before* this window appears.
    Inspecting that WAV keeps the demonstration 1:1 with the actual result
    without rewriting or slowing down the algorithm. Sending starts only after
    completion/Skip. Closing the popup CANCELS transmission but keeps the WAV.
    """

    def __init__(self, parent, audio, stego, message, *, on_send, on_cancel):
        super().__init__(parent)
        self.configure(bg=BG)
        self.title("Live LSB Embedding Visualizer | Real WAV Samples")
        self.cover_path = Path(audio)
        self.stego_path = Path(stego)
        self.message = message
        self.payload = message.encode("utf-8")
        self.total_bits = len(self.payload) * 8
        self.offsets = character_bit_offsets(message)
        self.current = -1
        self.changed_count = 0
        self.auto_job = None
        self.playing = False
        self.finished = False
        self.on_send = on_send
        self.on_cancel = on_cancel
        self.speed_ms = tk.IntVar(value=240)
        self.detail_var = tk.StringVar(value="Preparing the first message bit...")
        self.counter_var = tk.StringVar(value=f"0 / {self.total_bits:,} message bits")
        self.character_var = tk.StringVar(value="--")
        self.byte_var = tk.StringVar(value="--")
        self.sample_var = tk.StringVar(value="--")
        self.before_number_var = tk.StringVar(value="--")
        self.after_number_var = tk.StringVar(value="--")
        self.target_var = tk.StringVar(value="--")
        self.change_var = tk.StringVar(value="--")
        self.completed_var = tk.StringVar(value="0 changed so far")
        self.progress_var = tk.DoubleVar(value=0.0)
        self.speed_label_var = tk.StringVar(value="240 ms / bit")
        self.bit_labels = []

        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        width = min(1010, max(625, sw - 95))
        height = min(690, max(465, sh - 130))
        self.geometry(f"{width}x{height}+{max(0,(sw-width)//2)}+{max(0,(sh-height)//3)}")
        self.minsize(min(650,width), min(475,height))
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self._build_widgets()
        self.after(10, self._next_bit)
        self.after(80, self._take_focus)

    def _take_focus(self):
        if not self.finished and self.winfo_exists():
            self.grab_set()
            self.focus_set()

    def _build_widgets(self):
        tk.Label(
            self, text="LIVE LSB EMBEDDING — BIT BY BIT", bg=BG, fg=CYAN,
            font=("Segoe UI", 16, "bold")
        ).pack(anchor="w", padx=19, pady=(14, 0))
        tk.Label(
            self,
            text=("Embedding is complete. This is an exact replay of the REAL cover/stego "
                  "sample changes. TCP sending waits for Finish or Skip."),
            bg=BG, fg=MUTED, font=("Segoe UI", 9),
            anchor="w", justify="left", wraplength=930
        ).pack(fill="x", padx=20, pady=(4, 8))

        page = ScrollablePage(self, padx=17, pady=10)
        page.pack(fill="both", expand=True, padx=12)
        content = page.content
        self.page = page
        stats = tk.Frame(content, bg=CARD_BG, padx=12, pady=10)
        stats.pack(fill="x", pady=(0, 10))
        self._pair(stats, "CHARACTER", self.character_var, 0, 0)
        self._pair(stats, "UTF-8 BYTE / BITS", self.byte_var, 0, 1)
        self._pair(stats, "AUDIO SAMPLE INDEX", self.sample_var, 1, 0)
        self._pair(stats, "TARGET SECRET BIT", self.target_var, 1, 1)

        tk.Label(
            content, text="Selected character's current byte (8 bits)",
            bg=BG, fg=FG, font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(0, 4))
        strip = tk.Frame(content, bg=BG)
        strip.pack(fill="x", pady=(0, 9))
        for i in range(8):
            item = tk.Label(
                strip, text="-", font=("Consolas", 16, "bold"),
                bg=BUTTON_NEUTRAL, fg=FG, padx=11, pady=7, relief="flat"
            )
            item.pack(side="left", padx=(0, 5))
            self.bit_labels.append(item)

        comparisons = tk.Frame(content, bg=BG)
        comparisons.pack(fill="x", pady=(0, 8))
        comparisons.grid_columnconfigure(0, weight=1, uniform="binary")
        comparisons.grid_columnconfigure(1, weight=1, uniform="binary")
        left = tk.Frame(comparisons, bg=CARD_BG_SOFT, padx=12, pady=10)
        right = tk.Frame(comparisons, bg=CARD_BG_ALT, padx=12, pady=10)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        self._binary_panel(left, "BEFORE: ORIGINAL COVER SAMPLE", self.before_number_var,
                           "before")
        self._binary_panel(right, "AFTER: ACTUAL STEGO SAMPLE", self.after_number_var,
                           "after")

        self.change_label = tk.Label(
            content, textvariable=self.change_var, bg=CARD_BG_SOFT, fg=GREEN,
            font=("Segoe UI", 11, "bold"), padx=13, pady=10,
            anchor="w", justify="left"
        )
        self.change_label.pack(fill="x", pady=(0, 9))
        tk.Label(
            content, textvariable=self.detail_var, bg=BG, fg=FG,
            font=("Segoe UI", 10), wraplength=870, justify="left", anchor="w"
        ).pack(fill="x", pady=(0, 7))

        tk.Label(
            content, text="Blue last bit = changed LSB   |   Green = already matched   |   "
                          "Sample values are signed 16-bit PCM",
            bg=BG, fg=MUTED, font=("Segoe UI", 9), anchor="w"
        ).pack(fill="x")

        controls = tk.Frame(self, bg=CARD_BG, padx=13, pady=11)
        controls.pack(fill="x", padx=12, pady=(4, 12))
        progress_row = tk.Frame(controls, bg=CARD_BG)
        progress_row.pack(fill="x", pady=(0, 9))
        ttk.Progressbar(
            progress_row, variable=self.progress_var, maximum=100,
            mode="determinate"
        ).pack(side="left", fill="x", expand=True, padx=(0, 12))
        tk.Label(
            progress_row, textvariable=self.counter_var, bg=CARD_BG, fg=FG,
            font=("Segoe UI", 9, "bold")
        ).pack(side="right")
        button_row = tk.Frame(controls, bg=CARD_BG)
        button_row.pack(fill="x")
        button_style = dict(font=("Segoe UI", 9, "bold"), fg="white", padx=10, pady=7)
        self.next_button = tk.Button(
            button_row, text="NEXT BIT >", bg=BUTTON_NEUTRAL, command=self._step_once,
            **button_style
        )
        self.next_button.pack(side="left", padx=(0, 5))
        self.auto_button = tk.Button(
            button_row, text="AUTO PLAY", bg=BLUE, command=self._start_auto,
            **button_style
        )
        self.auto_button.pack(side="left", padx=(0, 5))
        self.pause_button = tk.Button(
            button_row, text="PAUSE", bg=BUTTON_NEUTRAL_HOVER, command=self._pause,
            state="disabled", **button_style
        )
        self.pause_button.pack(side="left", padx=(0, 5))
        tk.Button(
            button_row, text="SKIP ANIMATION / SEND NOW", bg=GREEN,
            command=self._finish, **button_style
        ).pack(side="right")
        bottom = tk.Frame(controls, bg=CARD_BG)
        bottom.pack(fill="x", pady=(8, 0))
        tk.Label(
            bottom, textvariable=self.speed_label_var, bg=CARD_BG, fg=MUTED,
            font=("Segoe UI", 9)
        ).pack(side="left", padx=(0, 9))
        ttk.Scale(
            bottom, from_=80, to=900, value=240, length=205,
            command=self._change_speed
        ).pack(side="left", padx=(0, 15))
        tk.Label(
            bottom, textvariable=self.completed_var, bg=CARD_BG, fg=FG,
            font=("Segoe UI", 9)
        ).pack(side="left")
        tk.Button(
            bottom, text="CANCEL SEND (X)", bg="#74242c", fg="white",
            font=("Segoe UI", 9), command=self._cancel
        ).pack(side="right")
        emphasize_interactive_descendants(self)

    @staticmethod
    def _pair(frame, title, variable, row, col):
        group = tk.Frame(frame, bg=CARD_BG)
        group.grid(row=row, column=col, padx=5, pady=4, sticky="ew")
        frame.grid_columnconfigure(col, weight=1)
        tk.Label(group, text=title, bg=CARD_BG, fg=MUTED,
                 font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        tk.Label(group, textvariable=variable, bg=CARD_BG, fg=FG,
                 font=("Consolas", 10, "bold"), anchor="w",
                 wraplength=430, justify="left").pack(fill="x")

    def _binary_panel(self, frame, title, number_var, kind):
        tk.Label(
            frame, text=title, bg=frame["bg"], fg=CYAN if kind == "after" else MUTED,
            font=("Segoe UI", 9, "bold"), anchor="w"
        ).pack(fill="x")
        tk.Label(
            frame, textvariable=number_var, bg=frame["bg"], fg=FG,
            font=("Segoe UI", 17, "bold"), anchor="w"
        ).pack(fill="x", pady=(2, 5))
        bits = tk.Frame(frame, bg=frame["bg"])
        bits.pack(anchor="w")
        tk.Label(
            bits, text="000000000000000", bg=frame["bg"], fg=FG,
            font=("Consolas", 13, "bold")
        ).pack(side="left")
        last = tk.Label(
            bits, text="0", bg=BUTTON_NEUTRAL, fg="white",
            font=("Consolas", 13, "bold"), padx=3
        )
        last.pack(side="left")
        if kind == "before":
            self.before_binary_head = bits.winfo_children()[0]
            self.before_binary_tail = last
        else:
            self.after_binary_head = bits.winfo_children()[0]
            self.after_binary_tail = last

    def _change_speed(self, value):
        self.speed_ms.set(int(float(value)))
        self.speed_label_var.set(f"{self.speed_ms.get()} ms / bit")

    def _show_bit(self, bit_index):
        """Read the real embedding result from BOTH actual WAV files."""
        audio_index = 96 + bit_index
        cover = read_pcm_sample_window(self.cover_path, audio_index, 1)
        stego = read_pcm_sample_window(self.stego_path, audio_index, 1)
        if cover.size != 1 or stego.size != 1:
            raise ValueError("The selected audio does not contain the expected message bits.")
        old, new = int(cover[0]), int(stego[0])
        bit = (self.payload[bit_index // 8] >> (7 - (bit_index % 8))) & 1
        expected_new = (old & ~1) | bit
        if new != expected_new:
            raise ValueError(
                f"Stego sample #{audio_index} differs from the expected LSB result. "
                "Transmission cancelled for safety."
            )
        char_i = bisect.bisect_right(self.offsets, audio_index) - 1
        character = self.message[char_i]
        char_bytes = character.encode("utf-8")
        within_char = audio_index - self.offsets[char_i]
        byte_in_char = within_char // 8
        bit_in_byte = within_char % 8
        current_byte = char_bytes[byte_in_char]
        self.character_var.set(
            f"{friendly_character(character)}  (character {char_i+1}/{len(self.message)})"
        )
        self.byte_var.set(
            f"0x{current_byte:02X}  =  {current_byte:08b}  "
            f"(byte {byte_in_char+1}/{len(char_bytes)})"
        )
        self.sample_var.set(str(audio_index))
        self.target_var.set(f"{bit}  (bit {bit_in_byte+1} of 8)")
        self.before_number_var.set(str(old))
        self.after_number_var.set(str(new))
        old_bin, new_bin = f"{old & 65535:016b}", f"{new & 65535:016b}"
        self.before_binary_head.configure(text=old_bin[:15])
        self.before_binary_tail.configure(text=old_bin[-1], bg=BUTTON_NEUTRAL_HOVER)
        self.after_binary_head.configure(text=new_bin[:15])
        modified = old != new
        self.after_binary_tail.configure(
            text=new_bin[-1], bg=BLUE if modified else GREEN
        )
        for i, label in enumerate(self.bit_labels):
            label.configure(
                text=str((current_byte >> (7-i)) & 1),
                bg=BLUE if i == bit_in_byte else BUTTON_NEUTRAL,
                fg="white"
            )
        self.change_var.set(
            (f"CHANGED: sample {old} → {new}; only the least significant bit changed."
             if modified else
             f"UNCHANGED: sample {old} already had the correct least significant bit.")
        )
        self.change_label.configure(fg=CYAN if modified else "#4ade80")
        self.detail_var.set(
            f"Character #{char_i + 1} '{friendly_character(character)}' → "
            f"UTF-8 byte 0x{current_byte:02X} → bit {bit_in_byte + 1} = {bit} → "
            f"audio sample #{audio_index}. "
            f"The stored stego LSB is {new & 1}, matching the secret bit."
        )
        self.changed_count += int(modified)
        self.completed_var.set(
            f"{self.changed_count:,} modified of {bit_index + 1:,} examined"
        )
        self.progress_var.set((bit_index + 1) * 100 / self.total_bits)
        self.counter_var.set(f"{bit_index + 1:,} / {self.total_bits:,} message bits")
        self.current = bit_index

    def _next_bit(self):
        if self.finished:
            return
        new_index = self.current + 1
        if new_index >= self.total_bits:
            self._finish()
            return
        try:
            self._show_bit(new_index)
        except Exception as error:
            self._pause()
            self._cancel()
            messagebox.showerror("LSB animation error", str(error), parent=self.master)

    def _step_once(self):
        self._pause()
        self._next_bit()

    def _start_auto(self):
        if self.finished or self.playing:
            return
        self.playing = True
        self.pause_button.configure(state="normal")
        self.auto_button.configure(state="disabled")
        self._queue_next()

    def _queue_next(self):
        if self.playing and not self.finished:
            self.auto_job = self.after(self.speed_ms.get(), self._auto_tick)

    def _auto_tick(self):
        self.auto_job = None
        if self.playing and not self.finished:
            self._next_bit()
            self._queue_next()

    def _pause(self):
        self.playing = False
        if self.auto_job is not None:
            try:
                self.after_cancel(self.auto_job)
            except tk.TclError:
                pass
            self.auto_job = None
        if not self.finished:
            self.pause_button.configure(state="disabled")
            self.auto_button.configure(state="normal")

    def _dismiss(self):
        self._pause()
        self.finished = True
        try:
            self.grab_release()
        except tk.TclError:
            pass
        self.destroy()

    def _finish(self):
        if self.finished:
            return
        self._dismiss()
        self.on_send()

    def _cancel(self):
        if self.finished:
            return
        self._dismiss()
        self.on_cancel()


class AudioSteganographyApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Audio Steganography System | Modern Workspace v5.6")
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        # Leave space for Windows taskbar/title bar and avoid an offscreen UI.
        window_width = min(1520, max(780, screen_width - 75))
        window_height = min(880, max(490, screen_height - 100))
        window_x = max(0, (screen_width - window_width) // 2)
        window_y = max(0, (screen_height - window_height) // 4)
        self.root.geometry(
            f"{window_width}x{window_height}+{window_x}+{window_y}"
        )
        self.root.minsize(min(820, window_width), min(520, window_height))
        self.initial_window_width = window_width
        self.root.configure(bg=BG)

        self.events = queue.Queue()
        self.stop_event = threading.Event()
        self.receiver_thread = None
        # Set ONLY after our own receiver has successfully bound/listened.
        # This prevents an older program on TCP 5000 falsely receiving our WAV.
        self.listener_ready = threading.Event()
        self.active_listener_host = None
        self.closing = False
        self.latest_received_path = None
        self.session_receive_count = 0
        self.extraction_token = 0

        # One shared WAV playback engine. Starting another preview stops the
        # previous audio; playing a received file NEVER extracts secret text.
        self.preview_side = None
        self.preview_path = None
        self.preview_started_at = 0.0
        self.preview_duration = 0.0
        self.preview_after_id = None
        self.sender_preview_status = tk.StringVar(value="Audio preview ready")
        self.receiver_preview_status = tk.StringVar(value="Audio preview ready")

        self.audio_var = tk.StringVar(value=str(AUDIO_DIR / "cover.wav"))
        self.sender_ip_var = tk.StringVar(value="127.0.0.1")
        self.receiver_ip_var = tk.StringVar(value="127.0.0.1")
        self.sender_status = tk.StringVar(value="Ready to send")
        self.receiver_status = tk.StringVar(value="Receiver stopped")
        self.last_received_var = tk.StringVar(value="No saved WAV found")
        self.receive_count_var = tk.StringVar(value="Received in this session: 0")
        self.selected_stego_var = tk.StringVar(value="")
        self.extraction_status = tk.StringVar(value="Select a stego WAV to extract")

        # Live values are measured in the real sender/receiver process.
        # No accuracy percentage is inferred from CRC32 alone.
        self.metrics = {
            "size": tk.StringVar(value="--"),
            "receive_ms": tk.StringVar(value="--"),
            "throughput": tk.StringVar(value="--"),
            "sha": tk.StringVar(value="Not received"),
            "extract_ms": tk.StringVar(value="--"),
            "payload": tk.StringVar(value="--"),
            "crc": tk.StringVar(value="Not extracted"),
            "accuracy": tk.StringVar(value="Reference not provided"),
            "rss": tk.StringVar(value="--"),
            "cpu": tk.StringVar(value="--"),
            "mse": tk.StringVar(value="--"),
            "snr": tk.StringVar(value="--"),
            "psnr": tk.StringVar(value="--"),
            "modified": tk.StringVar(value="--"),
        }
        self.sender_quick_metrics = tk.StringVar(value="Waiting for first embedding...")
        self.reference_cover_var = tk.StringVar(value="No reference cover selected")
        self.quality_status_var = tk.StringVar(value="Audio quality: not calculated")
        self.expected_text_var = tk.StringVar(value="")
        self.last_sender_cover = None
        self.last_sender_message = None
        self.animate_before_send = tk.BooleanVar(value=True)
        self.embedding_animation_window = None
        self.extracted_path = None
        self.extracted_message = None
        self.last_receive_stats = None
        self.quality_token = 0
        self.valid_quality_reference = None
        self.valid_quality_stego = None
        self.trace_origin = None
        self.trace_cover_path = None
        self.trace_stego_path = None
        self.trace_start = 0
        self.trace_window = 16
        # The character explorer uses the real UTF-8 bytes embedded in the
        # current stego WAV, not a theoretical/dummy example. Offsets refer to
        # interleaved 16-bit samples, starting immediately after the 96-bit
        # ASG1 header. The receiver is inspected ONLY after manual extraction.
        self.trace_message = ""
        self.trace_character_offsets = [96]
        self.trace_selected_character = None
        self.trace_selected_sample = None
        self.trace_character_page = 0
        self.trace_character_page_size = 16

        # Show previously saved audio after an application restart. This does
        # NOT run LSB extraction; the user still has to select and extract it.
        self._restore_latest_saved_wav()

        # WAV playback controls update on the Tkinter main thread only.
        self._build_interface()
        if self.latest_received_path is not None:
            self._append_log(
                self.receiver_log,
                f"Previous saved WAV found: {self.latest_received_path.name}"
            )
        self._append_log(
            self.receiver_log,
            "This version starts its own TCP listener automatically on launch."
        )
        self.root.after(100, self._process_events)
        self.root.after(200, self._auto_start_receiver)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _restore_latest_saved_wav(self):
        """Repopulate latest received path after closing/reopening the GUI."""
        try:
            matches = [
                item for item in RECEIVED_DIR.glob("received_*.wav")
                if item.is_file()
            ]
            if matches:
                newest = max(matches, key=lambda path: path.stat().st_mtime_ns)
                self.latest_received_path = newest
                self.last_received_var.set(str(newest))
        except OSError:
            # A non-existent/unavailable folder is okay before first receipt.
            pass

    def _auto_start_receiver(self):
        if not self.closing:
            self._start_receiver()

    @staticmethod
    def _label(parent, text, size=11, color=FG, bold=False):
        return tk.Label(
            parent, text=text, bg=parent.cget("bg"), fg=color,
            font=("Segoe UI", size, "bold" if bold else "normal"),
            anchor="w"
        )

    def _build_interface(self):
        AudioHeader(self.root).pack(fill="x", padx=12, pady=(0, 7))

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab", background=CARD_BG_SOFT, foreground="#dce8fa",
            font=("Segoe UI", 10, "bold"), padding=(20, 12), borderwidth=0
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#0a85c2"), ("active", "#24678e")],
            foreground=[("selected", "#ffffff"), ("active", "#ffffff")]
        )
        style.configure(
            "Modern.Horizontal.TProgressbar", troughcolor=TRACK_BG,
            background=CYAN, lightcolor=CYAN, darkcolor=CYAN,
            bordercolor=TRACK_BG, thickness=10
        )
        style.configure(
            "Treeview", background="#e5f0fb", fieldbackground="#e5f0fb",
            foreground="#102033", rowheight=29, borderwidth=0
        )
        style.configure(
            "Treeview.Heading", background="#d9e8f7", foreground="#102033",
            font=("Segoe UI", 9, "bold")
        )
        style.map(
            "Treeview",
            background=[("selected", "#1ca8dc")],
            foreground=[("selected", "#051628")],
        )
        style.map(
            "Treeview.Heading", background=[("active", "#b4e7ff")]
        )

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=15, pady=(0, 12))
        sender_page = ScrollablePage(self.notebook, padx=13, pady=11)
        receiver_page = ScrollablePage(self.notebook, padx=13, pady=11)
        explorer_page = ScrollablePage(self.notebook, padx=14, pady=14)
        self.notebook.add(sender_page, text="➤  SEND MESSAGE")
        self.notebook.add(receiver_page, text="↓  RECEIVE & EXTRACT + METRICS")
        self.notebook.add(explorer_page, text="⌕  LSB BIT EXPLORER")
        self.receiver_page = receiver_page
        self.explorer_tab = explorer_page
        self.scroll_pages = {
            str(sender_page): sender_page,
            str(receiver_page): receiver_page,
            str(explorer_page): explorer_page,
        }

        self._build_sender_tab(sender_page.content)
        self._build_receiver_tab(receiver_page.content)
        self._build_explorer_tab(explorer_page.content)
        emphasize_interactive_descendants(self.notebook)

        # Windows mouse wheel and trackpad two-finger scrolling. Embedded Text
        # and Treeview controls retain their own normal scrolling behavior.
        self.root.bind_all("<MouseWheel>", self._on_page_mouse_wheel, add="+")
        self.root.bind_all("<Button-4>", self._on_page_mouse_wheel, add="+")
        self.root.bind_all("<Button-5>", self._on_page_mouse_wheel, add="+")
        self.root.bind("<Configure>", self._on_root_resize, add="+")

    def _on_page_mouse_wheel(self, event):
        if isinstance(event.widget, (tk.Text, tk.Listbox, ttk.Treeview)):
            return  # Preserve scrolling within logs, message text and bit table.
        if not hasattr(self, "scroll_pages"):
            return
        page = self.scroll_pages.get(self.notebook.select())
        if page is None:
            return
        widget = event.widget
        while widget is not None and widget is not page:
            widget = getattr(widget, "master", None)
        if widget is not page:
            return
        if getattr(event, "num", None) == 4:
            direction = -1
        elif getattr(event, "num", None) == 5:
            direction = 1
        else:
            delta = getattr(event, "delta", 0)
            if not delta:
                return
            direction = -1 if delta > 0 else 1
        page.canvas.yview_scroll(direction * 3, "units")
        return "break"

    def _on_root_resize(self, event):
        if event.widget is self.root and hasattr(self, "receiver_columns"):
            self._set_receiver_layout(event.width >= 1150)

    def _set_receiver_layout(self, wide):
        if getattr(self, "receiver_wide_layout", None) is wide:
            return
        self.receiver_wide_layout = wide
        main_area = self.receiver_main_area
        metric_panel = self.receiver_metric_panel
        columns = self.receiver_columns
        main_area.grid_forget()
        metric_panel.grid_forget()
        columns.grid_columnconfigure(0, weight=1)
        columns.grid_columnconfigure(1, weight=0)
        if wide:
            main_area.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
            metric_panel.grid(row=0, column=1, sticky="nsew")
        else:
            # On a narrow window the sidebar moves below the receiver controls.
            main_area.grid(row=0, column=0, sticky="nsew")
            metric_panel.grid(row=1, column=0, sticky="ew", pady=(15, 0))

    def _jump_to_quality(self):
        self.notebook.select(self.receiver_page)
        self.receiver_page.show_widget(self.quality_results_anchor)

    @staticmethod
    def _clock(seconds):
        seconds = max(0, int(seconds))
        return f"{seconds // 60:02d}:{seconds % 60:02d}"

    def _card(self, parent, *, alt=False, soft=False, padx=16, pady=14):
        color = CARD_BG_SOFT if soft else (CARD_BG_ALT if alt else CARD_BG)
        return RoundedCard(parent, color=color, padx=padx, pady=pady, radius=13)

    def _step_heading(self, parent, number, title, subtitle):
        head = tk.Frame(parent, bg=parent.cget("bg"))
        head.pack(fill="x", pady=(0, 11))
        badge = tk.Canvas(head, bg=parent.cget("bg"), width=44, height=44,
                          highlightthickness=0, bd=0)
        badge.pack(side="left", padx=(0, 12))
        badge.create_oval(2, 2, 41, 41, fill="#066ba9", outline="#3dc4fb", width=2)
        badge.create_text(22, 22, text=str(number), font=("Segoe UI", 15, "bold"), fill="white")
        desc = tk.Frame(head, bg=parent.cget("bg"))
        desc.pack(side="left", fill="x", expand=True)
        self._label(desc, title, size=12, bold=True).pack(anchor="w")
        self._label(desc, subtitle, size=9, color=MUTED).pack(anchor="w", pady=(3, 0))
        return head

    def _entry_widget(self, parent, textvariable=None, font=("Segoe UI", 10), **kwargs):
        state = kwargs.get('state', 'normal')
        editable = state == 'normal'
        box = tk.Entry(
            parent, textvariable=textvariable, font=font,
            bg=INPUT_BG if editable else READONLY_BG,
            fg=INPUT_FG if editable else READONLY_FG,
            insertbackground=INPUT_FG,
            selectbackground='#148ccc', selectforeground='white',
            relief='flat', bd=6, highlightthickness=2,
            highlightbackground=INPUT_BORDER if editable else BORDER,
            highlightcolor=CYAN,
            disabledbackground=READONLY_BG, disabledforeground=READONLY_FG,
            readonlybackground=READONLY_BG, **kwargs
        )
        if editable:
            box.configure(cursor='xterm')
            box.bind(
                '<Enter>', lambda _e: box.configure(highlightbackground=INPUT_HOVER_BORDER),
                add='+'
            )
            box.bind(
                '<Leave>', lambda _e: box.configure(highlightbackground=INPUT_BORDER),
                add='+'
            )
        return box

    def _text_widget(self, parent, *, height=4, font=("Segoe UI", 10), **kwargs):
        editable = kwargs.get('state', 'normal') == 'normal'
        field = tk.Text(
            parent, height=height, font=font, wrap='word',
            bg=INPUT_BG if editable else READONLY_BG,
            fg=INPUT_FG if editable else READONLY_FG,
            insertbackground=INPUT_FG,
            relief='flat', bd=6, highlightthickness=2,
            highlightbackground=INPUT_BORDER if editable else BORDER,
            highlightcolor=CYAN,
            selectbackground='#148ccc', selectforeground='white',
            **kwargs
        )
        if editable:
            field.bind('<Enter>', lambda _e: field.configure(highlightbackground=INPUT_HOVER_BORDER), add='+')
            field.bind('<Leave>', lambda _e: field.configure(highlightbackground=INPUT_BORDER), add='+')
        return field

    def _log_widget(self, parent, *, height=6, font=("Consolas", 9), **kwargs):
        widget = scrolledtext.ScrolledText(
            parent, height=height, font=font, state="disabled",
            bg="#0a1728", fg="#c4ddf5", insertbackground=CYAN,
            relief="flat", bd=0, highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=CYAN,
            selectbackground="#225f88", selectforeground=FG,
            **kwargs
        )
        return widget

    def _button(self, parent, text, command, *, variant="secondary",
                font=("Segoe UI", 10, "bold"), padx=12, pady=8, **kwargs):
        return RoundedButton(parent, text, command, variant=variant,
                             font=font, padx=padx, pady=pady, **kwargs)

    def _build_preview_row(self, parent, side, buttons):
        """Show in-window WAV player controls and approximate progress."""
        container = tk.Frame(parent, bg=parent.cget("bg"))
        container.pack(fill="x", pady=(4, 12))

        left = tk.Frame(container, bg=container.cget("bg"))
        left.pack(side="left")
        right = tk.Frame(container, bg=container.cget("bg"))
        right.pack(side="left", fill="x", expand=True, padx=(12, 0))

        for caption, callback in buttons:
            self._button(
                left, caption, callback, variant="secondary",
                font=("Segoe UI", 9, "bold"), padx=10, pady=6
            ).pack(side="left", padx=(0, 8))

        self._button(
            left, "STOP", self._stop_preview, variant="danger",
            font=("Segoe UI", 9, "bold"), padx=10, pady=6
        ).pack(side="left", padx=(0, 10))

        status = (
            self.sender_preview_status if side == "sender"
            else self.receiver_preview_status
        )
        tk.Label(
            right, textvariable=status, bg=right.cget("bg"), fg=MUTED,
            font=("Segoe UI", 9), width=22, anchor="w"
        ).pack(side="left", padx=(0, 10))

        progress = ttk.Progressbar(
            right, orient="horizontal", mode="determinate", maximum=100,
            style="Modern.Horizontal.TProgressbar"
        )
        progress.pack(side="left", fill="x", expand=True)
        if side == "sender":
            self.sender_preview_progress = progress
        else:
            self.receiver_preview_progress = progress

    def _play_sender_cover(self):
        self._play_preview("sender", Path(self.audio_var.get().strip()))

    def _play_sender_stego(self):
        if not STEGO_FILE.is_file():
            messagebox.showinfo(
                "Stego audio not created yet",
                "Click EMBED AND SEND MESSAGE once to create gui_stego.wav."
            )
            return
        self._play_preview("sender", STEGO_FILE)

    def _play_receiver_audio(self):
        """Preview the selected WAV, or newest received WAV if none selected."""
        selected = self.selected_stego_var.get().strip()
        if selected:
            path = Path(selected)
        elif self.latest_received_path is not None:
            path = self.latest_received_path
        else:
            messagebox.showinfo(
                "No received WAV",
                "Receive a WAV or click Browse WAV to select one before playing."
            )
            return
        self._play_preview("receiver", path)

    def _play_preview(self, side, path):
        """Play 16-bit PCM WAV asynchronously through Windows speakers.

        WAV playback is independent of LSB extraction. Audio is never sent
        to the receiver and no hidden message is decoded by this method.
        """
        if winsound is None:
            messagebox.showerror(
                "Audio preview unavailable",
                "This version uses the built-in Windows WAV player."
            )
            return
        if not path.is_file() or path.suffix.lower() != ".wav":
            messagebox.showerror("Invalid WAV", "Select an existing .wav file.")
            return
        try:
            # Validate WAV before attempting to play. No LSB decoding occurs.
            with wave.open(str(path), "rb") as f:
                if f.getcomptype() != "NONE" or f.getsampwidth() != 2:
                    raise ValueError("Audio player supports 16-bit PCM WAV only.")
                if f.getframerate() <= 0 or f.getnframes() <= 0:
                    raise ValueError("Selected WAV contains no playable audio.")
                duration = f.getnframes() / f.getframerate()

            # One player for both tabs; always release previous audio first.
            self._stop_preview()
            winsound.PlaySound(
                str(path), winsound.SND_FILENAME | winsound.SND_ASYNC
            )
        except (OSError, RuntimeError, ValueError, wave.Error, EOFError) as error:
            messagebox.showerror("Unable to play WAV", str(error))
            return

        self.preview_side = side
        self.preview_path = path
        self.preview_duration = duration
        self.preview_started_at = time.monotonic()
        self._update_preview_progress()

    def _stop_preview(self, completed=False):
        """Stop playback immediately and release WAV file resources."""
        if self.preview_after_id is not None:
            try:
                self.root.after_cancel(self.preview_after_id)
            except tk.TclError:
                pass
            self.preview_after_id = None

        if winsound is not None:
            try:
                winsound.PlaySound(None, 0)
            except RuntimeError:
                pass

        if self.preview_side == "sender":
            status = self.sender_preview_status
            bar = self.sender_preview_progress
        elif self.preview_side == "receiver":
            status = self.receiver_preview_status
            bar = self.receiver_preview_progress
        else:
            return

        if completed:
            bar["value"] = 100
            status.set("Finished playing WAV")
        else:
            bar["value"] = 0
            status.set("Playback stopped")

        self.preview_side = None
        self.preview_path = None
        self.preview_duration = 0.0

    def _update_preview_progress(self):
        if self.closing or self.preview_side is None:
            return
        elapsed = max(0.0, time.monotonic() - self.preview_started_at)
        if elapsed >= self.preview_duration:
            self._stop_preview(completed=True)
            return

        remaining = max(0.0, self.preview_duration)
        status = (
            self.sender_preview_status if self.preview_side == "sender"
            else self.receiver_preview_status
        )
        bar = (
            self.sender_preview_progress if self.preview_side == "sender"
            else self.receiver_preview_progress
        )
        status.set(f"{self._clock(elapsed)} / {self._clock(remaining)}")
        bar["value"] = (elapsed / remaining) * 100 if remaining else 0
        self.preview_after_id = self.root.after(150, self._update_preview_progress)

    def _build_sender_tab(self, frame):
        self._label(
            frame, "TIP  •  White fields are editable  •  Buttons glow when you point at them",
            size=9, color=MUTED
        ).pack(anchor="w", pady=(0, 9))
        top_card = self._card(frame)
        top_card.pack(fill="x", pady=(0, 14))
        self._step_heading(top_card, 1, "Select Cover WAV Audio",
                           "Choose the original audio that will carry your secret text.")
        row = tk.Frame(top_card, bg=top_card.cget("bg"))
        row.pack(fill="x", pady=(0, 12))
        self._entry_widget(
            row, textvariable=self.audio_var, font=("Segoe UI", 10)
        ).pack(side="left", fill="x", expand=True, padx=(0, 8))
        self._button(row, "Browse", self._browse_audio, variant="secondary", font=("Segoe UI", 9, "bold"), padx=12, pady=7).pack(side="right")

        self._build_preview_row(
            top_card, "sender",
            [("PLAY COVER", self._play_sender_cover),
             ("PLAY STEGO", self._play_sender_stego)]
        )

        middle_card = self._card(frame, alt=True)
        middle_card.pack(fill="x", pady=(0, 14))
        self._step_heading(middle_card, 2, "Receiver IPv4 Address",
                           "Choose where to send the stego-audio over TCP/IP.")
        self._entry_widget(
            middle_card, textvariable=self.sender_ip_var, font=("Segoe UI", 11)
        ).pack(fill="x")
        self._label(
            middle_card, f"TCP Port: {PORT} | Use 127.0.0.1 for one-laptop testing",
            size=9, color=MUTED
        ).pack(anchor="w", pady=(4, 13))

        self._step_heading(middle_card, 3, "Secret Text Message",
                           "Type the message to conceal in the audio samples.")
        self.message_input = self._text_widget(
            middle_card, height=5, font=("Segoe UI", 11)
        )
        self.message_input.pack(fill="x", pady=(0, 10))

        action_card = self._card(frame, soft=True)
        action_card.pack(fill="both", expand=True)
        self.send_button = self._button(
            action_card, "EMBED AND SEND MESSAGE", self._start_sending,
            variant="primary", font=("Segoe UI", 11, "bold"), padx=14, pady=12
        )
        self.send_button.pack(fill="x")
        tk.Checkbutton(
            action_card,
            text="Show step-by-step LSB animation before TCP sending",
            variable=self.animate_before_send,
            bg=action_card.cget("bg"), fg=FG, activebackground=action_card.cget("bg"),
            activeforeground=FG, selectcolor=BUTTON_NEUTRAL, font=("Segoe UI", 10),
            anchor="w"
        ).pack(anchor="w", pady=(10, 0))

        buttons_row = tk.Frame(action_card, bg=action_card.cget("bg"))
        buttons_row.pack(fill="x", pady=(11, 2))
        self._button(
            buttons_row, "VIEW LSB BIT-BY-BIT EMBEDDING", self._inspect_sender_bits,
            variant="secondary", font=("Segoe UI", 10, "bold"), padx=12, pady=7
        ).pack(side="left")
        self._label(action_card, "Measured sender performance", size=9, color=MUTED).pack(anchor="w", pady=(8, 2))
        tk.Label(
            action_card, textvariable=self.sender_quick_metrics, bg=action_card.cget("bg"), fg=FG,
            font=("Segoe UI", 9), anchor="w", wraplength=900, justify="left"
        ).pack(fill="x", pady=(0, 4))

        self._label(action_card, "Sender status", size=10, color=MUTED).pack(anchor="w", pady=(12, 2))
        self.sender_status_label = self._label(action_card, "", size=11, color=GREEN, bold=True)
        self.sender_status_label.config(textvariable=self.sender_status)
        self.sender_status_label.pack(anchor="w")
        self._label(action_card, "Sender Activity Log", bold=True).pack(anchor="w", pady=(15, 5))
        self.sender_log = self._log_widget(action_card, height=8, font=("Consolas", 9))
        self.sender_log.pack(fill="both", expand=True)

    def _build_receiver_tab(self, frame):
        self._label(
            frame, "TIP  •  Type in white fields  •  Hover over buttons to highlight  •  Scroll down for more",
            size=9, color=MUTED
        ).pack(anchor="w", pady=(0, 7))
        columns = tk.Frame(frame, bg=BG)
        columns.pack(fill="both", expand=True)
        main_area = tk.Frame(columns, bg=BG)
        metric_panel = tk.Frame(columns, bg=BG, width=348)
        self.receiver_columns = columns
        self.receiver_main_area = main_area
        self.receiver_metric_panel = metric_panel
        self.receiver_wide_layout = None
        self._set_receiver_layout(self.initial_window_width >= 1150)

        module1 = self._card(main_area)
        module1.pack(fill="x", pady=(0, 14))
        self._step_heading(module1, 1, "Start TCP Receiver",
                           "Listen for incoming stego-audio and save the WAV without extracting it.")
        self._label(module1, "Receiver IPv4 Address", bold=True).pack(anchor="w", pady=(0, 5))
        self._entry_widget(module1, textvariable=self.receiver_ip_var, font=("Segoe UI", 11)).pack(fill="x")
        self._label(module1, f"TCP Port: {PORT}  |  For this laptop use 127.0.0.1", size=9, color=MUTED).pack(anchor="w", pady=(3, 8))

        controls = tk.Frame(module1, bg=module1.cget("bg"))
        controls.pack(fill="x", pady=(2, 5))
        self.start_button = self._button(controls, "START RECEIVER", self._start_receiver, variant="success", font=("Segoe UI", 11, "bold"), padx=12, pady=9)
        self.start_button.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.stop_button = self._button(controls, "STOP RECEIVER", self._stop_receiver, variant="danger", font=("Segoe UI", 11, "bold"), padx=12, pady=9, state="disabled")
        self.stop_button.pack(side="left", fill="x", expand=True)
        self.receiver_status_label = self._label(module1, "", size=10, color=MUTED, bold=True)
        self.receiver_status_label.config(textvariable=self.receiver_status)
        self.receiver_status_label.pack(anchor="w", pady=(6, 10))

        self._label(module1, "Latest Saved WAV (manual extraction required)", bold=True).pack(anchor="w", pady=(0, 4))
        self._entry_widget(module1, textvariable=self.last_received_var, font=("Segoe UI", 9), state="readonly").pack(fill="x", pady=(0, 4))
        self.receive_count_label = self._label(module1, "", size=9, color=MUTED)
        self.receive_count_label.config(textvariable=self.receive_count_var)
        self.receive_count_label.pack(anchor="w", pady=(0, 3))
        self._label(module1, "Green receiver status means THIS application owns TCP port 5000.", size=9, color=MUTED).pack(anchor="w", pady=(0, 1))

        module2 = self._card(main_area, soft=True)
        module2.pack(fill="both", expand=True)
        self._step_heading(module2, 2, "Select Stego-Audio and Extract Message",
                           "Play the received WAV, then manually recover its hidden text.")
        file_row = tk.Frame(module2, bg=module2.cget("bg"))
        file_row.pack(fill="x", pady=(0, 8))
        self._entry_widget(file_row, textvariable=self.selected_stego_var, font=("Segoe UI", 9), state="readonly").pack(side="left", fill="x", expand=True, padx=(0, 7))
        self._button(file_row, "USE LATEST RECEIVED WAV", self._use_latest_received, variant="secondary", font=("Segoe UI", 9, "bold"), padx=10, pady=7).pack(side="right")
        self._button(file_row, "Browse WAV", self._browse_stego, variant="secondary", font=("Segoe UI", 9, "bold"), padx=10, pady=7).pack(side="right", padx=(0, 7))

        self._build_preview_row(module2, "receiver", [("PLAY SELECTED / LATEST WAV", self._play_receiver_audio)])

        self.extract_button = self._button(module2, "EXTRACT HIDDEN MESSAGE", self._start_extraction, variant="primary", font=("Segoe UI", 11, "bold"), padx=12, pady=10)
        self.extract_button.pack(fill="x", pady=(0, 4))
        self.extraction_status_label = self._label(module2, "", size=10, color=MUTED, bold=True)
        self.extraction_status_label.config(textvariable=self.extraction_status)
        self.extraction_status_label.pack(anchor="w", pady=(5, 8))

        self._button(module2, "INSPECT EXTRACTED LSB BITS", self._inspect_receiver_bits, variant="secondary", font=("Segoe UI", 10, "bold"), padx=10, pady=6).pack(anchor="w", pady=(2, 8))

        self._label(module2, "Recovered Secret Message", bold=True).pack(anchor="w", pady=(0, 4))
        self.recovered_box = self._text_widget(module2, height=2, font=("Segoe UI", 11), state="disabled")
        self.recovered_box.pack(fill="x", pady=(0, 9))
        self._label(module2, "Receiver & Extraction Activity Log", bold=True).pack(anchor="w", pady=(0, 4))
        self.receiver_log = self._log_widget(module2, height=6, font=("Consolas", 9))
        self.receiver_log.pack(fill="both", expand=True)

        self._build_metrics_sidebar(metric_panel)

    @staticmethod
    def _append_log(widget, text):
        widget.configure(state="normal")
        widget.insert("end", text + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    def _clear_recovered_message(self):
        self.recovered_box.configure(state="normal")
        self.recovered_box.delete("1.0", "end")
        self.recovered_box.configure(state="disabled")

    def _browse_audio(self):
        name = filedialog.askopenfilename(
            title="Select 16-bit PCM Cover WAV",
            filetypes=[("WAV Audio", "*.wav")]
        )
        if name:
            if self.preview_side == "sender":
                self._stop_preview()
            self.audio_var.set(name)

    def _browse_stego(self):
        RECEIVED_DIR.mkdir(parents=True, exist_ok=True)
        name = filedialog.askopenfilename(
            title="Select stego WAV for manual extraction",
            initialdir=str(RECEIVED_DIR),
            filetypes=[("WAV Audio", "*.wav")]
        )
        if name:
            if self.preview_side == "receiver":
                self._stop_preview()
            self.extraction_token += 1
            self.selected_stego_var.set(name)
            self.extraction_status.set("WAV selected; click EXTRACT HIDDEN MESSAGE")
            self.extraction_status_label.configure(fg=CYAN)
            self._clear_recovered_message()
            self._invalidate_extraction_results()

    def _use_latest_received(self):
        if not self.latest_received_path or not self.latest_received_path.is_file():
            messagebox.showinfo(
                "No received audio", "Receive a WAV first, or use Browse WAV."
            )
            return
        if self.preview_side == "receiver":
            self._stop_preview()
        self.extraction_token += 1
        self.selected_stego_var.set(str(self.latest_received_path))
        self.extraction_status.set("Latest WAV selected; click EXTRACT HIDDEN MESSAGE")
        self.extraction_status_label.configure(fg=CYAN)
        self._clear_recovered_message()
        self._invalidate_extraction_results()

    @staticmethod
    def _valid_ip(value):
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ipaddress.AddressValueError as error:
            raise ValueError("Enter a valid IPv4 address.") from error

    def _start_sending(self):
        audio = Path(self.audio_var.get().strip())
        message = self.message_input.get("1.0", "end-1c")
        if not audio.is_file():
            messagebox.showerror("Invalid audio", "Select an existing WAV file.")
            return
        if not message.strip():
            messagebox.showerror("Empty message", "Enter a secret message.")
            return
        try:
            host = self._valid_ip(self.sender_ip_var.get())
        except ValueError as error:
            messagebox.showerror("Invalid IP", str(error))
            return
        if audio.resolve() == STEGO_FILE.resolve():
            messagebox.showerror("Invalid audio", "Select a different WAV from the output.")
            return

        # On this one-laptop FYP, it is easy to leave an older receiver running
        # on the same TCP port. Do NOT send to that old program by mistake.
        listener_host = self.active_listener_host
        expects_our_own_receiver = (
            host == "127.0.0.1"
            or (listener_host is not None and host == listener_host)
        )
        if expects_our_own_receiver and (
            not self.listener_ready.is_set() or self.stop_event.is_set()
        ):
            self.sender_status.set("Receiver not ready in THIS app")
            self.sender_status_label.configure(fg=RED)
            self._append_log(
                self.sender_log,
                f"SEND BLOCKED: Our receiver is not listening on {host}:{PORT}."
            )
            messagebox.showerror(
                "Receiver not ready",
                "This application has not started its own TCP receiver.\n\n"
                "Open RECEIVE & EXTRACT and check the receiver status and log.\n"
                "Close old receiver.py / GUI windows using TCP port 5000, "
                "then click START RECEIVER."
            )
            return

        # Avoid overwriting gui_stego.wav while Windows is still playing it.
        if (self.preview_path is not None
                and self.preview_path.resolve() == STEGO_FILE.resolve()):
            self._stop_preview()

        self.send_button.configure(state="disabled")
        self.sender_status.set("Embedding and sending...")
        self.sender_status_label.configure(fg=CYAN)
        threading.Thread(
            target=self._embed_worker,
            args=(audio, message, host, self.animate_before_send.get()),
            daemon=True
        ).start()

    def _embed_worker(self, audio, message, host, animate):
        try:
            AUDIO_DIR.mkdir(parents=True, exist_ok=True)
            self.events.put(("send_log", "Embedding message into WAV..."))
            process = psutil.Process()
            cpu_before = process.cpu_times()
            t0 = time.perf_counter()
            embed_message(audio, STEGO_FILE, message)
            embedding_s = time.perf_counter() - t0
            cpu_after = process.cpu_times()
            cpu_s = ((cpu_after.user + cpu_after.system)
                     - (cpu_before.user + cpu_before.system))
            # CPU time is quantized; estimates over a few ms are not reliable.
            # Use the project's repeated 500-run benchmark for short operations.
            cpu_single_core_pct = (100.0 * cpu_s / embedding_s
                                   if embedding_s >= 0.1 else None)
            rss_mib = process.memory_info().rss / (1024 ** 2)
            capacity_samples = get_pcm_sample_count(audio)
            used_bits = (12 + len(message.encode("utf-8"))) * 8
            embed_stats = {
                "embed_ms": embedding_s * 1000,
                "cpu_single_core_pct": cpu_single_core_pct,
                "rss_mib": rss_mib,
                "used_bits": used_bits,
                "capacity_samples": capacity_samples,
            }
            # The bits exist after a successful embed, even if the TCP send fails.
            self.events.put(("embedded", (audio, message, embed_stats)))
            self.events.put(("send_log", f"Created: {STEGO_FILE.name}"))
            if animate:
                # Tkinter windows must be created in the Tk main thread.
                self.events.put(("animation_ready", (audio, message, host, embed_stats)))
            else:
                self._transmit_prepared_worker(host, embed_stats)
        except Exception as error:
            self.events.put(("send_error", str(error)))

    def _transmit_prepared_worker(self, host, stats):
        try:
            sender.HOST = host
            sender.PORT = PORT
            self.events.put(("send_log", f"Connecting to {host}:{PORT}..."))
            t0 = time.perf_counter()
            sender.send_stego_audio(STEGO_FILE)
            send_s = time.perf_counter() - t0
            size = STEGO_FILE.stat().st_size
            self.events.put(("send_success", {
                "text": "Receiver acknowledged: OK",
                "send_ms": send_s * 1000,
                "throughput": (size / (1024 ** 2) / send_s
                               if send_s > 0 else 0),
                "embed_ms": stats["embed_ms"],
                "cpu_pct": stats["cpu_single_core_pct"],
                "rss_mib": stats["rss_mib"],
            }))
        except Exception as error:
            self.events.put(("send_error", str(error)))

    def _show_embedding_animation(self, audio, message, host, stats):
        if self.closing:
            return
        self.sender_status.set("WAV embedded; waiting for LSB animation...")
        self.sender_status_label.configure(fg=CYAN)
        self._append_log(
            self.sender_log,
            "Showing exact cover/stego changes before TCP transmission. "
            "Next / Auto / Pause / Skip are available."
        )

        def proceed():
            self.embedding_animation_window = None
            if self.closing:
                return
            self._append_log(self.sender_log, "LSB visualizer finished/skipped; sending WAV...")
            self.sender_status.set("Transmitting stego-audio...")
            threading.Thread(
                target=self._transmit_prepared_worker,
                args=(host, stats), daemon=True
            ).start()

        def cancel():
            self.embedding_animation_window = None
            if self.closing:
                return
            self._append_log(
                self.sender_log,
                "TCP transmission cancelled from animation. WAV kept locally."
            )
            self.sender_status.set("Send cancelled; stego WAV saved locally")
            self.sender_status_label.configure(fg=MUTED)
            self.send_button.configure(state="normal")

        try:
            self.embedding_animation_window = LSBEmbeddingAnimation(
                self.root, audio, STEGO_FILE, message,
                on_send=proceed, on_cancel=cancel
            )
        except Exception as error:
            self._append_log(self.sender_log, "Animation error: " + str(error))
            cancel()
            messagebox.showerror("Embedding visualizer error", str(error))

    def _start_receiver(self):
        if self.receiver_thread and self.receiver_thread.is_alive():
            return
        try:
            host = self._valid_ip(self.receiver_ip_var.get())
        except ValueError as error:
            messagebox.showerror("Invalid IP", str(error))
            return
        self.stop_event.clear()
        self.listener_ready.clear()
        self.active_listener_host = None
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.receiver_status.set("Starting receiver...")
        self.receiver_status_label.configure(fg=CYAN)
        self.receiver_thread = threading.Thread(
            target=self._receiver_worker, args=(host,), daemon=True
        )
        self.receiver_thread.start()

    def _stop_receiver(self):
        self.stop_event.set()
        self.listener_ready.clear()
        self.receiver_status.set("Stopping receiver...")
        self.stop_button.configure(state="disabled")

    def _receiver_worker(self, host):
        error_text = None
        try:
            RECEIVED_DIR.mkdir(parents=True, exist_ok=True)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
                # Windows SO_REUSEADDR can let multiple FYP GUI instances
                # bind the same IP and TCP port. The sender then receives an
                # acknowledgement from a different application and this GUI's
                # receiver count and metrics stay at zero. Claim the socket
                # exclusively on Windows so the correct receiver gets the WAV.
                if sys.platform == "win32":
                    server.setsockopt(
                        socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1
                    )
                else:
                    # Retain conventional behavior for non-Windows demos.
                    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                server.bind((host, PORT))
                server.listen(1)
                server.settimeout(0.5)
                self.active_listener_host = host
                self.listener_ready.set()
                self.events.put(("receiver_ready", host))

                while not self.stop_event.is_set():
                    try:
                        connection, address = server.accept()
                    except socket.timeout:
                        continue
                    with connection:
                        connection.settimeout(30)
                        self.events.put(("receiver_log", f"Connected: {address}"))
                        self._handle_connection(connection)
                    if not self.stop_event.is_set():
                        self.events.put(("receiver_log", "Waiting for next sender..."))
        except OSError as error:
            if (error.errno in (errno.EADDRINUSE, errno.EACCES)
                    or getattr(error, "winerror", None) in (10048, 10013)):
                error_text = (
                    f"Cannot exclusively listen on {host}:{PORT}. "
                    "Another FYP receiver may be running, or access is denied. "
                    "Close ALL previous main_app/receiver windows, including the "
                    "desktop shortcut, release app, and packaged EXE. "
                    "Then click START RECEIVER and check for green Listening. "
                    f"(Windows/socket error: {error})"
                )
            else:
                error_text = f"Receiver network error: {error}"
        except Exception as error:
            error_text = f"Receiver error: {error}"
        finally:
            self.listener_ready.clear()
            self.active_listener_host = None
            self.events.put(("receiver_stopped", error_text))

    def _handle_connection(self, connection):
        # Unique staging file and destination: every successful WAV is preserved.
        transfer_id = uuid.uuid4().hex[:8]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        destination = RECEIVED_DIR / f"received_{timestamp}_{transfer_id}.wav"
        temporary = RECEIVED_DIR / f"incoming_{transfer_id}.wav.part"
        receive_start = time.perf_counter()

        try:
            identifier = receive_exact(connection, 4)
            if identifier != MAGIC:
                raise ValueError("Invalid STG1 transfer header.")
            file_size = int.from_bytes(receive_exact(connection, 8), "big")
            if not 0 < file_size <= MAX_FILE_SIZE:
                raise ValueError("File size is outside the 50 MiB limit.")
            expected_digest = receive_exact(connection, 32)
            digest = hashlib.sha256()
            remaining = file_size
            self.events.put(("receiver_log", f"Receiving {file_size} bytes..."))

            with temporary.open("wb") as output:
                while remaining:
                    if self.stop_event.is_set():
                        raise ConnectionAbortedError("Receiver stopped during transfer.")
                    chunk = connection.recv(min(65536, remaining))
                    if not chunk:
                        raise ConnectionError("Connection closed before full file arrived.")
                    output.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)

            if digest.digest() != expected_digest:
                raise ValueError("SHA-256 file integrity check failed.")
            self.events.put(("receiver_log", "SHA-256 file integrity: VERIFIED"))

            # Only WAV container validation occurs here. NO LSB extraction.
            validate_pcm_wav(temporary)
            temporary.replace(destination)
            connection.sendall(b"OK")
            receive_s = time.perf_counter() - receive_start
            self.events.put(("receiver_saved", (
                destination, file_size,
                receive_s * 1000,
                file_size / (1024 ** 2) / receive_s if receive_s > 0 else 0
            )))
        except Exception as error:
            self.events.put(("receiver_log", f"TRANSFER ERROR: {error}"))
            try:
                connection.sendall(b"ER")
            except OSError:
                pass
        finally:
            temporary.unlink(missing_ok=True)

    def _start_extraction(self):
        selected = self.selected_stego_var.get().strip()
        if not selected:
            messagebox.showinfo(
                "Select a WAV", "Click Browse WAV or USE LATEST RECEIVED WAV first."
            )
            return
        path = Path(selected)
        if not path.is_file() or path.suffix.lower() != ".wav":
            messagebox.showerror("Invalid WAV", "Select an existing .wav audio file.")
            return

        self.extraction_token += 1
        token = self.extraction_token
        self._invalidate_extraction_results()
        self.extract_button.configure(state="disabled")
        self.extraction_status.set("Extracting hidden message...")
        self.extraction_status_label.configure(fg=CYAN)
        self._clear_recovered_message()
        self._append_log(self.receiver_log, f"Manual extraction started: {path.name}")
        threading.Thread(
            target=self._extract_worker, args=(path, token), daemon=True
        ).start()

    def _extract_worker(self, path, token):
        try:
            # LSB + ASG1 header + CRC32 checks occur ONLY on user request.
            process = psutil.Process()
            cpu_before = process.cpu_times()
            t0 = time.perf_counter()
            message = extract_message(path)
            extraction_s = time.perf_counter() - t0
            cpu_after = process.cpu_times()
            cpu_s = ((cpu_after.user + cpu_after.system)
                     - (cpu_before.user + cpu_before.system))
            cpu_pct = (100 * cpu_s / extraction_s
                       if extraction_s >= 0.1 else None)
            rss = process.memory_info().rss / (1024 ** 2)
            self.events.put(("extract_success", (
                token, path, message, extraction_s * 1000, cpu_pct, rss
            )))
        except Exception as error:
            self.events.put(("extract_error", (token, path, str(error))))

    def _process_events(self):
        if self.closing:
            return
        try:
            while True:
                event, value = self.events.get_nowait()
                if event == "send_log":
                    self._append_log(self.sender_log, value)
                elif event == "embedded":
                    audio, message, stats = value
                    self.last_sender_cover = Path(audio)
                    self.last_sender_message = message
                    self.sender_quick_metrics.set(
                        f"Embedding: {stats['embed_ms']:.2f} ms | "
                        f"CPU: {format_cpu_estimate(stats['cpu_single_core_pct'])} | "
                        f"RSS: {stats['rss_mib']:.1f} MiB | "
                        f"Capacity used: {stats['used_bits']}/{stats['capacity_samples']} bits"
                    )
                elif event == "animation_ready":
                    self._show_embedding_animation(*value)
                elif event == "send_success":
                    self._append_log(self.sender_log, value["text"])
                    self.sender_quick_metrics.set(
                        f"Embedding: {value['embed_ms']:.2f} ms | "
                        f"TCP + ACK: {value['send_ms']:.2f} ms | "
                        f"Effective throughput: {value['throughput']:.2f} MiB/s | "
                        f"CPU (embed): {format_cpu_estimate(value['cpu_pct'])} | "
                        f"RSS: {value['rss_mib']:.1f} MiB"
                    )
                    self.sender_status.set("Transmission successful")
                    self.sender_status_label.configure(fg=GREEN)
                    self.send_button.configure(state="normal")
                elif event == "send_error":
                    self._append_log(self.sender_log, "ERROR: " + value)
                    self.sender_status.set("Transmission failed")
                    self.sender_status_label.configure(fg=RED)
                    self.send_button.configure(state="normal")
                elif event == "receiver_ready":
                    self.receiver_status.set("Listening; ready to save WAV files...")
                    self.receiver_status_label.configure(fg=GREEN)
                    self._append_log(self.receiver_log, f"Listening at {value}:{PORT}")
                elif event == "receiver_log":
                    self._append_log(self.receiver_log, value)
                elif event == "receiver_saved":
                    path, size, elapsed_ms, rate = value
                    self.session_receive_count += 1
                    self.last_receive_stats = (path, size, elapsed_ms, rate)
                    self.metrics["size"].set(f"{size:,} bytes")
                    self.metrics["receive_ms"].set(f"{elapsed_ms:.2f} ms")
                    self.metrics["throughput"].set(f"{rate:.2f} MiB/s")
                    self.metrics["sha"].set("VERIFIED")
                    self.metrics["rss"].set(
                        f"{psutil.Process().memory_info().rss / (1024**2):.1f} MiB"
                    )
                    self._invalidate_extraction_results()
                    self.receive_count_var.set(
                        f"Received in this session: {self.session_receive_count}"
                    )
                    if self.preview_side == "receiver":
                        self._stop_preview()
                    self.latest_received_path = path
                    self.last_received_var.set(str(path))
                    self.receiver_status.set("WAV saved successfully; listening...")
                    self.receiver_status_label.configure(fg=GREEN)
                    # Do not show stale text from a previous transmission.
                    self.extraction_token += 1
                    self.selected_stego_var.set("")
                    self._clear_recovered_message()
                    self.extraction_status.set(
                        "WAV received but NOT extracted. Select WAV, then click Extract."
                    )
                    self.extraction_status_label.configure(fg=CYAN)
                    self.extract_button.configure(state="normal")
                    self._append_log(
                        self.receiver_log,
                        f"SAVED: {path.name} ({size} bytes) to {path.parent}."
                    )
                    self._append_log(
                        self.receiver_log,
                        "MESSAGE NOT EXTRACTED. Browse/select the WAV and click EXTRACT."
                    )
                elif event == "extract_success":
                    token, path, message, elapsed_ms, cpu_pct, rss = value
                    if token != self.extraction_token:
                        # Selection changed while an earlier extraction ran.
                        self.extract_button.configure(state="normal")
                        continue
                    self.recovered_box.configure(state="normal")
                    self.recovered_box.delete("1.0", "end")
                    self.recovered_box.insert("1.0", message)
                    self.recovered_box.configure(state="disabled")
                    self.extracted_path = Path(path)
                    self.extracted_message = message
                    self.metrics["extract_ms"].set(f"{elapsed_ms:.2f} ms")
                    self.metrics["payload"].set(
                        f"{len(message.encode('utf-8')):,} UTF-8 bytes"
                    )
                    self.metrics["crc"].set("PASSED")
                    self.metrics["cpu"].set(
                        f"{cpu_pct:.1f}% of 1 core" if cpu_pct is not None
                        else "See 500-run benchmark"
                    )
                    self.metrics["rss"].set(f"{rss:.1f} MiB")
                    self.metrics["accuracy"].set("Enter reference text to check")
                    self.extraction_status.set("Extraction successful (CRC32 PASSED)")
                    self.extraction_status_label.configure(fg=GREEN)
                    self.extract_button.configure(state="normal")
                    self._append_log(
                        self.receiver_log,
                        f"EXTRACTED from {path.name}: {len(message.encode('utf-8'))} UTF-8 bytes; CRC32 PASSED"
                    )
                elif event == "quality_ok":
                    token, cover_path, stego_path, result = value
                    if token != self.quality_token:
                        continue
                    self.valid_quality_reference = Path(cover_path)
                    self.valid_quality_stego = Path(stego_path)
                    self.metrics["mse"].set(f"{result['mse']:.8f}")
                    self.metrics["snr"].set(f"{result['snr_db']:.2f} dB")
                    self.metrics["psnr"].set(f"{result['psnr_db']:.2f} dB")
                    self.metrics["modified"].set(
                        f"{result['changed']:,} / {result['total']:,}"
                    )
                    self.quality_status_var.set(
                        f"MSE {result['mse']:.8f}  |  "
                        f"SNR {result['snr_db']:.2f} dB  |  "
                        f"PSNR {result['psnr_db']:.2f} dB"
                    )
                    self.quality_top_summary.configure(fg="#4ade80")
                    self.quality_button.configure(state="normal")
                    # Display the results automatically; no hidden bottom rows.
                    self.root.after(60, self._jump_to_quality)
                    self._append_log(
                        self.receiver_log,
                        "Audio quality measured against matching cover: "
                        f"MSE={result['mse']:.8f}, "
                        f"SNR={result['snr_db']:.2f} dB, "
                        f"PSNR={result['psnr_db']:.2f} dB, "
                        f"max sample delta={result['max_difference']}"
                    )
                elif event == "quality_error":
                    token, error_text = value
                    if token != self.quality_token:
                        continue
                    self._reset_audio_quality()
                    self.quality_status_var.set("Audio quality failed: " + error_text)
                    self.quality_top_summary.configure(fg="#f87171")
                    self._append_log(
                        self.receiver_log,
                        "AUDIO QUALITY ERROR: " + error_text
                    )
                    messagebox.showerror("Audio quality comparison failed", error_text)
                elif event == "extract_error":
                    token, path, error_text = value
                    if token != self.extraction_token:
                        self.extract_button.configure(state="normal")
                        continue
                    self._invalidate_extraction_results()
                    self.extraction_status.set("Extraction failed")
                    self.extraction_status_label.configure(fg=RED)
                    self.extract_button.configure(state="normal")
                    self._append_log(
                        self.receiver_log,
                        f"EXTRACTION ERROR ({path.name}): {error_text}"
                    )
                elif event == "receiver_stopped":
                    self.start_button.configure(state="normal")
                    self.stop_button.configure(state="disabled")
                    if value:
                        self.receiver_status.set("Receiver error: see activity log")
                        self.receiver_status_label.configure(fg=RED)
                        self._append_log(self.receiver_log, "ERROR: " + value)
                    else:
                        self.receiver_status.set("Receiver stopped")
                        self.receiver_status_label.configure(fg=MUTED)
                        self._append_log(self.receiver_log, "Receiver stopped.")
        except queue.Empty:
            pass
        self.root.after(100, self._process_events)

    # ------------- Objective 3: measured receiver evaluation -------------

    def _build_metrics_sidebar(self, parent):
        def group(title, description=None, *, icon=None):
            card = self._card(parent, alt=True, padx=14, pady=13)
            card.pack(fill="x", pady=(0, 11))
            top = tk.Frame(card, bg=card.cget("bg"))
            top.pack(fill="x")
            if icon:
                tk.Label(top, text=icon, font=("Segoe UI Symbol", 14),
                         bg=top.cget("bg"), fg=CYAN).pack(side="left", padx=(0, 8))
            tk.Label(top, text=title, font=("Segoe UI", 11, "bold"),
                     bg=top.cget("bg"), fg=CYAN, anchor="w").pack(side="left", fill="x", expand=True)
            if description:
                tk.Label(card, text=description, bg=card.cget("bg"), fg=MUTED,
                         font=("Segoe UI", 9), anchor="w", justify="left",
                         wraplength=300).pack(fill="x", pady=(5, 8))
            return card

        def metric(card, label, key):
            row = tk.Frame(card, bg=card.cget("bg"))
            row.pack(fill="x", pady=(4, 4))
            row.grid_columnconfigure(1, weight=1)
            tk.Label(row, text=label, font=("Segoe UI", 9),
                     bg=row.cget("bg"), fg=MUTED).grid(row=0, column=0, sticky="w")
            tk.Label(row, textvariable=self.metrics[key], font=("Segoe UI", 9, "bold"),
                     bg=row.cget("bg"), fg=FG, justify="right").grid(row=0, column=1, sticky="e")

        overview = group("Audio Quality", "Quality values appear after comparing the matching cover WAV.", icon="♫")
        self.quality_top_summary = tk.Label(
            overview, textvariable=self.quality_status_var,
            font=("Segoe UI", 9, "bold"), fg=CYAN, bg=overview.cget("bg"),
            wraplength=300, justify="left", anchor="w")
        self.quality_top_summary.pack(fill="x", pady=(0, 8))
        self._button(overview, "GO TO AUDIO QUALITY RESULTS  ↓", self._jump_to_quality,
                     variant="secondary", font=("Segoe UI", 9, "bold"), padx=10, pady=7).pack(fill="x")

        tcp = group("TCP RECEIVE + VERIFY", icon="↗")
        metric(tcp, "File received", "size")
        metric(tcp, "Receive time", "receive_ms")
        metric(tcp, "Effective rate", "throughput")
        metric(tcp, "SHA-256", "sha")

        extract = group("MANUAL LSB EXTRACTION", icon="▦")
        metric(extract, "Extraction time", "extract_ms")
        metric(extract, "Hidden text", "payload")
        metric(extract, "CRC32", "crc")
        metric(extract, "Process CPU", "cpu")
        metric(extract, "Process RAM", "rss")

        matcher = group("MESSAGE MATCH (OPTIONAL)",
                        "Enter the original message to verify that the recovered text matches exactly.", icon="✓")
        self._entry_widget(matcher, textvariable=self.expected_text_var,
                           font=("Segoe UI", 9)).pack(fill="x", pady=(0, 7))
        self._button(matcher, "VERIFY EXACT MATCH", self._verify_reference_text,
                     variant="secondary", font=("Segoe UI", 9, "bold"),
                     padx=10, pady=8).pack(fill="x", pady=(0, 7))
        tk.Label(matcher, textvariable=self.metrics["accuracy"],
                 bg=matcher.cget("bg"), fg=FG, font=("Segoe UI", 9),
                 anchor="w", justify="left", wraplength=300).pack(fill="x")

        quality = group("AUDIO QUALITY (MATCHING COVER)",
                        "Use the SAME original WAV that was used to create the stego-audio.", icon="◉")
        self._button(quality, "BROWSE ORIGINAL COVER WAV", self._browse_reference_cover,
                     variant="secondary", font=("Segoe UI", 9, "bold"),
                     padx=10, pady=8).pack(fill="x", pady=(0, 6))
        tk.Label(quality, textvariable=self.reference_cover_var,
                 bg=quality.cget("bg"), fg=MUTED, font=("Segoe UI", 8),
                 wraplength=300, justify="left").pack(fill="x", pady=(0, 8))
        self.quality_button = self._button(
            quality, "CALCULATE MSE / SNR / PSNR", self._start_quality_comparison,
            variant="primary", font=("Segoe UI", 9, "bold"), padx=10, pady=8)
        self.quality_button.pack(fill="x", pady=(0, 9))
        self.quality_results_anchor = tk.Label(
            quality, text="AUDIO QUALITY RESULTS", font=("Segoe UI", 10, "bold"),
            bg=quality.cget("bg"), fg=FG, anchor="w")
        self.quality_results_anchor.pack(fill="x", pady=(4, 5))
        metric(quality, "MSE", "mse")
        metric(quality, "SNR", "snr")
        metric(quality, "PSNR", "psnr")
        metric(quality, "Modified samples", "modified")
        tk.Label(quality, text=(
            "CRC32 checks integrity, not accuracy. The matching original WAV is needed "
            "for MSE/SNR/PSNR. For CPU reporting, use your repeated benchmark."),
            bg=quality.cget("bg"), fg=MUTED, font=("Segoe UI", 8),
            wraplength=300, justify="left").pack(fill="x", pady=(11, 0))

    def _invalidate_extraction_results(self):
        self.extracted_path = None
        self.extracted_message = None
        for key, display in (
            ("extract_ms", "--"), ("payload", "--"),
            ("crc", "Not extracted"), ("cpu", "--"),
            ("accuracy", "Reference not provided"),
        ):
            self.metrics[key].set(display)
        self._reset_audio_quality()

    def _reset_audio_quality(self):
        self.quality_token += 1
        self.valid_quality_reference = None
        self.valid_quality_stego = None
        for field in ("mse", "snr", "psnr", "modified"):
            self.metrics[field].set("--")
        self.quality_status_var.set("Audio quality: not calculated")
        if hasattr(self, "quality_button"):
            self.quality_button.configure(state="normal")
            self.quality_top_summary.configure(fg=CYAN)

    def _verify_reference_text(self):
        if self.extracted_path is None or self.extracted_message is None:
            messagebox.showinfo(
                "Extract first", "Manually select and extract a WAV before checking message match."
            )
            return
        expected = self.expected_text_var.get()
        if not expected:
            messagebox.showinfo("Enter reference", "Enter the original message for comparison.")
            return
        matched = self.extracted_message == expected
        self.metrics["accuracy"].set("EXACT MATCH: PASS" if matched else "EXACT MATCH: FAIL")
        self._append_log(
            self.receiver_log,
            "Original-reference comparison: " + ("MATCH" if matched else "MISMATCH")
        )

    def _browse_reference_cover(self):
        filename = filedialog.askopenfilename(
            title="Select original unmodified cover WAV for comparison",
            filetypes=[("16-bit PCM WAV", "*.wav")]
        )
        if filename:
            self.reference_cover_var.set(filename)
            self._reset_audio_quality()

    def _start_quality_comparison(self):
        stego_str = self.selected_stego_var.get().strip()
        stego = Path(stego_str) if stego_str else self.latest_received_path
        reference = Path(self.reference_cover_var.get())
        if stego is None or not stego.is_file():
            self.quality_status_var.set("Select a valid saved stego WAV first")
            messagebox.showinfo("Select stego WAV", "Select or receive a stego WAV first.")
            return
        if not reference.is_file():
            self.quality_status_var.set("Select the matching ORIGINAL cover WAV first")
            messagebox.showinfo("Select cover WAV", "Browse and select the matching ORIGINAL cover WAV first.")
            return
        self.quality_token += 1
        token = self.quality_token
        self.quality_status_var.set("Calculating audio quality... please wait")
        self.quality_top_summary.configure(fg=CYAN)
        self.quality_button.configure(state="disabled")
        self.metrics["mse"].set("Calculating...")
        self.metrics["snr"].set("Calculating...")
        self.metrics["psnr"].set("Calculating...")
        threading.Thread(
            target=self._quality_worker,
            args=(token, reference, stego), daemon=True
        ).start()

    def _quality_worker(self, token, reference, stego):
        try:
            result = compare_pcm_audio(reference, stego)
            self.events.put(("quality_ok", (token, reference, stego, result)))
        except Exception as error:
            self.events.put(("quality_error", (token, str(error))))

    # --------------- Educational LSB sample/bit explorer ---------------

    def _build_explorer_tab(self, parent):
        self._label(
            parent, "HOW ONE-BIT AUDIO LSB STEGANOGRAPHY WORKS",
            size=16, color=CYAN, bold=True
        ).pack(anchor="w", pady=(0, 5))
        self._label(
            parent,
            "One secret bit replaces the final bit of each 16-bit PCM sample. "
            "The first 96 bits contain ASG1 (32) + length (32) + CRC32 (32); "
            "UTF-8 message bits begin at sample 96 (zero-based sample indices).",
            size=10, color=FG
        ).pack(anchor="w", pady=(0, 15))

        button_row = tk.Frame(parent, bg=BG)
        button_row.pack(fill="x", pady=(0, 10))
        for caption, action in (
            ("INSPECT SENDER", self._inspect_sender_bits),
            ("INSPECT RECEIVER (AFTER EXTRACT)", self._inspect_receiver_bits),
            ("HEADER BITS", lambda: self._set_trace_position(0)),
            ("MESSAGE BITS", lambda: self._set_trace_position(96)),
        ):
            tk.Button(
                button_row, text=caption, command=action,
                bg=BUTTON_NEUTRAL, fg="white", font=("Segoe UI", 9, "bold"),
                padx=9, pady=7
            ).pack(side="left", padx=(0, 8))

        self.trace_status = tk.StringVar(
            value="Embed a WAV, then click INSPECT SENDER. "
                  "On receiver, first click EXTRACT HIDDEN MESSAGE."
        )
        tk.Label(
            parent, textvariable=self.trace_status,
            bg=BG, fg=FG, font=("Segoe UI", 10),
            justify="left", anchor="w", wraplength=1200
        ).pack(fill="x", pady=(0, 12))

        # Version 5.3: a clickable CHARACTERS -> UTF-8 BITS -> WAV SAMPLES
        # mapping. This is computed from the actual embedded/extracted message.
        letter_panel = tk.Frame(parent, bg=CARD_BG, padx=12, pady=11)
        letter_panel.pack(fill="x", pady=(0, 12))
        tk.Label(
            letter_panel, text="CHARACTER -> BINARY BITS -> AUDIO SAMPLE LOCATIONS",
            bg=CARD_BG, fg=CYAN, font=("Segoe UI", 12, "bold"),
            anchor="w"
        ).pack(fill="x")
        tk.Label(
            letter_panel,
            text="Click H, E, L, L or O (or any character) to see its exact bytes and "
                 "sample positions. Click a bit to highlight its audio sample below.",
            bg=CARD_BG, fg="#cbd5e1", font=("Segoe UI", 9),
            anchor="w", justify="left", wraplength=1080
        ).pack(fill="x", pady=(2, 8))

        character_columns = ("position", "letter", "utf8", "binary", "samples")
        character_labels = ("Letter #", "Character", "UTF-8 hex", "Bits stored in audio", "Audio sample indices")
        character_widths = (80, 120, 155, 330, 180)
        char_table_frame = tk.Frame(letter_panel, bg=CARD_BG)
        char_table_frame.pack(fill="x")
        self.character_table = ttk.Treeview(
            char_table_frame, columns=character_columns, show="headings",
            height=5, selectmode="browse"
        )
        for col, label, width in zip(character_columns, character_labels, character_widths):
            self.character_table.heading(col, text=label)
            self.character_table.column(
                col, width=width, minwidth=65, stretch=col in ("letter", "binary"),
                anchor="center"
            )
        char_scroll = ttk.Scrollbar(
            char_table_frame, orient="vertical", command=self.character_table.yview
        )
        char_hscroll = ttk.Scrollbar(
            char_table_frame, orient="horizontal", command=self.character_table.xview
        )
        self.character_table.configure(
            yscrollcommand=char_scroll.set, xscrollcommand=char_hscroll.set
        )
        char_hscroll.pack(side="bottom", fill="x")
        char_scroll.pack(side="right", fill="y")
        self.character_table.pack(side="left", fill="x", expand=True)
        self.character_table.bind("<<TreeviewSelect>>", self._character_row_selected)

        navigation = tk.Frame(letter_panel, bg=CARD_BG)
        navigation.pack(fill="x", pady=(7, 0))
        tk.Button(
            navigation, text="< PREVIOUS LETTER", command=lambda: self._step_character(-1),
            bg=BUTTON_NEUTRAL, fg="white", font=("Segoe UI", 9, "bold")
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            navigation, text="NEXT LETTER >", command=lambda: self._step_character(1),
            bg=BUTTON_NEUTRAL, fg="white", font=("Segoe UI", 9, "bold")
        ).pack(side="left", padx=(0, 8))

        tk.Button(
            navigation, text="GO", command=self._go_to_character,
            bg=BLUE, fg="white", font=("Segoe UI", 9, "bold")
        ).pack(side="right")
        self.character_number_var = tk.StringVar(value="1")
        self._entry_widget(
            navigation, textvariable=self.character_number_var,
            font=("Segoe UI", 10), width=6, justify="center"
        ).pack(side="right", padx=(4, 4))
        tk.Label(
            navigation, text="Letter #", bg=CARD_BG, fg=FG,
            font=("Segoe UI", 9)
        ).pack(side="right")

        page_navigation = tk.Frame(letter_panel, bg=CARD_BG)
        page_navigation.pack(fill="x", pady=(5, 0))
        tk.Button(
            page_navigation, text="< PREVIOUS 16 LETTERS",
            command=lambda: self._turn_character_page(-1),
            bg=BUTTON_NEUTRAL, fg="white", font=("Segoe UI", 8)
        ).pack(side="left", padx=(0, 5))
        tk.Button(
            page_navigation, text="NEXT 16 LETTERS >",
            command=lambda: self._turn_character_page(1),
            bg=BUTTON_NEUTRAL, fg="white", font=("Segoe UI", 8)
        ).pack(side="left")

        self.character_summary = tk.StringVar(
            value="Embed a message and INSPECT SENDER, or extract a WAV and INSPECT RECEIVER."
        )
        tk.Label(
            letter_panel, textvariable=self.character_summary,
            bg=CARD_BG, fg="#f8fafc", font=("Segoe UI", 10, "bold"),
            justify="left", anchor="w", wraplength=1050
        ).pack(fill="x", pady=(11, 5))
        self.character_bits_frame = tk.Frame(letter_panel, bg=CARD_BG)
        self.character_bits_frame.pack(fill="x")
        tk.Label(
            letter_panel,
            text="Blue = cover sample changed by 1 | Gray = already correct | "
                 "Purple = original cover unavailable. Click a bit for the 16-bit sample.",
            bg=CARD_BG, fg="#cbd5e1", font=("Segoe UI", 8),
            justify="left", anchor="w", wraplength=1050
        ).pack(fill="x", pady=(8, 1))

        self._label(
            parent, "RAW AUDIO SAMPLE INSPECTOR (16 SAMPLES PER PAGE)",
            size=12, color=CYAN, bold=True
        ).pack(anchor="w", pady=(0, 7))

        columns = (
            "sample", "region", "cover_value", "cover_binary",
            "embedded_bit", "stego_value", "stego_binary", "changed"
        )
        labels = (
            "Sample #", "Part of payload", "Cover value", "Cover (16-bit binary)",
            "LSB bit", "Stego value", "Stego (16-bit binary)", "Changed?"
        )
        widths = (90, 175, 110, 205, 75, 110, 205, 100)
        wrapper = tk.Frame(parent, bg=BG)
        wrapper.pack(fill="both", expand=True)
        self.trace_table = ttk.Treeview(
            wrapper, columns=columns, show="headings", height=10,
            selectmode="browse"
        )
        for col, label, width in zip(columns, labels, widths):
            self.trace_table.heading(col, text=label)
            self.trace_table.column(col, width=width, minwidth=65, anchor="center")
        self.trace_table.tag_configure("changed", background="#d9f5fc", foreground="#0b2130")
        self.trace_table.tag_configure("unchanged", background="#f0f4f9", foreground="#24364a")
        bar = ttk.Scrollbar(wrapper, orient="vertical", command=self.trace_table.yview)
        horizontal_bar = ttk.Scrollbar(
            wrapper, orient="horizontal", command=self.trace_table.xview
        )
        self.trace_table.configure(
            yscrollcommand=bar.set, xscrollcommand=horizontal_bar.set
        )
        horizontal_bar.pack(side="bottom", fill="x")
        bar.pack(side="right", fill="y")
        self.trace_table.pack(side="left", fill="both", expand=True)
        self.trace_table.bind("<<TreeviewSelect>>", self._trace_row_selected)

        paging = tk.Frame(parent, bg=BG)
        paging.pack(fill="x", pady=(12, 5))
        tk.Button(
            paging, text="< PREVIOUS 16 SAMPLES", command=lambda: self._trace_step(-16),
            bg=BUTTON_NEUTRAL, fg="white", padx=10, pady=6
        ).pack(side="left", padx=(0, 10))
        tk.Button(
            paging, text="NEXT 16 SAMPLES >", command=lambda: self._trace_step(16),
            bg=BUTTON_NEUTRAL, fg="white", padx=10, pady=6
        ).pack(side="left")
        self.trace_page_info = tk.StringVar(value="No audio loaded")
        tk.Label(
            paging, textvariable=self.trace_page_info,
            bg=BG, fg=MUTED, font=("Segoe UI", 10)
        ).pack(side="right")

        self.trace_detail = tk.StringVar(
            value="Select a table row to see the exact binary operation."
        )
        tk.Label(
            parent, textvariable=self.trace_detail,
            bg=CARD_BG_SOFT, fg=FG, padx=14, pady=12,
            font=("Consolas", 10), wraplength=1210, justify="left",
            anchor="w"
        ).pack(fill="x", pady=(6, 0))

    def _inspect_sender_bits(self):
        if not self.last_sender_cover or not STEGO_FILE.is_file():
            messagebox.showinfo(
                "No sender embedding yet",
                "Embed a text message in the Sender tab first, then inspect its samples."
            )
            return
        try:
            # Inspection is a deliberate user action. Verify the real WAV and
            # avoid showing a stale in-memory message from an older embedding.
            decoded = extract_message(STEGO_FILE)
            if decoded != self.last_sender_message:
                raise ValueError(
                    "The saved stego WAV no longer matches the last Sender text. "
                    "Embed the message again before inspecting its bits."
                )
            self._open_character_explorer(
                "sender", STEGO_FILE, self.last_sender_cover, decoded
            )
        except (OSError, ValueError, wave.Error, UnicodeError) as error:
            messagebox.showerror("Cannot inspect Sender", str(error))

    def _inspect_receiver_bits(self):
        selected_str = self.selected_stego_var.get().strip()
        selected = Path(selected_str) if selected_str else None
        if (selected is None or self.extracted_path is None
                or selected.resolve() != self.extracted_path.resolve()):
            messagebox.showinfo(
                "Extract first",
                "On Receiver, first select the saved WAV and click EXTRACT HIDDEN MESSAGE. "
                "Bit inspection is available only after manual extraction."
            )
            return
        matching_cover = (
            self.valid_quality_reference
            if getattr(self, "valid_quality_stego", None) is not None
            and selected.resolve() == self.valid_quality_stego.resolve()
            else None
        )
        self._open_character_explorer(
            "receiver", selected, matching_cover, self.extracted_message
        )

    def _open_character_explorer(self, origin, stego_path, cover_path, message):
        """Load only explicitly inspected/extracted content into the explorer."""
        if message is None:
            messagebox.showinfo("No message", "First embed or manually extract a message.")
            return
        self.trace_origin = origin
        self.trace_stego_path = Path(stego_path)
        self.trace_cover_path = Path(cover_path) if cover_path is not None else None
        self.trace_message = message
        self.trace_character_offsets = character_bit_offsets(message)
        self.trace_selected_character = None
        self.trace_selected_sample = None
        self.trace_character_page = 0
        self.trace_start = 96
        self.notebook.select(self.explorer_tab)
        if message:
            self._choose_character(0)
        else:
            self.character_summary.set("This stego WAV contains an empty secret message.")
            for row in self.character_table.get_children():
                self.character_table.delete(row)
            for item in self.character_bits_frame.winfo_children():
                item.destroy()
            self._render_trace()

    def _refresh_character_table(self):
        """Show only 16 characters at a time, even for lengthy messages."""
        self.character_table.delete(*self.character_table.get_children())
        count = len(self.trace_message)
        first = self.trace_character_page * self.trace_character_page_size
        last = min(count, first + self.trace_character_page_size)
        for position in range(first, last):
            character = self.trace_message[position]
            utf8 = character.encode("utf-8")
            bit_string = " ".join(f"{byte:08b}" for byte in utf8)
            start = self.trace_character_offsets[position]
            end = self.trace_character_offsets[position + 1] - 1
            self.character_table.insert(
                "", "end", iid=f"c{position}", values=(
                    position + 1, friendly_character(character),
                    " ".join(f"{byte:02X}" for byte in utf8),
                    bit_string, f"{start:,} - {end:,}"
                )
            )
        if (self.trace_selected_character is not None
                and first <= self.trace_selected_character < last):
            selected_id = f"c{self.trace_selected_character}"
            self.character_table.selection_set(selected_id)
            self.character_table.see(selected_id)

    def _character_row_selected(self, _event):
        selection = self.character_table.selection()
        if not selection:
            return
        index = int(selection[0][1:])
        if self.trace_selected_character != index:
            self._choose_character(index)

    def _choose_character(self, index):
        if not self.trace_message:
            return
        index = min(len(self.trace_message) - 1, max(0, index))
        self.trace_selected_character = index
        self.trace_character_page = index // self.trace_character_page_size
        self.character_number_var.set(str(index + 1))
        self.trace_selected_sample = self.trace_character_offsets[index]
        self.trace_start = self.trace_selected_sample
        self._refresh_character_table()
        self._render_trace()
        self._render_character_bits(index)

    def _step_character(self, step):
        if not self.trace_message:
            messagebox.showinfo("No message", "Inspect a sender or extracted WAV first.")
            return
        current = self.trace_selected_character or 0
        self._choose_character(current + step)

    def _turn_character_page(self, direction):
        if not self.trace_message:
            return
        new_index = (self.trace_character_page + direction) * self.trace_character_page_size
        if 0 <= new_index < len(self.trace_message):
            self._choose_character(new_index)

    def _go_to_character(self):
        if not self.trace_message:
            messagebox.showinfo("No message", "Inspect a sender or extracted WAV first.")
            return
        try:
            index = int(self.character_number_var.get().strip()) - 1
        except ValueError:
            index = -1
        if not 0 <= index < len(self.trace_message):
            messagebox.showerror(
                "Invalid letter number",
                f"Enter a letter number from 1 to {len(self.trace_message):,}."
            )
            return
        self._choose_character(index)

    def _render_character_bits(self, index):
        """One clickable bit for each sample used by the selected UTF-8 char."""
        for item in self.character_bits_frame.winfo_children():
            item.destroy()
        character = self.trace_message[index]
        utf8 = character.encode("utf-8")
        start = self.trace_character_offsets[index]
        bit_count = len(utf8) * 8
        stego = read_pcm_sample_window(self.trace_stego_path, start, bit_count)
        if len(stego) != bit_count:
            messagebox.showerror("WAV error", "Character bits exceed the audio sample count.")
            return
        cover = None
        if self.trace_cover_path and self.trace_cover_path.is_file():
            cover = read_pcm_sample_window(self.trace_cover_path, start, bit_count)
            if len(cover) != bit_count:
                messagebox.showerror("Cover WAV error", "Original cover is too short.")
                return
        binary = " ".join(f"{byte:08b}" for byte in utf8)
        actual = "".join(str(int(value) & 1) for value in stego)
        expected = binary.replace(" ", "")
        changed = (int(np.count_nonzero(cover != stego))
                   if cover is not None else None)
        summary = (
            f"LETTER #{index + 1:,}: {friendly_character(character)}  |  "
            f"UTF-8 hex: {' '.join(f'{byte:02X}' for byte in utf8)}  |  "
            f"Binary: {binary}  |  "
            f"Audio samples: {start:,}-{start + bit_count - 1:,}  |  "
            f"{changed}/{bit_count} samples modified" if changed is not None
            else f"LETTER #{index + 1:,}: {friendly_character(character)}  |  "
                 f"UTF-8 hex: {' '.join(f'{byte:02X}' for byte in utf8)}  |  "
                 f"Binary: {binary}  |  "
                 f"Audio samples: {start:,}-{start + bit_count - 1:,}  |  "
                 "Original cover not selected"
        )
        if actual != expected:
            summary += "  |  WARNING: WAV sample bits do not match this character!"
        self.character_summary.set(summary)

        for byte_position, byte_value in enumerate(utf8):
            byte_group = tk.Frame(self.character_bits_frame, bg=CARD_BG)
            byte_group.pack(fill="x", pady=(2, 5))
            tk.Label(
                byte_group,
                text=(f"BYTE {byte_position + 1}/{len(utf8)}  "
                      f"0x{byte_value:02X} = {byte_value:08b}"),
                bg=CARD_BG, fg=FG, font=("Consolas", 10, "bold"),
                anchor="w"
            ).pack(anchor="w", pady=(0, 3))
            bit_row = tk.Frame(byte_group, bg=CARD_BG)
            bit_row.pack(anchor="w")
            for bit_number in range(8):
                bit_index = byte_position * 8 + bit_number
                audio_index = start + bit_index
                bit = (byte_value >> (7 - bit_number)) & 1
                is_modified = (int(cover[bit_index]) != int(stego[bit_index])
                               if cover is not None else None)
                background = (
                    BUTTON_PRIMARY_HOVER if is_modified else
                    BUTTON_NEUTRAL if is_modified is False else "#6d28d9"
                )
                bit_button = tk.Button(
                    bit_row, text=f"Bit {bit_index + 1}\n{bit}\nSample {audio_index}",
                    command=lambda pos=audio_index: self._jump_to_bit(pos),
                    font=("Consolas", 9, "bold"),
                    bg=background, fg="white", padx=2, pady=3, width=10,
                    relief="flat", cursor="hand2"
                )
                bit_button.pack(side="left", padx=(0, 5))
                emphasize_standard_button(bit_button)

    def _jump_to_bit(self, sample_index):
        """Clicking a letter's bit highlights its exact 16-bit PCM sample."""
        self.trace_selected_sample = sample_index
        self.trace_start = max(0, sample_index - 3)
        self._render_trace()
        # The explorer is vertically scrollable on laptop-sized displays.
        # After clicking a bit, bring its highlighted raw sample INTO VIEW.
        self.root.after(50, lambda: self.explorer_tab.show_widget(self.trace_table))

    def _character_for_sample(self, sample_index):
        if not self.trace_message:
            return None
        offsets = self.trace_character_offsets
        if sample_index < 96 or sample_index >= offsets[-1]:
            return None
        position = bisect.bisect_right(offsets, sample_index) - 1
        bit_offset = sample_index - offsets[position]
        bits_in_character = offsets[position + 1] - offsets[position]
        return position, bit_offset, bits_in_character

    def _set_trace_position(self, position):
        if self.trace_origin is None:
            messagebox.showinfo("No LSB data", "First click INSPECT SENDER or INSPECT RECEIVER.")
            return
        if position == 96 and self.trace_message:
            self._choose_character(0)
            return
        self.trace_selected_sample = None
        self.trace_start = position
        self._render_trace()

    def _trace_step(self, offset):
        if self.trace_origin is None:
            return
        self.trace_start = max(0, self.trace_start + offset)
        self._render_trace()

    def _region_label(self, index, message_end):
        if index < 32:
            return "ASG1 identifier"
        if index < 64:
            return "Message length"
        if index < 96:
            return "CRC32 checksum"
        if index < message_end:
            position = self._character_for_sample(index)
            if position is not None:
                char_index, bit_index, bit_count = position
                display = friendly_character(self.trace_message[char_index])
                return f"#{char_index+1} {display} bit {bit_index+1}/{bit_count}"
            return "Secret text bit"
        return "Unused cover data"

    def _render_trace(self):
        if self.trace_origin is None or self.trace_stego_path is None:
            return
        try:
            path = self.trace_stego_path
            total = get_pcm_sample_count(path)
            header_samples = read_pcm_sample_window(path, 0, 96)
            if len(header_samples) != 96:
                raise ValueError("WAV has insufficient samples for the ASG1 header.")
            header_bits = np.bitwise_and(header_samples, 1).astype(np.uint8)
            header = np.packbits(header_bits, bitorder="big").tobytes()
            if header[:4] != b"ASG1":
                raise ValueError("No ASG1 LSB header in the selected WAV.")
            text_length = int.from_bytes(header[4:8], "big")
            stored_crc = int.from_bytes(header[8:12], "big")
            embedded_end = 96 + text_length * 8
            if embedded_end > total:
                raise ValueError("Declared payload exceeds WAV sample capacity.")
            if len(self.trace_message.encode("utf-8")) != text_length:
                raise ValueError(
                    "The current message does not match the WAV header's byte length. "
                    "Inspect or extract the selected WAV again."
                )
            start = min(self.trace_start, max(0, total - 1))
            self.trace_start = start
            samples = read_pcm_sample_window(path, start, self.trace_window)
            cover = None
            if self.trace_cover_path and self.trace_cover_path.is_file():
                if get_pcm_sample_count(self.trace_cover_path) != total:
                    raise ValueError("Cover and stego audio have different sample counts.")
                cover = read_pcm_sample_window(
                    self.trace_cover_path, start, self.trace_window
                )
            for item in self.trace_table.get_children():
                self.trace_table.delete(item)
            for offset, stego_sample in enumerate(samples):
                index = start + offset
                new_value = int(stego_sample)
                bit = new_value & 1
                old_value = int(cover[offset]) if cover is not None else None
                modified = (old_value != new_value) if old_value is not None else None
                self.trace_table.insert(
                    "", "end", iid=f"s{index}", values=(
                        index, self._region_label(index, embedded_end),
                        old_value if old_value is not None else "not available",
                        f"{old_value & 0xFFFF:016b}" if old_value is not None else "--",
                        bit, new_value, f"{new_value & 0xFFFF:016b}",
                        "YES" if modified else "NO" if modified is False else "unknown"
                    ),
                    tags=("changed",) if modified else ("unchanged",)
                )
            self.trace_status.set(
                f"{self.trace_origin.upper()} | {path.name} | "
                f"ASG1 | Secret text: {text_length:,} UTF-8 bytes | "
                f"CRC32 in header: {stored_crc:08X} | "
                f"Payload uses {embedded_end:,} / {total:,} audio samples. "
                + ("Cover/stego comparison available." if cover is not None
                   else "Original cover not available on receiver; only stego bits are shown.")
            )
            self.trace_page_info.set(
                f"Samples {start:,} - {start + len(samples) - 1:,} / {total:,}"
            )
            self.trace_detail.set(
                "Click a row to inspect the bit operation. "
                "Select a letter or click any of its 8 bit buttons to jump to that sample."
            )
            selected = f"s{self.trace_selected_sample}"
            if selected in self.trace_table.get_children():
                self.trace_table.selection_set(selected)
                self.trace_table.focus(selected)
                self.trace_table.see(selected)
        except (OSError, ValueError, wave.Error, EOFError) as error:
            messagebox.showerror("Cannot inspect LSB", str(error))

    def _trace_row_selected(self, _event):
        selection = self.trace_table.selection()
        if not selection:
            return
        row = self.trace_table.item(selection[0], "values")
        index, region, original, old_binary, bit, new_sample, new_binary, changed = row
        mapping = self._character_for_sample(int(index))
        if mapping is not None:
            char_index, bit_index, bit_count = mapping
            prefix = (
                f"Character #{char_index + 1} "
                f"{friendly_character(self.trace_message[char_index])}, "
                f"bit {bit_index + 1}/{bit_count}. "
            )
        else:
            prefix = ""
        if old_binary != "--":
            old = int(original)
            target = int(bit)
            calculated = (old & ~1) | target
            self.trace_detail.set(
                f"{prefix}Sample {index} ({region}): "
                f"({old} & ~1) | {target} = {calculated}. "
                f"Original {old_binary}  ->  Stego {new_binary}. "
                "Only the rightmost bit can change."
            )
        else:
            self.trace_detail.set(
                f"{prefix}Sample {index} ({region}): stego {new_binary}; "
                f"extract bit = {int(new_sample)} & 1 = {bit}. "
                "The receiver can recover the bit without the original WAV."
            )

    def _on_close(self):
        self.closing = True
        if self.embedding_animation_window is not None:
            try:
                self.embedding_animation_window._dismiss()
            except tk.TclError:
                pass
            self.embedding_animation_window = None
        self._stop_preview()
        self.stop_event.set()
        self.listener_ready.clear()
        self.root.destroy()


if __name__ == "__main__":
    # With the PyInstaller --add-data command, the first launch copies a
    # sample cover.wav to LOCALAPPDATA. Received WAVs stay there permanently.
    ensure_example_cover()
    root = tk.Tk()
    AudioSteganographyApp(root)
    root.mainloop()
