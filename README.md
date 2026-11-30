# Audio Steganography FYP — Clean Stage 3 Source

This is a cleaned **source-code package** for the current Stage 3 application.
It intentionally excludes virtual environments, old executables, build output,
old alternative GUIs, user databases, private TLS keys, and received user audio.

## Main launch files

- `fyp_v57_stage3.py` — launch the complete v5.7 + multi-user + Evaluation GUI.
- `fyp_server_control_v21.py` — start/stop the TCP/TLS hub using its control window.
- `stage3_dashboard.py` — Evaluation & Results tab.
- `stage3_eval_worker.py` — isolated background evaluation process.
- `evaluation_engine.py` — standalone evaluation engine.
- `fyp_v57_integrated.py` and `main_app_v5_7.py` — existing multi-user GUI layers.

## Windows setup

Use Python 3.13 (or a compatible Python 3.11–3.13 installation).

```powershell
py -3.13 -m venv .venv_v6
.\.venv_v6\Scripts\python.exe -m pip install --upgrade pip
.\.venv_v6\Scripts\python.exe -m pip install -r requirements_v6.txt
```

## Start the system

1. Open Terminal 1:

```powershell
.\.venv_v6\Scripts\python.exe fyp_server_control_v21.py
```

2. Click **START SERVER** in the server control window.

3. Open Terminal 2:

```powershell
.\.venv_v6\Scripts\python.exe fyp_v57_stage3.py
```

4. Use the Evaluation & Results tab to load the included baseline dataset or run a new experiment.

## Run tests

```powershell
.\.venv_v6\Scripts\python.exe -m pytest -q test_steganography.py test_fyp_v6.py
```

## Included baseline research dataset

`results/evaluation_v211/run_20261108_060015_38ec6b/` contains the 180-trial run
whose metadata confirms that its carrier hash matches the included `audio/cover.wav`.

The dashboard's automatic loader has been adjusted to prefer runs whose
`cover_sha256` matches the current `audio/cover.wav`. This prevents a newer
supplementary run using an already-received stego-WAV from silently replacing
the main original-cover comparison. Other runs can still be opened manually
with **CHOOSE RUN FOLDER**.

## Important carrier-audio note

The included `audio/cover.wav` is a 5-second, mono, 44.1 kHz, 16-bit PCM
440 Hz sine-wave test tone. It is the exact carrier used by the included
baseline dataset. Therefore, the included audio-fidelity results describe
this controlled synthetic carrier, not arbitrary music or natural recordings.

If you replace `audio/cover.wav` with another recording, keep a copy of the
old file and rerun the experiment. Do not combine results from different
carrier files as if they were one identical experimental condition.

## Persistent data and privacy

The server creates `fyp_v6_data/` on first startup. It contains the account
database, TLS private key/certificate, stored message WAVs, and server runtime
files. This folder is deliberately **not included** in this clean source ZIP.

To preserve existing local accounts on your own computer, copy your existing
`fyp_v6_data/` folder into this project folder after extracting it. Do not
publish or send that folder to other people. It contains a private key and
account/message data.

Received user WAVs are stored under `audio/received/<username>/`. This folder
is also deliberately excluded; it is recreated as users download messages.
If you need old received files, copy that folder from your existing project.

## Excluded legacy/development material

The original archive is not modified. This clean package omits:
- `.venv/` and `.venv_v6/` (recreate the environment from requirements).
- `build/`, `dist/`, old EXE and old PyInstaller `.spec` files.
- `__pycache__/`, `.pytest_cache/`, and `.pyc` files.
- The older `fyp_multiuser_app.py`, `fyp_server_control.py`, `app_sender.py`,
  `gui_sender.py`, and `gui_receiver.py` alternatives.
- Earlier one-off performance scripts and patch/repair utilities.
- The older V6 upgrade ZIP/folder and copied source snapshot.
- Old generated audio, previous pilot folders, and legacy charts.

The original uploaded ZIP remains your full backup, including these materials.
