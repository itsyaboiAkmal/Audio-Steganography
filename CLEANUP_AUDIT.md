# Cleanup audit — AudioSteganographyFYPV2

## Retained active runtime modules
- `fyp_v57_stage3.py`
- `stage3_dashboard.py`
- `stage3_eval_worker.py`
- `fyp_v57_integrated.py`
- `main_app_v5_7.py`
- `fyp_server_control_v21.py`
- `fyp_server.py`
- `fyp_network.py`
- `fyp_security.py`
- `evaluation_engine.py`
- `evaluation_metrics.py`
- `evaluation_crypto_profile.py`
- `audio_processing.py`
- `lsb_steganography.py`
- `extract_message.py`
- `sender.py`
- `receiver.py`
- `test_steganography.py`
- `test_fyp_v6.py`

## Retained runtime/research data
- `audio/cover.wav` — exact carrier used by the canonical baseline run.
- `results/evaluation_v211/run_20261108_060015_38ec6b/` — 180 trials, 180 successes, 6 summary groups, 6 resource records, 18 CPU batch records.

## Important data-quality discovery
- The current `audio/cover.wav` is byte-for-byte a generated 440 Hz sine tone (5 seconds, mono, 44.1 kHz, 16-bit PCM), not a natural music recording.
- The run `run_20261108_194826_addf67` records a `cover_path` under `audio/received/akmal/` and its `cover_sha256` differs from `audio/cover.wav`. Its carrier was a previously received stego-WAV. It is a supplementary re-embedding experiment, not the same baseline condition.
- The older complete run `run_20261108_060015_38ec6b` uses the original `audio/cover.wav` hash and is therefore selected as the main clean-cover dataset in this package.
- `stage3_dashboard.py` was adjusted so automatic loading prefers only datasets whose carrier hash matches the current `audio/cover.wav`; other carrier experiments remain available through manual folder selection.

## Excluded from the clean package (original ZIP untouched)
- Two virtual environments: `.venv/` and `.venv_v6/` (about 312 MiB uncompressed combined).
- Old PyInstaller build output (`build/`, `dist/`) and old EXE/spec files.
- Bytecode/cache folders (`__pycache__/`, `.pytest_cache/`).
- Old alternative GUI/client files and one-off performance scripts.
- Older upgrade bundle, copied source snapshot, and patch/repair scripts.
- Generated WAVs and per-user received WAV files.
- Runtime state `fyp_v6_data/`, including SQLite account DB, TLS private key/certificate, stored message WAVs, and `server.pid`.

## Security note
Do not distribute `fyp_v6_data/` or `audio/received/`. The original ZIP contained a TLS private key, an account database, and user message audio. The clean package intentionally excludes them.

## Validation performed during this audit
- All 33 root Python source files in the original ZIP parsed/compiled successfully.
- Core import graph for the Stage 3 launcher was traced; all required modules are retained.
- `test_steganography.py`: 7 passed.
- `test_fyp_v6.py::test_two_modes_local_lsb`: 1 passed.
- Full TLS account-routing integration test did not complete within this audit environment, so no full-suite pass is claimed.
