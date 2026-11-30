
"""CSP650 RO3 evaluation engine - Stage 2.1.1.

Standalone command-line evaluation BEFORE GUI integration.

Pilot:
    python evaluation_engine.py --runs 3 --warmups 1

Final:
    python evaluation_engine.py --runs 30 --warmups 3

Requires:
    fyp_server_control_v21.py running.
    evaluation_crypto_profile.py from Stage 2.1.
    Evaluation upload and deletion support in fyp_network.py.
"""

import argparse
import contextlib
import csv
import getpass
import hashlib
import io
import json
import os
import platform
import random
import sys
import time
import uuid

from datetime import datetime
from pathlib import Path

import psutil

from audio_processing import read_wav
from extract_message import extract_message
from fyp_network import DEFAULT_PORT, HubClient
from fyp_server import DATA as SERVER_DATA
from lsb_steganography import HEADER_BYTES, embed_message

from evaluation_crypto_profile import (
    encrypt_text_profiled,
    decrypt_text_profiled,
)

from evaluation_metrics import (
    ProcessResourceMonitor,
    compare_audio_quality,
    exact_message_match,
    numeric_summary,
    throughput_mib_s,
)


BASE = Path(__file__).resolve().parent
COVER = BASE / "audio" / "cover.wav"
OUTPUT = BASE / "results" / "evaluation_v211"
SERVER_PID_FILE = SERVER_DATA / "server.pid"

MESSAGES = {
    "Short": "Hi bro",
    "Medium": "FYP performance test " * 25,
    "Long": "A" * 10000,
}

MODES = ("casual", "confidential")


# ================================================================
# CSV COLUMNS
# ================================================================

RUN_FIELDS = [
    "run_id", "trial_id", "timestamp", "network", "sender", "receiver",
    "mode", "message_category", "trial", "message_bytes", "payload_bytes",
    "embedded_bits", "wav_bytes", "encryption_ms", "encryption_kdf_ms",
    "aes_gcm_encrypt_ms", "base64_encode_ms", "embedding_ms", "extraction_ms",
    "decryption_ms", "decryption_kdf_ms", "aes_gcm_decrypt_ms",
    "base64_decode_ms", "utf8_decode_ms", "sender_processing_wall_ms",
    "receiver_processing_wall_ms", "upload_ms", "download_ms", "upload_mib_s",
    "download_mib_s", "tcp_total_ms", "end_to_end_ms", "mse", "snr_db",
    "psnr_db", "changed_samples", "changed_samples_pct", "total_samples",
    "max_sample_difference", "crc32_passed", "extraction_attempted",
    "sha256_verified", "aes_decryption_attempted", "aes_decryption_success",
    "exact_match", "accuracy_pct", "audio_quality_valid",
    "audio_quality_error", "success", "error", "cleanup_error",
    "hub_message_id",
]

RESOURCE_FIELDS = [
    "run_id", "mode", "message_category", "recorded_trials",
    "measurement_wall_ms", "ram_sample_interval_ms",
    "client_pid", "client_cpu_ms", "client_cpu_one_core_pct",
    "client_cpu_machine_pct", "client_baseline_ram_mib",
    "client_peak_ram_mib", "client_end_ram_mib", "client_ram_increase_mib",
    "client_ram_samples", "client_cpu_measurement_method",
    "server_pid", "server_cpu_ms", "server_cpu_one_core_pct",
    "server_cpu_machine_pct", "server_baseline_ram_mib",
    "server_peak_ram_mib", "server_end_ram_mib",
    "server_ram_increase_mib", "server_ram_samples",
    "server_cpu_measurement_method",
]

CPU_FIELDS = [
    "run_id", "mode", "message_category", "operation",
    "target_cpu_ms", "repetitions", "wall_ms", "process_cpu_ms",
    "average_cpu_ms_per_operation", "average_wall_ms_per_operation",
    "cpu_one_core_pct", "target_reached", "max_wall_reached", "error",
]

NUMERIC_FIELDS = [
    "message_bytes", "payload_bytes", "embedded_bits", "wav_bytes",
    "encryption_ms", "encryption_kdf_ms", "aes_gcm_encrypt_ms",
    "base64_encode_ms", "embedding_ms", "extraction_ms", "decryption_ms",
    "decryption_kdf_ms", "aes_gcm_decrypt_ms", "base64_decode_ms",
    "utf8_decode_ms", "sender_processing_wall_ms", "receiver_processing_wall_ms",
    "upload_ms", "download_ms", "upload_mib_s", "download_mib_s",
    "tcp_total_ms", "end_to_end_ms", "mse", "snr_db", "psnr_db",
    "changed_samples", "changed_samples_pct", "total_samples",
    "max_sample_difference",
]

_LSB_OUTPUT_LOCK = __import__("threading").Lock()


# ================================================================
# BASIC HELPERS
# ================================================================

def quiet_call(function, *args, **kwargs):
    """Suppress verbose output from original LSB functions."""
    with _LSB_OUTPUT_LOCK:
        with contextlib.redirect_stdout(io.StringIO()):
            return function(*args, **kwargs)


def sha256_file(path):
    digest = hashlib.sha256()

    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)

    return digest.hexdigest()


def get_verified_server_process(pid_file=SERVER_PID_FILE):
    """Read server.pid and verify PID, process creation time and role."""

    path = Path(pid_file)

    if not path.is_file():
        raise RuntimeError(
            "Verified server PID file not found. Start "
            "fyp_server_control_v21.py and click START SERVER."
        )

    try:
        record = json.loads(
            path.read_text(encoding="utf-8")
        )

        pid = int(record["pid"])
        expected_create_time = float(
            record["process_create_time"]
        )

        if record.get("role") != "fyp_tcp_hub_worker":
            raise ValueError(
                "PID file does not identify the FYP hub worker."
            )

        process = psutil.Process(pid)

        if (
            not process.is_running()
            or process.status() == psutil.STATUS_ZOMBIE
        ):
            raise RuntimeError(
                "The recorded server process is not running."
            )

        if abs(process.create_time() - expected_create_time) > 2.0:
            raise RuntimeError(
                "Server PID is stale or has been reused."
            )

        if int(record.get("port", -1)) != DEFAULT_PORT:
            raise RuntimeError(
                "Server PID file has an unexpected TCP port."
            )

        return process, record

    except (
        KeyError, TypeError, ValueError, OSError,
        psutil.Error, json.JSONDecodeError
    ) as exc:
        raise RuntimeError(
            f"Cannot verify server process: {exc}"
        ) from exc


def connect_or_create(host, port, username, password):
    """Log in, or register only if the account genuinely does not exist."""

    client = HubClient(host=host, port=port)

    try:
        client.login(username, password)
        return client, False

    except RuntimeError as exc:
        if "account does not exist" not in str(exc).lower():
            raise

    client.register(username, password)
    return client, True


# ================================================================
# CSV JOURNAL
# ================================================================

class CsvJournal:

    def __init__(self, path, fields):
        self.file = Path(path).open(
            "w",
            newline="",
            encoding="utf-8"
        )

        self.writer = csv.DictWriter(
            self.file,
            fieldnames=fields,
            extrasaction="ignore"
        )

        self.writer.writeheader()
        self.file.flush()

    def write(self, row):
        self.writer.writerow(row)
        self.file.flush()

    def close(self):
        self.file.close()


# ================================================================
# BATCH CPU BENCHMARK
# ================================================================

def measure_cpu_batch(
    operation,
    target_cpu_ms=1000.0,
    max_wall_seconds=20.0,
    max_repetitions=20000
):
    """Repeat an operation until accumulated process CPU reaches target.

    One warm-up operation is excluded from measurement.
    """

    operation()

    cpu_start = time.process_time_ns()
    wall_start = time.perf_counter_ns()

    repetitions = 0

    target_ns = int(target_cpu_ms * 1_000_000)
    max_wall_ns = int(max_wall_seconds * 1_000_000_000)

    while repetitions < max_repetitions:

        operation()
        repetitions += 1

        cpu_elapsed = time.process_time_ns() - cpu_start
        wall_elapsed = time.perf_counter_ns() - wall_start

        if cpu_elapsed >= target_ns:
            break

        if wall_elapsed >= max_wall_ns:
            break

    cpu_ns = time.process_time_ns() - cpu_start
    wall_ns = time.perf_counter_ns() - wall_start

    cpu_ms = cpu_ns / 1_000_000.0
    wall_ms = wall_ns / 1_000_000.0

    return {
        "target_cpu_ms": float(target_cpu_ms),
        "repetitions": repetitions,
        "wall_ms": wall_ms,
        "process_cpu_ms": cpu_ms,
        "average_cpu_ms_per_operation": (
            cpu_ms / repetitions if repetitions else None
        ),
        "average_wall_ms_per_operation": (
            wall_ms / repetitions if repetitions else None
        ),
        "cpu_one_core_pct": (
            100.0 * cpu_ns / wall_ns if wall_ns else None
        ),
        "target_reached": cpu_ns >= target_ns,
        "max_wall_reached": wall_ns >= max_wall_ns,
    }


# ================================================================
# ONE END-TO-END EXPERIMENTAL TRIAL
# ================================================================

def run_trial(
    run_id,
    mode,
    category,
    trial,
    plaintext,
    cover,
    stego_path,
    received_path,
    sender,
    receiver,
    aes_phrase,
    network
):
    """Execute one trial. Metadata and measurements stay separate."""

    trial_id = uuid.uuid4().hex

    stego = Path(stego_path)
    received = Path(received_path)

    stego.parent.mkdir(parents=True, exist_ok=True)
    received.parent.mkdir(parents=True, exist_ok=True)

    # Metadata is kept separately from the metric dictionary.
    metadata = {
        "run_id": run_id,
        "trial_id": trial_id,
        "timestamp": datetime.now().isoformat(timespec="milliseconds"),
        "network": network,
        "sender": sender.username,
        "receiver": receiver.username,
        "mode": mode,
        "message_category": category,
        "trial": trial,
        "message_bytes": len(plaintext.encode("utf-8")),
    }

    # Only measurement fields are initialized here.
    # This prevents blank metric fields from overwriting metadata.
    metrics = {
        field: None
        for field in RUN_FIELDS
        if field not in metadata
    }

    metrics.update({
        "crc32_passed": False,
        "extraction_attempted": False,
        "sha256_verified": False,
        "aes_decryption_attempted": False,
        "aes_decryption_success": None,
        "exact_match": False,
        "accuracy_pct": 0.0,
        "audio_quality_valid": False,
        "audio_quality_error": "Not yet calculated",
        "success": False,
        "error": "",
        "cleanup_error": "",
        "hub_message_id": "",
    })

    end_to_end_start = time.perf_counter_ns()

    try:

        # 1. ENCRYPTION, IF CONFIDENTIAL

        sender_start = time.perf_counter_ns()

        if mode == "confidential":

            payload, crypto = encrypt_text_profiled(
                plaintext,
                aes_phrase,
                sender.username,
                receiver.username
            )

            metrics["encryption_ms"] = crypto["encryption_total_ms"]
            metrics["encryption_kdf_ms"] = crypto["key_derivation_ms"]
            metrics["aes_gcm_encrypt_ms"] = crypto["aes_gcm_encrypt_ms"]
            metrics["base64_encode_ms"] = crypto["base64_encode_ms"]

        else:
            payload = plaintext

        metrics["payload_bytes"] = len(
            payload.encode("utf-8")
        )

        metrics["embedded_bits"] = (
            HEADER_BYTES + metrics["payload_bytes"]
        ) * 8

        # 2. LSB EMBEDDING

        embed_start = time.perf_counter_ns()

        quiet_call(
            embed_message,
            cover,
            stego,
            payload
        )

        metrics["embedding_ms"] = (
            time.perf_counter_ns() - embed_start
        ) / 1_000_000.0

        metrics["sender_processing_wall_ms"] = (
            time.perf_counter_ns() - sender_start
        ) / 1_000_000.0

        metrics["wav_bytes"] = stego.stat().st_size

        # 3. TCP UPLOAD

        upload = sender.upload(
            receiver.username,
            mode,
            stego,
            evaluation=True
        )

        message_id = upload["message_id"]

        metrics["hub_message_id"] = message_id
        metrics["upload_ms"] = upload["upload_ms"]

        metrics["upload_mib_s"] = throughput_mib_s(
            upload["size"],
            upload["upload_ms"]
        )

        # 4. TCP DOWNLOAD

        download = receiver.download(
            message_id,
            received
        )

        metrics["download_ms"] = download["download_ms"]

        metrics["download_mib_s"] = throughput_mib_s(
            download["size"],
            download["download_ms"]
        )

        original_sha = sha256_file(stego)

        metrics["sha256_verified"] = (
            download["sha256"] == original_sha
            and sha256_file(received) == original_sha
        )

        if not metrics["sha256_verified"]:
            raise ValueError(
                "Downloaded WAV failed SHA-256 verification."
            )

        # 5. LSB EXTRACTION

        receiver_start = time.perf_counter_ns()

        metrics["extraction_attempted"] = True

        extract_start = time.perf_counter_ns()

        extracted = quiet_call(
            extract_message,
            received
        )

        metrics["extraction_ms"] = (
            time.perf_counter_ns() - extract_start
        ) / 1_000_000.0

        # extract_message raises an exception if CRC32 fails.
        metrics["crc32_passed"] = True

        # 6. AES DECRYPTION, IF CONFIDENTIAL

        if mode == "confidential":

            metrics["aes_decryption_attempted"] = True

            recovered, crypto = decrypt_text_profiled(
                extracted,
                aes_phrase,
                sender.username,
                receiver.username
            )

            metrics["aes_decryption_success"] = True

            metrics["decryption_ms"] = crypto["decryption_total_ms"]
            metrics["decryption_kdf_ms"] = crypto["key_derivation_ms"]
            metrics["aes_gcm_decrypt_ms"] = crypto["aes_gcm_decrypt_ms"]
            metrics["base64_decode_ms"] = crypto["base64_decode_ms"]
            metrics["utf8_decode_ms"] = crypto["utf8_decode_ms"]

        else:
            recovered = extracted

        metrics["receiver_processing_wall_ms"] = (
            time.perf_counter_ns() - receiver_start
        ) / 1_000_000.0

        # 7. EXACT MESSAGE COMPARISON

        metrics["exact_match"] = exact_message_match(
            plaintext,
            recovered
        )

        metrics["accuracy_pct"] = (
            100.0 if metrics["exact_match"] else 0.0
        )

    except Exception as exc:

        metrics["error"] = (
            f"{type(exc).__name__}: {exc}"
        )

    # 8. END-TO-END TIME AND SUCCESS

    metrics["end_to_end_ms"] = (
        time.perf_counter_ns() - end_to_end_start
    ) / 1_000_000.0

    metrics["tcp_total_ms"] = (
        metrics["upload_ms"] + metrics["download_ms"]
        if (
            metrics["upload_ms"] is not None
            and metrics["download_ms"] is not None
        )
        else None
    )

    metrics["success"] = bool(
        metrics["exact_match"] is True
        and metrics["crc32_passed"] is True
        and metrics["sha256_verified"] is True
        and (
            mode == "casual"
            or metrics["aes_decryption_success"] is True
        )
    )

    # Metadata is merged LAST, preventing the original blank-column bug.
    row = {
        **metrics,
        **metadata
    }

    return row, stego, received


# ================================================================
# SUMMARY GENERATION
# ================================================================

def build_summary(rows, resource_rows, cpu_rows):

    groups = {}

    for row in rows:

        key = (
            row["mode"],
            row["message_category"]
        )

        groups.setdefault(key, []).append(row)

    resource_lookup = {
        (row["mode"], row["message_category"]): row
        for row in resource_rows
    }

    cpu_lookup = {}

    for row in cpu_rows:

        key = (
            row["mode"],
            row["message_category"]
        )

        cpu_lookup.setdefault(key, []).append(row)

    summary_rows = []

    for (mode, category), group in sorted(groups.items()):

        summary = {
            "mode": mode,
            "message_category": category,
            "recorded_trials": len(group),

            "successful_trials": sum(
                row.get("success") is True
                for row in group
            ),

            "failed_trials": sum(
                row.get("success") is not True
                for row in group
            ),

            "extraction_accuracy_pct": (
                100.0
                * sum(row.get("exact_match") is True for row in group)
                / len(group)
            ),

            "crc32_success_pct": (
                100.0
                * sum(row.get("crc32_passed") is True for row in group)
                / len(group)
            ),

            "sha256_success_pct": (
                100.0
                * sum(row.get("sha256_verified") is True for row in group)
                / len(group)
            ),
        }

        aes_rows = [
            row for row in group
            if row.get("aes_decryption_attempted") is True
        ]

        summary["aes_decryption_success_pct"] = (
            100.0
            * sum(
                row.get("aes_decryption_success") is True
                for row in aes_rows
            )
            / len(aes_rows)
            if aes_rows else None
        )

        # Mean, SD, median, Q1, Q3, IQR and outlier count.

        for field in NUMERIC_FIELDS:

            stats = numeric_summary(
                row.get(field)
                for row in group
            )

            for stat_name, value in stats.items():
                summary[f"{field}_{stat_name}"] = value

        # Condition-level client/server resources.

        resource = resource_lookup.get(
            (mode, category),
            {}
        )

        for key, value in resource.items():

            if key not in (
                "run_id",
                "mode",
                "message_category"
            ):
                summary[f"condition_{key}"] = value

        # Separate CPU batch results.

        for batch in cpu_lookup.get(
            (mode, category),
            []
        ):

            prefix = f"cpu_batch_{batch['operation']}"

            for key in (
                "repetitions",
                "wall_ms",
                "process_cpu_ms",
                "average_cpu_ms_per_operation",
                "average_wall_ms_per_operation",
                "cpu_one_core_pct",
                "target_reached",
                "max_wall_reached",
                "error",
            ):

                summary[f"{prefix}_{key}"] = batch.get(key)

        summary_rows.append(summary)

    return summary_rows


# ================================================================
# MAIN EVALUATION FUNCTION
# ================================================================

def run_evaluation(
    sender,
    receiver,
    aes_phrase,
    *,
    cover=COVER,
    runs=3,
    warmups=1,
    output_root=OUTPUT,
    network="localhost",
    progress=None,
    cancel_event=None,
    seed=65021,
    cpu_target_ms=1000.0,
    cpu_max_wall_seconds=20.0
):
    """Run all six conditions and save correctly labelled datasets."""

    cover = Path(cover).resolve()

    if not cover.is_file():
        raise FileNotFoundError(
            f"Cover WAV not found: {cover}"
        )

    if (
        sender.username != "eval_sender"
        or receiver.username != "eval_receiver"
    ):
        raise ValueError(
            "Use dedicated eval_sender and eval_receiver accounts."
        )

    if not isinstance(aes_phrase, str) or len(aes_phrase) < 12:
        raise ValueError(
            "AES passphrase must contain at least 12 characters."
        )

    if not 1 <= runs <= 1000 or not 0 <= warmups <= 20:
        raise ValueError(
            "Runs must be 1-1000 and warm-ups 0-20."
        )

    # Verify evaluation support in the current network module.

    import inspect

    if "evaluation" not in inspect.signature(sender.upload).parameters:
        raise RuntimeError(
            "Your fyp_network.py is missing upload(..., evaluation=False). "
            "Reapply the Stage 2 evaluation patch."
        )

    if not hasattr(sender, "delete_evaluation_message"):
        raise RuntimeError(
            "HubClient is missing delete_evaluation_message(). "
            "Reapply the Stage 2 evaluation patch."
        )

    if receiver.username not in sender.users():
        raise RuntimeError(
            "eval_receiver is not visible to eval_sender."
        )

    # Identify the actual isolated server process.

    server_process, server_record = get_verified_server_process()

    samples, audio_info = read_wav(cover)

    if audio_info["sample_width"] != 2:
        raise ValueError(
            "Evaluation requires 16-bit PCM WAV."
        )

    run_id = (
        datetime.now().strftime("run_%Y%m%d_%H%M%S")
        + "_"
        + uuid.uuid4().hex[:6]
    )

    folder = Path(output_root) / run_id
    temp = folder / "temp"
    failed_dir = folder / "failed_samples"

    temp.mkdir(
        parents=True,
        exist_ok=True
    )

    metadata = {
        "run_id": run_id,
        "created_at": datetime.now().isoformat(),

        "network": network,

        "server_host": sender.host,
        "server_port": sender.port,

        "server_pid": server_process.pid,
        "server_process_create_time": server_process.create_time(),
        "server_role": server_record.get("role"),

        "sender_account": sender.username,
        "receiver_account": receiver.username,

        "cover_path": str(cover),
        "cover_bytes": cover.stat().st_size,
        "cover_sha256": sha256_file(cover),

        "audio_info": audio_info,
        "audio_samples": int(samples.size),

        "audio_duration_seconds": (
            audio_info["total_frames"]
            / audio_info["sample_rate"]
        ),

        "runs_per_condition": runs,
        "warmups_per_condition": warmups,

        "message_utf8_bytes": {
            key: len(value.encode("utf-8"))
            for key, value in MESSAGES.items()
        },

        "python_version": sys.version,
        "platform": platform.platform(),

        "logical_cpu_count": psutil.cpu_count(logical=True),

        "ram_sample_interval_ms": 20.0,

        "cpu_batch_target_ms": cpu_target_ms,
        "cpu_batch_max_wall_seconds": cpu_max_wall_seconds,

        "cpu_batch_note": (
            "CPU batches repeat operations until accumulated process "
            "CPU reaches the target or the time/repetition limit is reached. "
            "They are reported separately from end-to-end trial timings."
        ),

        "tcp_measurement_note": (
            "HubClient upload/download times are application-level TLS/TCP "
            "transaction times, including connection setup and transfer. "
            "They are not pure network-link latency."
        ),

        "outlier_method": (
            "Tukey 1.5 x IQR; outliers are flagged but not removed."
        ),

        "condition_order_seed": seed,

        "passwords_and_aes_passphrase_saved": False,
    }

    (folder / "experiment_metadata.json").write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8"
    )

    # Four separate result files.

    run_csv = CsvJournal(
        folder / "evaluation_runs.csv",
        RUN_FIELDS
    )

    resource_csv = CsvJournal(
        folder / "evaluation_resources.csv",
        RESOURCE_FIELDS
    )

    cpu_csv = CsvJournal(
        folder / "evaluation_cpu_batches.csv",
        CPU_FIELDS
    )

    all_rows = []
    resource_rows = []
    cpu_rows = []

    done = 0

    conditions = [
        (mode, category, message)
        for category, message in MESSAGES.items()
        for mode in MODES
    ]

    random.Random(seed).shuffle(conditions)

    total = len(conditions) * (runs + warmups)

    def report(text):

        if progress:
            progress(done, total, text)
        else:
            print(
                f"[{done}/{total}] {text}",
                flush=True
            )

    client_process = psutil.Process(os.getpid())

    try:

        for mode, category, plaintext in conditions:

            # Prepare a stable payload for the CPU benchmark.

            if mode == "confidential":

                cpu_payload, _ = encrypt_text_profiled(
                    plaintext,
                    aes_phrase,
                    sender.username,
                    receiver.username
                )

            else:
                cpu_payload = plaintext

            # ----------------------------------------------------
            # WARM-UP TRIALS
            # ----------------------------------------------------

            for warmup_index in range(1, warmups + 1):

                if (
                    cancel_event is not None
                    and cancel_event.is_set()
                ):
                    raise InterruptedError(
                        "Evaluation cancelled."
                    )

                warm_id = uuid.uuid4().hex

                warm_row, warm_stego, warm_received = run_trial(
                    run_id,
                    mode,
                    category,
                    warmup_index,
                    plaintext,
                    cover,
                    temp / f"warm_{warm_id}_stego.wav",
                    temp / f"warm_{warm_id}_received.wav",
                    sender,
                    receiver,
                    aes_phrase,
                    network
                )

                if warm_row.get("hub_message_id"):

                    try:
                        sender.delete_evaluation_message(
                            warm_row["hub_message_id"]
                        )

                    except Exception as exc:
                        print(
                            f"WARNING: warm-up cleanup failed: {exc}",
                            flush=True
                        )

                warm_stego.unlink(missing_ok=True)
                warm_received.unlink(missing_ok=True)

                done += 1

                report(
                    f"Warm-up {category}/{mode}: "
                    f"{'PASS' if warm_row['success'] else 'FAIL'}"
                )

            # ----------------------------------------------------
            # CONDITION-LEVEL RESOURCE MONITOR
            # ----------------------------------------------------

            condition_monitor = ProcessResourceMonitor(
                {
                    "client": client_process,
                    "server": server_process
                },
                interval=0.02
            )

            condition_monitor.start()

            condition_rows = []
            condition_files = []

            try:

                for trial_index in range(1, runs + 1):

                    if (
                        cancel_event is not None
                        and cancel_event.is_set()
                    ):
                        raise InterruptedError(
                            "Evaluation cancelled."
                        )

                    trial_id = uuid.uuid4().hex

                    row, stego, received = run_trial(
                        run_id,
                        mode,
                        category,
                        trial_index,
                        plaintext,
                        cover,
                        temp / f"{trial_id}_stego.wav",
                        temp / f"{trial_id}_received.wav",
                        sender,
                        receiver,
                        aes_phrase,
                        network
                    )

                    condition_rows.append(row)

                    condition_files.append(
                        (row, stego, received)
                    )

                    done += 1

                    status = (
                        "PASS"
                        if row["success"]
                        else "FAIL"
                    )

                    report(
                        f"{status}: {category}/{mode}/trial {trial_index}"
                    )

            finally:

                # Always stop the monitor, even if a trial fails.
                resources = condition_monitor.stop()

            resource_row = {
                "run_id": run_id,
                "mode": mode,
                "message_category": category,
                "recorded_trials": len(condition_rows),
                **resources
            }

            resource_rows.append(resource_row)
            resource_csv.write(resource_row)

            # ----------------------------------------------------
            # AUDIO FIDELITY AND MESSAGE CLEANUP
            # ----------------------------------------------------

            # Audio quality and deletion are outside the resource
            # measurement window.

            for row, stego, received in condition_files:

                if stego.is_file():

                    try:

                        fidelity = compare_audio_quality(
                            cover,
                            stego
                        )

                        row.update(fidelity)

                        row["audio_quality_valid"] = True
                        row["audio_quality_error"] = ""

                    except Exception as exc:

                        row["audio_quality_valid"] = False

                        row["audio_quality_error"] = (
                            f"{type(exc).__name__}: {exc}"
                        )

                else:

                    row["audio_quality_valid"] = False
                    row["audio_quality_error"] = (
                        "Stego WAV not found."
                    )

                if row["success"]:

                    stego.unlink(missing_ok=True)
                    received.unlink(missing_ok=True)

                else:

                    failed_dir.mkdir(
                        parents=True,
                        exist_ok=True
                    )

                    if stego.exists():
                        stego.replace(
                            failed_dir / f"{row['trial_id']}_stego.wav"
                        )

                    if received.exists():
                        received.replace(
                            failed_dir / f"{row['trial_id']}_received.wav"
                        )

                if row.get("hub_message_id"):

                    try:

                        sender.delete_evaluation_message(
                            row["hub_message_id"]
                        )

                    except Exception as exc:

                        row["cleanup_error"] = (
                            f"{type(exc).__name__}: {exc}"
                        )

                all_rows.append(row)
                run_csv.write(row)

            # ----------------------------------------------------
            # REPEATED CPU BATCH BENCHMARKS
            # ----------------------------------------------------

            # These measurements are separate from normal trial times.

            cpu_stego = temp / f"cpu_{mode}_{category}_stego.wav"

            cpu_stego.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            def save_cpu_record(operation_name, operation):

                try:

                    measured = measure_cpu_batch(
                        operation,
                        target_cpu_ms=cpu_target_ms,
                        max_wall_seconds=cpu_max_wall_seconds
                    )

                    record = {
                        "run_id": run_id,
                        "mode": mode,
                        "message_category": category,
                        "operation": operation_name,
                        **measured,
                        "error": ""
                    }

                except Exception as exc:

                    record = {
                        "run_id": run_id,
                        "mode": mode,
                        "message_category": category,
                        "operation": operation_name,
                        "target_cpu_ms": cpu_target_ms,
                        "repetitions": 0,
                        "wall_ms": None,
                        "process_cpu_ms": None,
                        "average_cpu_ms_per_operation": None,
                        "average_wall_ms_per_operation": None,
                        "cpu_one_core_pct": None,
                        "target_reached": False,
                        "max_wall_reached": False,
                        "error": f"{type(exc).__name__}: {exc}"
                    }

                cpu_rows.append(record)
                cpu_csv.write(record)

            if mode == "confidential":

                save_cpu_record(
                    "encryption_total",
                    lambda: encrypt_text_profiled(
                        plaintext,
                        aes_phrase,
                        sender.username,
                        receiver.username
                    )
                )

            save_cpu_record(
                "lsb_embedding",
                lambda: quiet_call(
                    embed_message,
                    cover,
                    cpu_stego,
                    cpu_payload
                )
            )

            if cpu_stego.is_file():

                save_cpu_record(
                    "lsb_extraction",
                    lambda: quiet_call(
                        extract_message,
                        cpu_stego
                    )
                )

            if mode == "confidential":

                save_cpu_record(
                    "decryption_total",
                    lambda: decrypt_text_profiled(
                        cpu_payload,
                        aes_phrase,
                        sender.username,
                        receiver.username
                    )
                )

            cpu_stego.unlink(missing_ok=True)

        # --------------------------------------------------------
        # SUMMARY
        # --------------------------------------------------------

        summary_rows = build_summary(
            all_rows,
            resource_rows,
            cpu_rows
        )

        summary_path = folder / "evaluation_summary.csv"

        if summary_rows:

            with summary_path.open(
                "w",
                newline="",
                encoding="utf-8"
            ) as output_file:

                writer = csv.DictWriter(
                    output_file,
                    fieldnames=list(dict.fromkeys(
                        key
                        for summary_row in summary_rows
                        for key in summary_row.keys()
                    ))
                )

                writer.writeheader()
                writer.writerows(summary_rows)

        metadata["completed_at"] = datetime.now().isoformat()

        metadata["recorded_trials"] = len(all_rows)

        metadata["successful_trials"] = sum(
            row.get("success") is True
            for row in all_rows
        )

        metadata["failed_trials"] = sum(
            row.get("success") is not True
            for row in all_rows
        )

        metadata["resource_conditions"] = len(resource_rows)
        metadata["cpu_batch_records"] = len(cpu_rows)
        metadata["summary_groups"] = len(summary_rows)

        (folder / "experiment_metadata.json").write_text(
            json.dumps(metadata, indent=2),
            encoding="utf-8"
        )

        return {
            "run_id": run_id,
            "folder": folder,
            "rows": all_rows,
            "summary": summary_rows,
            "resources": resource_rows,
            "cpu_batches": cpu_rows,
            "successful_trials": metadata["successful_trials"],
            "failed_trials": metadata["failed_trials"]
        }

    finally:

        run_csv.close()
        resource_csv.close()
        cpu_csv.close()

        try:
            temp.rmdir()
        except OSError:
            pass


# ================================================================
# COMMAND-LINE ENTRY POINT
# ================================================================

def prompt_password(label, minimum):

    while True:

        value = getpass.getpass(label)

        if len(value) >= minimum:
            return value

        print(
            f"Please enter at least {minimum} characters."
        )


def main():

    parser = argparse.ArgumentParser(
        description="CSP650 RO3 Stage 2.1.1 evaluation engine"
    )

    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--cover", default=str(COVER))
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--seed", type=int, default=65021)

    parser.add_argument(
        "--cpu-target-ms",
        type=float,
        default=1000.0
    )

    parser.add_argument(
        "--cpu-max-wall",
        type=float,
        default=20.0
    )

    args = parser.parse_args()

    print(
        "CSP650 RO3 Stage 2.1.1: LSB-only vs AES-GCM + LSB"
    )

    print(
        f"Hub: {args.host}:{args.port} | Cover: {args.cover}"
    )

    print(
        f"Recorded runs: {args.runs} per condition "
        f"| Warm-ups: {args.warmups}"
    )

    server_process, server_record = get_verified_server_process()

    print(
        f"Verified isolated server PID: {server_process.pid} "
        f"({server_record['role']})"
    )

    sender_password = prompt_password(
        "Password for eval_sender (10+ chars; create if missing): ",
        10
    )

    receiver_password = prompt_password(
        "Password for eval_receiver (10+ chars; create if missing): ",
        10
    )

    aes_phrase = prompt_password(
        "Shared AES evaluation passphrase (12+ chars): ",
        12
    )

    if aes_phrase != getpass.getpass(
        "Confirm AES passphrase: "
    ):

        print("AES passphrases do not match.")
        return 2

    sender = None
    receiver = None

    try:

        sender, sender_created = connect_or_create(
            args.host,
            args.port,
            "eval_sender",
            sender_password
        )

        receiver, receiver_created = connect_or_create(
            args.host,
            args.port,
            "eval_receiver",
            receiver_password
        )

        print(
            "eval_sender:",
            "created" if sender_created else "logged in"
        )

        print(
            "eval_receiver:",
            "created" if receiver_created else "logged in"
        )

        result = run_evaluation(
            sender,
            receiver,
            aes_phrase,
            cover=args.cover,
            runs=args.runs,
            warmups=args.warmups,
            network=(
                "localhost"
                if args.host in ("127.0.0.1", "localhost")
                else "remote"
            ),
            seed=args.seed,
            cpu_target_ms=args.cpu_target_ms,
            cpu_max_wall_seconds=args.cpu_max_wall
        )

        print("\nEVALUATION FINISHED")

        print("Results:", result["folder"])
        print("Successful:", result["successful_trials"])
        print("Failed:", result["failed_trials"])
        print("Summary groups:", len(result["summary"]))
        print("Resource condition records:", len(result["resources"]))
        print("CPU batch records:", len(result["cpu_batches"]))

        return 0

    except KeyboardInterrupt:

        print("\nEvaluation interrupted.")
        return 130

    except Exception as exc:

        print(
            f"\nEVALUATION ERROR: "
            f"{type(exc).__name__}: {exc}"
        )

        return 1

    finally:

        for client in (receiver, sender):

            if client:

                try:
                    client.logout()
                except Exception:
                    pass


if __name__ == "__main__":
    raise SystemExit(main())
