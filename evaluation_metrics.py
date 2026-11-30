
"""CSP650 RO3 measurement helpers - Stage 2.1.1."""

import math
import statistics
import threading
import time

import psutil

from audio_processing import read_wav

MIB = 1024 ** 2
PCM16_PEAK = 32768.0


def compare_audio_quality(original_path, stego_path):
    """Compare matching 16-bit PCM WAV files."""

    original, original_info = read_wav(original_path)
    stego, stego_info = read_wav(stego_path)

    if original_info != stego_info or original.shape != stego.shape:
        raise ValueError(
            "Original and stego WAV properties must match."
        )

    if original.size == 0:
        raise ValueError("WAV contains no audio samples.")

    a = original.astype("float64")
    b = stego.astype("float64")
    noise = a - b

    mse = float((noise * noise).mean())
    signal_power = float((a * a).mean())

    if mse == 0:
        snr_db = float("inf") if signal_power > 0 else None
        psnr_db = float("inf")
    else:
        snr_db = (
            10.0 * math.log10(signal_power / mse)
            if signal_power > 0 else None
        )

        psnr_db = 10.0 * math.log10(
            (PCM16_PEAK ** 2) / mse
        )

    difference = (
        original.astype("int32")
        - stego.astype("int32")
    )

    changed = int((difference != 0).sum())

    return {
        "mse": mse,
        "snr_db": snr_db,
        "psnr_db": psnr_db,
        "changed_samples": changed,
        "changed_samples_pct": (
            100.0 * changed / int(original.size)
        ),
        "total_samples": int(original.size),
        "max_sample_difference": int(abs(difference).max()),
    }


def exact_message_match(original, recovered):
    """Compare exact UTF-8 bytes."""

    return (
        isinstance(original, str)
        and isinstance(recovered, str)
        and original.encode("utf-8") == recovered.encode("utf-8")
    )


def throughput_mib_s(size_bytes, elapsed_ms):

    if elapsed_ms is None or elapsed_ms <= 0:
        return None

    return (
        (float(size_bytes) / MIB)
        / (float(elapsed_ms) / 1000.0)
    )


def percentile(values, p):
    """Linear-interpolated percentile."""

    if not values:
        return None

    ordered = sorted(float(v) for v in values)

    if len(ordered) == 1:
        return ordered[0]

    position = (len(ordered) - 1) * (float(p) / 100.0)

    lower = int(math.floor(position))
    upper = int(math.ceil(position))

    if lower == upper:
        return ordered[lower]

    fraction = position - lower

    return (
        ordered[lower]
        + (ordered[upper] - ordered[lower]) * fraction
    )


def numeric_summary(values):
    """Calculate descriptive statistics and Tukey outlier counts.

    Outliers are flagged but are never automatically removed.
    """

    clean = []

    for value in values:
        try:
            number = float(value)

            if math.isfinite(number):
                clean.append(number)

        except (TypeError, ValueError):
            continue

    if not clean:
        return {
            "n": 0,
            "mean": None,
            "sd": None,
            "median": None,
            "q1": None,
            "q3": None,
            "iqr": None,
            "min": None,
            "max": None,
            "outlier_count": 0,
            "outlier_pct": None,
        }

    q1 = percentile(clean, 25)
    q3 = percentile(clean, 75)
    iqr = q3 - q1

    lower_fence = q1 - 1.5 * iqr
    upper_fence = q3 + 1.5 * iqr

    outliers = [
        value for value in clean
        if value < lower_fence or value > upper_fence
    ]

    return {
        "n": len(clean),
        "mean": statistics.mean(clean),
        "sd": (
            statistics.stdev(clean)
            if len(clean) > 1 else 0.0
        ),
        "median": statistics.median(clean),
        "q1": q1,
        "q3": q3,
        "iqr": iqr,
        "min": min(clean),
        "max": max(clean),
        "outlier_count": len(outliers),
        "outlier_pct": 100.0 * len(outliers) / len(clean),
    }


class ProcessResourceMonitor:
    """Condition-level CPU and RAM monitoring.

    Client:
        Uses time.process_time_ns() for high-resolution CPU timing.

    Server:
        Uses psutil cumulative process CPU time.

    RAM:
        Records baseline, sampled peak and final RSS.
    """

    def __init__(self, processes, interval=0.02):

        self.processes = {
            key: value
            for key, value in processes.items()
            if value is not None
        }

        self.interval = float(interval)

        self.stop_event = threading.Event()

        self.started_ns = None
        self.cpu_start = {}
        self.baseline = {}
        self.peak = {}

        self.sample_count = {
            key: 0 for key in self.processes
        }

        self.thread = None

    @staticmethod
    def _rss(process):

        try:
            return process.memory_info().rss

        except (psutil.Error, OSError):
            return None

    @staticmethod
    def _psutil_cpu_seconds(process):

        try:
            values = process.cpu_times()

            return float(
                values.user + values.system
            )

        except (psutil.Error, OSError):
            return None

    def start(self):

        self.started_ns = time.perf_counter_ns()

        current_pid = psutil.Process().pid

        for name, process in self.processes.items():

            if process.pid == current_pid:

                self.cpu_start[name] = (
                    "process_time_ns",
                    time.process_time_ns()
                )

            else:

                self.cpu_start[name] = (
                    "psutil_process_cpu_times",
                    self._psutil_cpu_seconds(process)
                )

            rss = self._rss(process)

            self.baseline[name] = rss
            self.peak[name] = rss

        self.thread = threading.Thread(
            target=self._sample,
            daemon=True
        )

        self.thread.start()

    def _sample(self):

        while not self.stop_event.wait(self.interval):

            for name, process in self.processes.items():

                rss = self._rss(process)

                if rss is not None:

                    previous = self.peak.get(name)

                    self.peak[name] = (
                        rss if previous is None
                        else max(previous, rss)
                    )

                    self.sample_count[name] += 1

    def stop(self):

        if self.started_ns is None:
            raise RuntimeError(
                "Resource monitor was not started."
            )

        wall_ns = max(
            0,
            time.perf_counter_ns() - self.started_ns
        )

        self.stop_event.set()

        if self.thread is not None:
            self.thread.join(timeout=max(1.0, self.interval * 5))

        wall_seconds = wall_ns / 1_000_000_000.0

        logical_cpus = (
            psutil.cpu_count(logical=True) or 1
        )

        result = {
            "measurement_wall_ms": wall_ns / 1_000_000.0,
            "ram_sample_interval_ms": self.interval * 1000.0,
        }

        for name, process in self.processes.items():

            kind, start_value = self.cpu_start.get(
                name,
                (None, None)
            )

            cpu_seconds = None

            if kind == "process_time_ns" and start_value is not None:

                cpu_seconds = max(
                    0,
                    time.process_time_ns() - start_value
                ) / 1_000_000_000.0

            elif (
                kind == "psutil_process_cpu_times"
                and start_value is not None
            ):

                end_value = self._psutil_cpu_seconds(process)

                if end_value is not None:
                    cpu_seconds = max(
                        0.0,
                        end_value - start_value
                    )

            rss_end = self._rss(process)
            peak = self.peak.get(name)

            if rss_end is not None:
                peak = (
                    rss_end if peak is None
                    else max(peak, rss_end)
                )

            baseline = self.baseline.get(name)

            cpu_ms = (
                cpu_seconds * 1000.0
                if cpu_seconds is not None
                else None
            )

            one_core_pct = (
                100.0 * cpu_seconds / wall_seconds
                if cpu_seconds is not None and wall_seconds > 0
                else None
            )

            result.update({

                f"{name}_pid": process.pid,

                f"{name}_cpu_ms": cpu_ms,

                f"{name}_cpu_one_core_pct": one_core_pct,

                f"{name}_cpu_machine_pct": (
                    one_core_pct / logical_cpus
                    if one_core_pct is not None
                    else None
                ),

                f"{name}_baseline_ram_mib": (
                    baseline / MIB
                    if baseline is not None else None
                ),

                f"{name}_peak_ram_mib": (
                    peak / MIB
                    if peak is not None else None
                ),

                f"{name}_end_ram_mib": (
                    rss_end / MIB
                    if rss_end is not None else None
                ),

                f"{name}_ram_increase_mib": (
                    max(0, peak - baseline) / MIB
                    if peak is not None and baseline is not None
                    else None
                ),

                f"{name}_ram_samples": (
                    self.sample_count.get(name, 0)
                ),

                f"{name}_cpu_measurement_method": kind,
            })

        return result
