
"""Isolated Stage 3 evaluation worker.

The GUI sends one JSON configuration line through stdin.
Credentials are not saved to disk or placed in process command arguments.

Subsequent stdin messages can request graceful cancellation.
"""

import json
import sys
import threading

from evaluation_engine import connect_or_create, run_evaluation
from fyp_network import DEFAULT_PORT


_OUTPUT_LOCK = threading.Lock()


def emit(event, **payload):

    message = {
        "event": event,
        **payload
    }

    with _OUTPUT_LOCK:

        sys.stdout.write(
            json.dumps(message, ensure_ascii=False) + "\n"
        )

        sys.stdout.flush()


def main():

    first_line = sys.stdin.readline()

    if not first_line:

        emit(
            "failed",
            message="Missing evaluation configuration."
        )

        return 2

    try:

        config = json.loads(first_line)

    except json.JSONDecodeError as exc:

        emit(
            "failed",
            message=f"Invalid evaluation configuration: {exc}"
        )

        return 2

    cancel_event = threading.Event()

    # Listen for cancellation commands from the GUI.

    def watch_commands():

        for line in sys.stdin:

            try:
                command = json.loads(line)

            except json.JSONDecodeError:
                continue

            if command.get("event") == "cancel":

                cancel_event.set()

                emit(
                    "log",
                    message="Cancellation request received by evaluation worker."
                )

                return

    threading.Thread(
        target=watch_commands,
        name="Stage3-Cancel-Listener",
        daemon=True,
    ).start()

    sender = None
    receiver = None

    try:

        host = str(
            config.get("host", "127.0.0.1")
        )

        port = int(
            config.get("port", DEFAULT_PORT)
        )

        # Authenticate or create dedicated evaluation accounts.

        sender, sender_created = connect_or_create(
            host,
            port,
            "eval_sender",
            config["sender_password"],
        )

        receiver, receiver_created = connect_or_create(
            host,
            port,
            "eval_receiver",
            config["receiver_password"],
        )

        emit(
            "log",
            message=(
                "eval_sender "
                + ("created" if sender_created else "logged in")
                + "; eval_receiver "
                + ("created" if receiver_created else "logged in")
            ),
        )

        # Execute the actual validated Stage 2.1.1 engine.

        result = run_evaluation(
            sender,
            receiver,
            config["aes_phrase"],
            cover=config["cover"],
            runs=int(config["runs"]),
            warmups=int(config["warmups"]),
            output_root=config["output_root"],
            network=config.get("network", "localhost"),
            seed=int(config.get("seed", 65021)),
            cpu_target_ms=float(
                config.get("cpu_target_ms", 1000.0)
            ),
            cpu_max_wall_seconds=float(
                config.get("cpu_max_wall_seconds", 20.0)
            ),
            cancel_event=cancel_event,
            progress=lambda done, total, detail: emit(
                "progress",
                done=done,
                total=total,
                detail=detail
            ),
        )

        emit(
            "completed",
            folder=str(result["folder"]),
            successful_trials=result["successful_trials"],
            failed_trials=result["failed_trials"],
        )

        return 0

    except InterruptedError as exc:

        emit(
            "cancelled",
            message=str(exc)
        )

        return 130

    except Exception as exc:

        emit(
            "failed",
            message=f"{type(exc).__name__}: {exc}"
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
