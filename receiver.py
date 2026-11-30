
import socket
import hashlib
from pathlib import Path

from extract_message import extract_message


# Network configuration
HOST = "192.168.0.149"
PORT = 5000

# Our TCP file transfer identifier
MAGIC = b"STG1"

# Maximum accepted file size: 50 MB
MAX_FILE_SIZE = 50 * 1024 * 1024


def receive_exact(connection, size):
    """
    Receive exactly the requested number of bytes.
    TCP may return data in smaller chunks.
    """
    data = bytearray()

    while len(data) < size:
        chunk = connection.recv(size - len(data))

        if not chunk:
            raise ConnectionError(
                "Connection closed before data was complete."
            )

        data.extend(chunk)

    return bytes(data)


def start_receiver():

    project_folder = Path(__file__).resolve().parent
    audio_folder = project_folder / "audio"

    audio_folder.mkdir(parents=True, exist_ok=True)

    received_file = audio_folder / "received_stego.wav"
    temporary_file = audio_folder / "received_stego.wav.part"

    # STEP 1: Create a TCP socket
    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as server_socket:

        server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        # STEP 2: Bind the socket to localhost
        server_socket.bind((HOST, PORT))

        # STEP 3: Listen for an incoming connection
        server_socket.listen(1)

        print("================================")
        print("AUDIO STEGANOGRAPHY RECEIVER")
        print("================================")
        print("Receiver started successfully!")
        print("IP Address:", HOST)
        print("Port:", PORT)
        print("Waiting for sender connection...")

        # STEP 4: Accept sender connection
        connection, address = server_socket.accept()

        with connection:

            connection.settimeout(30)

            print("Sender connected:", address)

            # STEP 5: Read transfer identifier
            identifier = receive_exact(connection, 4)

            if identifier != MAGIC:
                raise ValueError(
                    "Invalid TCP transfer identifier."
                )

            # STEP 6: Receive file size
            file_size = int.from_bytes(
                receive_exact(connection, 8),
                byteorder="big"
            )

            if not 0 < file_size <= MAX_FILE_SIZE:
                raise ValueError("Invalid file size.")

            # STEP 7: Receive expected SHA-256 digest
            expected_hash = receive_exact(connection, 32)

            print("Incoming file size:", file_size, "bytes")
            print("Receiving stego-audio...")

            remaining = file_size
            file_hash = hashlib.sha256()

            try:
                # STEP 8: Receive file in chunks
                with open(temporary_file, "wb") as output:

                    while remaining > 0:

                        chunk = connection.recv(
                            min(65536, remaining)
                        )

                        if not chunk:
                            raise ConnectionError(
                                "Incomplete file transmission."
                            )

                        output.write(chunk)
                        file_hash.update(chunk)

                        remaining -= len(chunk)

                # STEP 9: Verify received file integrity
                if file_hash.digest() != expected_hash:
                    raise ValueError(
                        "SHA-256 integrity check failed."
                    )

                print("File integrity: VERIFIED")

                # STEP 10: Extract the secret message
                print("Extracting hidden message...")

                secret_message = extract_message(
                    temporary_file
                )

                # STEP 11: Save verified stego-audio
                temporary_file.replace(received_file)

                # Acknowledge successful reception
                connection.sendall(b"OK")

                print("================================")
                print("TRANSMISSION SUCCESSFUL")
                print("================================")
                print("Saved file:", received_file.name)
                print("Secret message:", secret_message)

            except Exception:

                # Inform sender that processing failed
                try:
                    connection.sendall(b"ER")
                except OSError:
                    pass

                raise

            finally:
                # Remove any incomplete temporary file
                temporary_file.unlink(missing_ok=True)


if __name__ == "__main__":

    try:
        start_receiver()

    except (OSError, ValueError) as error:
        print("Receiver error:", error)
