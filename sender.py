
import socket
import hashlib
from pathlib import Path


# Network configuration
HOST = "192.168.0.149"
PORT = 5000

# Must match the receiver configuration
MAGIC = b"STG1"

CHUNK_SIZE = 65536
MAX_FILE_SIZE = 50 * 1024 * 1024


def calculate_sha256(file_path):
    """
    Calculate SHA-256 hash of the WAV file.
    This helps verify file integrity after transmission.
    """

    file_hash = hashlib.sha256()

    with open(file_path, "rb") as audio_file:

        while True:

            chunk = audio_file.read(CHUNK_SIZE)

            if not chunk:
                break

            file_hash.update(chunk)

    return file_hash.digest()


def receive_exact(connection, size):
    """
    Receive exactly the requested number of bytes.
    Used to read the receiver acknowledgement.
    """

    data = bytearray()

    while len(data) < size:

        chunk = connection.recv(size - len(data))

        if not chunk:
            raise ConnectionError(
                "Receiver disconnected before acknowledgement."
            )

        data.extend(chunk)

    return bytes(data)


def send_stego_audio(file_path):

    file_path = Path(file_path)

    # STEP 1: Check whether the file exists
    if not file_path.is_file():
        raise FileNotFoundError(
            f"Stego-audio file not found: {file_path}"
        )

    # STEP 2: Get the file size
    file_size = file_path.stat().st_size

    if not 0 < file_size <= MAX_FILE_SIZE:
        raise ValueError(
            "File size must be between 1 byte and 50 MiB."
        )

    # STEP 3: Calculate file SHA-256
    file_hash = calculate_sha256(file_path)

    print("================================")
    print("AUDIO STEGANOGRAPHY SENDER")
    print("================================")
    print("Selected file:", file_path.name)
    print("File size:", file_size, "bytes")
    print("Receiver IP:", HOST)
    print("Receiver port:", PORT)

    print("Connecting to receiver...")

    # STEP 4: Connect to the receiver TCP socket
    with socket.create_connection(
        (HOST, PORT),
        timeout=15
    ) as client_socket:

        client_socket.settimeout(30)

        print("Connected successfully!")

        # STEP 5: Send the transfer identifier
        client_socket.sendall(MAGIC)

        # STEP 6: Send the file size (8 bytes)
        client_socket.sendall(
            file_size.to_bytes(8, byteorder="big")
        )

        # STEP 7: Send the SHA-256 digest (32 bytes)
        client_socket.sendall(file_hash)

        print("Transmitting stego-audio...")

        bytes_sent = 0

        # STEP 8: Send file contents in chunks
        with open(file_path, "rb") as audio_file:

            while True:

                chunk = audio_file.read(CHUNK_SIZE)

                if not chunk:
                    break

                client_socket.sendall(chunk)

                bytes_sent += len(chunk)

        print("Bytes sent:", bytes_sent)

        # STEP 9: Wait for receiver acknowledgement
        print("Waiting for receiver confirmation...")

        response = receive_exact(client_socket, 2)

        # STEP 10: Verify receiver status
        if response == b"OK":

            print("================================")
            print("TRANSMISSION SUCCESSFUL")
            print("================================")
            print("File sent:", file_path.name)
            print("Receiver acknowledgement: OK")

        elif response == b"ER":

            raise RuntimeError(
                "Receiver rejected the transmitted file."
            )

        else:

            raise RuntimeError(
                "Unexpected receiver acknowledgement."
            )


if __name__ == "__main__":

    project_folder = Path(__file__).resolve().parent

    stego_audio = project_folder / "audio" / "stego.wav"

    try:
        send_stego_audio(stego_audio)

    except (OSError, ValueError, RuntimeError) as error:
        print("Sender error:", error)
