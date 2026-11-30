
import zlib
from pathlib import Path

import numpy as np

from audio_processing import read_wav
from lsb_steganography import MAGIC, HEADER_BYTES


def extract_message(stego_path):
    """
    Extract a hidden UTF-8 message from a
    16-bit PCM WAV file using 1-bit LSB.
    """

    # STEP 1: Read stego-audio samples
    samples, info = read_wav(stego_path)

    # STEP 2: Read the 12-byte header
    header_bits_count = HEADER_BYTES * 8

    if len(samples) < header_bits_count:
        raise ValueError("Audio is too short for the header.")

    header_bits = (
        samples[:header_bits_count] & 1
    ).astype(np.uint8)

    header = np.packbits(
        header_bits, bitorder="big"
    ).tobytes()

    # STEP 3: Verify the file identifier
    if header[:4] != MAGIC:
        raise ValueError(
            "No valid ASG1 hidden message found."
        )

    # STEP 4: Read message length and checksum
    message_length = int.from_bytes(
        header[4:8], byteorder="big"
    )

    expected_checksum = int.from_bytes(
        header[8:12], byteorder="big"
    )

    # STEP 5: Calculate required number of bits
    message_bits_count = message_length * 8

    total_bits = (
        header_bits_count + message_bits_count
    )

    if total_bits > len(samples):
        raise ValueError(
            "Hidden message length exceeds audio capacity."
        )

    # STEP 6: Extract message bits
    message_bits = (
        samples[header_bits_count:total_bits] & 1
    ).astype(np.uint8)

    # STEP 7: Convert binary bits back to bytes
    message_bytes = np.packbits(
        message_bits, bitorder="big"
    ).tobytes()

    # STEP 8: Verify message integrity
    actual_checksum = zlib.crc32(message_bytes)

    if actual_checksum != expected_checksum:
        raise ValueError(
            "CRC32 check failed. Message may be corrupted."
        )

    # STEP 9: Decode the original text
    try:
        secret_message = message_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(
            "Extracted message is not valid UTF-8."
        ) from error

    print("LSB extraction completed successfully!")
    print("Received file:", Path(stego_path).name)
    print("Message size:", message_length, "bytes")
    print("CRC32 integrity check: PASSED")
    print("Recovered message:", secret_message)

    return secret_message


if __name__ == "__main__":

    project_folder = Path(__file__).resolve().parent

    stego_audio = project_folder / "audio" / "stego.wav"

    original_message = "Hello Akmal"

    recovered_message = extract_message(stego_audio)

    # STEP 10: Compare recovered message with original
    if recovered_message == original_message:
        print("Message comparison: PASSED")
        print("Extraction accuracy: 100%")
    else:
        print("Message comparison: FAILED")
        print("Original:", original_message)
        print("Recovered:", recovered_message)
