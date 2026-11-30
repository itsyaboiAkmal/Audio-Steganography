
import wave
import zlib
from pathlib import Path

import numpy as np

from audio_processing import read_wav


# Identifier for our steganography format
MAGIC = b"ASG1"

# Header = 4 bytes identifier + 4 bytes length
#          + 4 bytes checksum
HEADER_BYTES = 12


def embed_message(cover_path, output_path, secret_message):

    cover_path = Path(cover_path)
    output_path = Path(output_path)

    # Never overwrite the original audio
    if cover_path.resolve() == output_path.resolve():
        raise ValueError("Output must differ from cover WAV.")

    # STEP 1: Read original WAV audio
    samples, info = read_wav(cover_path)

    # STEP 2: Convert secret text into UTF-8 bytes
    message_bytes = secret_message.encode("utf-8")

    if len(message_bytes) > 0xFFFFFFFF:
        raise ValueError("Secret message is too large.")

    # STEP 3: Create a header for later extraction
    message_length = len(message_bytes).to_bytes(4, "big")
    checksum = zlib.crc32(message_bytes).to_bytes(4, "big")

    payload = MAGIC + message_length + checksum + message_bytes

    # STEP 4: Convert payload bytes into binary bits
    payload_bits = np.unpackbits(
        np.frombuffer(payload, dtype=np.uint8)
    )

    # STEP 5: Check available audio capacity
    if len(payload_bits) > len(samples):
        max_message_bytes = max(
            0, (len(samples) // 8) - HEADER_BYTES
        )

        raise ValueError(
            f"Message too large. Maximum: "
            f"{max_message_bytes} UTF-8 bytes."
        )

    # STEP 6: Copy original samples
    stego_samples = samples.copy()

    # STEP 7: Replace the least significant bit
    stego_samples[:len(payload_bits)] = (
        (stego_samples[:len(payload_bits)] & np.int16(-2))
        | payload_bits.astype(np.int16)
    )

    # STEP 8: Save modified audio as a new WAV file
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with wave.open(str(output_path), "wb") as wav_file:
        wav_file.setnchannels(info["channels"])
        wav_file.setsampwidth(info["sample_width"])
        wav_file.setframerate(info["sample_rate"])

        wav_file.writeframes(
            stego_samples.astype("<i2").tobytes()
        )

    print("LSB embedding completed successfully!")
    print("Output file:", output_path.name)
    print("Secret message:", secret_message)
    print("Message size:", len(message_bytes), "bytes")
    print("Bits embedded:", len(payload_bits))
    print("Available audio samples:", len(samples))


if __name__ == "__main__":

    project_folder = Path(__file__).resolve().parent

    cover_audio = project_folder / "audio" / "cover.wav"
    stego_audio = project_folder / "audio" / "stego.wav"

    secret_text = "Hello Akmal"

    embed_message(
        cover_audio,
        stego_audio,
        secret_text
    )
