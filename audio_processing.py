
import wave
from pathlib import Path
import numpy as np


def read_wav(file_path):
    """
    Read an uncompressed 16-bit PCM WAV file.
    Return audio samples and audio information.
    """

    with wave.open(str(file_path), "rb") as wav_file:

        channels = wav_file.getnchannels()
        sample_width = wav_file.getsampwidth()
        sample_rate = wav_file.getframerate()
        total_frames = wav_file.getnframes()

        # Check that the audio is uncompressed PCM
        if wav_file.getcomptype() != "NONE":
            raise ValueError("Only uncompressed PCM WAV is supported.")

        # Our initial system supports 16-bit PCM
        if sample_width != 2:
            raise ValueError("Only 16-bit PCM WAV is supported.")

        # Read all audio frames
        audio_data = wav_file.readframes(total_frames)

    # Convert binary audio data into 16-bit samples
    samples = np.frombuffer(
        audio_data,
        dtype="<i2"
    ).copy()

    # Verify that all samples were read
    expected_samples = total_frames * channels

    if samples.size != expected_samples:
        raise ValueError("Incomplete WAV audio data.")

    audio_info = {
        "channels": channels,
        "sample_width": sample_width,
        "sample_rate": sample_rate,
        "total_frames": total_frames
    }

    return samples, audio_info


if __name__ == "__main__":

    # Locate the existing test WAV file
    audio_path = (
        Path(__file__).resolve().parent
        / "audio"
        / "cover.wav"
    )

    # Read the WAV file
    samples, info = read_wav(audio_path)

    print("WAV file loaded successfully!")
    print("File:", audio_path.name)
    print("Channels:", info["channels"])
    print("Sample rate:", info["sample_rate"], "Hz")
    print("Total frames:", info["total_frames"])
    print("Total samples:", len(samples))
    print("Data type:", samples.dtype)

    duration = (
        info["total_frames"] / info["sample_rate"]
    )

    print("Duration:", duration, "seconds")
    print("First 10 samples:", samples[:10].tolist())
    print("Minimum sample value:", samples.min())
    print("Maximum sample value:", samples.max())
