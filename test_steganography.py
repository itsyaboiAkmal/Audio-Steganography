
from pathlib import Path

import numpy as np
import pytest

from audio_processing import read_wav
from lsb_steganography import embed_message, HEADER_BYTES
from extract_message import extract_message


# Our original test audio
COVER_AUDIO = (
    Path(__file__).resolve().parent
    / "audio"
    / "cover.wav"
)


# TEST 1-4: Different message types
@pytest.mark.parametrize(
    "message",
    [
        "Hello Akmal",
        "Rahsia Malaysia 🔐",
        "",
        "A" * 1000,
    ]
)
def test_embedding_and_extraction(tmp_path, message):

    output_file = tmp_path / "test_stego.wav"

    # Embed message
    embed_message(COVER_AUDIO, output_file, message)

    # Extract message
    recovered = extract_message(output_file)

    # Original and recovered text must match
    assert recovered == message

    # Verify the stego file exists
    assert output_file.exists()

    # Verify audio properties are preserved
    original_samples, original_info = read_wav(COVER_AUDIO)
    stego_samples, stego_info = read_wav(output_file)

    assert original_info == stego_info

    # One-bit LSB changes must not exceed 1
    difference = np.abs(
        original_samples.astype(np.int32)
        - stego_samples.astype(np.int32)
    )

    assert np.max(difference) <= 1


# TEST 5: Reject messages exceeding capacity
def test_message_too_large(tmp_path):

    samples, info = read_wav(COVER_AUDIO)

    maximum_bytes = (
        len(samples) // 8
    ) - HEADER_BYTES

    too_large_message = "A" * (maximum_bytes + 1)

    with pytest.raises(ValueError, match="Message too large"):
        embed_message(
            COVER_AUDIO,
            tmp_path / "too_large.wav",
            too_large_message
        )


# TEST 6: Original cover has no valid hidden message
def test_original_audio_without_message():

    with pytest.raises(ValueError, match="No valid ASG1"):
        extract_message(COVER_AUDIO)


# TEST 7: Protect original cover from overwriting
def test_prevent_overwriting_original():

    with pytest.raises(ValueError, match="Output must differ"):
        embed_message(
            COVER_AUDIO,
            COVER_AUDIO,
            "Test message"
        )
