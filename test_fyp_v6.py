import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from extract_message import extract_message
from fyp_network import HubClient
from fyp_security import PREFIX, decrypt_text, encrypt_text
from lsb_steganography import embed_message

PROJECT = Path(__file__).resolve().parent
COVER = PROJECT / 'audio' / 'cover.wav'


def test_two_modes_local_lsb(tmp_path):
    text = 'Hello Akmal, confidential 🔐'
    plain = tmp_path / 'plain.wav'
    embed_message(COVER, plain, text)
    assert extract_message(plain) == text
    protected = encrypt_text(text, 'really-long-shared-passphrase-2026', 'akmal', 'ali')
    assert protected.startswith(PREFIX) and text not in protected
    encrypted_wav = tmp_path / 'encrypted.wav'
    embed_message(COVER, encrypted_wav, protected)
    bits = extract_message(encrypted_wav)
    assert decrypt_text(bits, 'really-long-shared-passphrase-2026', 'akmal', 'ali') == text
    with pytest.raises(ValueError):
        decrypt_text(bits, 'different-passphrase-2026', 'akmal', 'ali')
    with pytest.raises(ValueError):
        decrypt_text(bits, 'really-long-shared-passphrase-2026', 'akmal', 'someoneelse')


@pytest.fixture(scope='module')
def hub(tmp_path_factory):
    data = tmp_path_factory.mktemp('hubdata')
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    env = os.environ.copy()
    env['FYP_V6_DATA_DIR'] = str(data)
    proc = subprocess.Popen([sys.executable, '-u', str(PROJECT / 'fyp_server.py'),
                             '--host', '127.0.0.1', '--port', str(port)],
                            cwd=PROJECT, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    cert = data / 'server_certificate.pem'
    try:
        for i in range(100):
            if cert.exists():
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=0.15):
                        break
                except (ConnectionError, OSError):
                    pass
            if proc.poll() is not None:
                raise AssertionError('Server failed to start: ' + proc.stdout.read())
            time.sleep(0.1)
        else:
            raise AssertionError('Server failed to start in timeout.')
        yield (data, port, cert)
    finally:
        proc.terminate()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()


def test_account_routing_and_tls(tmp_path, hub):
    data, port, cert = hub
    akmal = HubClient('127.0.0.1', port, certificate=cert)
    ali = HubClient('127.0.0.1', port, certificate=cert)
    bob = HubClient('127.0.0.1', port, certificate=cert)
    assert akmal.register('akmal', 'testingPassword1234') == 'akmal'
    assert ali.register('ali', 'testingPassword1234') == 'ali'
    assert bob.register('bob', 'testingPassword1234') == 'bob'
    assert 'ali' in akmal.users() and 'akmal' in ali.users()
    assert akmal.inbox() == []

    basic_audio = tmp_path / 'casual.wav'
    embed_message(COVER, basic_audio, 'Hello Ali!')
    basic_id = akmal.upload('ali', 'casual', basic_audio)['message_id']
    assert akmal.inbox() == []
    incoming = ali.inbox()
    assert incoming[0]['message_id'] == basic_id
    assert incoming[0]['sender'] == 'akmal'
    with pytest.raises(RuntimeError, match='YOUR inbox'):
        bob.download(basic_id, tmp_path / 'forbidden.wav')
    result = ali.download(basic_id, tmp_path / 'ali_received.wav')
    assert result['size'] == basic_audio.stat().st_size
    assert extract_message(result['path']) == 'Hello Ali!'

    pw = 'long-agreed-phrase-2026'
    payload = encrypt_text('Secret meeting at 8.', pw, 'akmal', 'ali')
    encrypted_audio = tmp_path / 'confidential.wav'
    embed_message(COVER, encrypted_audio, payload)
    encrypted_id = akmal.upload('ali', 'confidential', encrypted_audio)['message_id']
    downloaded = ali.download(encrypted_id, tmp_path / 'ali_confidential.wav')
    assert decrypt_text(extract_message(downloaded['path']), pw, 'akmal', 'ali') == 'Secret meeting at 8.'
    with pytest.raises(ValueError):
        decrypt_text(extract_message(downloaded['path']), 'incorrect-secret-2026', 'akmal', 'ali')
    # Check persistently saved messages in server storage (two WAVs)
    assert len(list((data / 'messages').glob('*.wav'))) == 2
    with pytest.raises(RuntimeError, match='already exists'):
        HubClient('127.0.0.1', port, cert).register('akmal', 'testingPassword1234')
    with pytest.raises(RuntimeError, match='Incorrect'):
        HubClient('127.0.0.1', port, cert).login('akmal', 'wrongPassword1234')
    akmal.logout()
    with pytest.raises(RuntimeError, match='expired'):
        akmal.inbox()
