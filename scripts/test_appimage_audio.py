import importlib.util
from pathlib import Path
import socket
import struct
import tempfile
from unittest.mock import patch
import unittest

MODULE_PATH = Path(__file__).with_name('appimage_audio.py')
spec = importlib.util.spec_from_file_location('appimage_audio', MODULE_PATH)
audio = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audio)


def wav(pcm):
    return struct.pack('<4sI4s4sIHHIIHH4sI', b'RIFF', 36+len(pcm), b'WAVE', b'fmt ', 16, 1, 1, 16000, 32000, 2, 16, b'data', len(pcm)) + pcm


class AudioTests(unittest.TestCase):
    def test_revoked_before_handshake_never_opens_microphone(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(audio.subprocess, 'Popen') as spawn:
            revoke = Path(tmp)/'revoked'
            revoke.touch()
            with audio.stream_channel(tmp, stream_input=True, revoke_path=revoke):
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                    client.settimeout(2)
                    client.connect(str(Path(tmp)/'audio-input.sock'))
                    client.sendall(b'ready\n')
                    self.assertEqual(client.recv(1),b'')
            spawn.assert_not_called()

    def test_stream_directions_have_separate_sockets_and_revoke_together(self):
        class Pipe:
            def __init__(self): self.data = bytearray()
            def write(self, data): self.data.extend(data)
            def read(self, size): return b''
            def flush(self): pass
            def close(self): pass
        class Proc:
            def __init__(self, *args, **kwargs):
                self.stdin = Pipe() if kwargs.get('stdin') is not None else None
                self.stdout = Pipe() if kwargs.get('stdout') is not None else None
            def terminate(self): pass
            def wait(self, **kwargs): return 0
        with tempfile.TemporaryDirectory() as td:
            revoke = Path(td) / 'revoke'
            with patch.object(audio.subprocess, 'Popen', side_effect=Proc) as spawn:
                with audio.stream_channel(td, True, True, revoke_path=revoke):
                    output = Path(td) / 'audio-stream.sock'
                    input_ = Path(td) / 'audio-input.sock'
                    self.assertTrue(output.exists() and input_.exists())
                    clients = []
                    for path in (output, input_):
                        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        client.settimeout(3); client.connect(str(path)); client.sendall(b'ready\n')
                        clients.append(client)
                    import time
                    deadline = time.monotonic() + 3
                    while spawn.call_count != 2 and time.monotonic() < deadline:
                        time.sleep(.01)
                    self.assertEqual(spawn.call_count, 2)
                    revoke.touch()
                    for client in clients: client.close()
                self.assertFalse(output.exists() or input_.exists())
                self.assertEqual({c.args[0][1] for c in spawn.call_args_list}, {'--record', '--playback'})

    def test_stream_output_is_opt_in_bounded_and_uses_pw_cat(self):
        class Pipe:
            def __init__(self): self.data = bytearray()
            def write(self, data): self.data.extend(data)
            def flush(self): pass
            def close(self): pass
        class Proc:
            def __init__(self, *args, **kwargs): self.stdin = Pipe(); self.stdout = None
            def terminate(self): pass
            def wait(self, **kwargs): return 0
        with tempfile.TemporaryDirectory() as td:
            with patch.object(audio.subprocess, 'Popen', side_effect=Proc) as spawn:
                with audio.stream_channel(td, stream_output=True):
                    path = Path(td) / 'audio-stream.sock'
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.settimeout(3); client.connect(str(path))
                        client.sendall(b'ready\n4\n\x10\0\x20\0')
                        self.assertEqual(client.recv(3), b'ok\n')
                        client.shutdown(socket.SHUT_WR)
                spawn.assert_called_once()
                self.assertIn('/usr/bin/pw-cat', spawn.call_args.args[0])
                self.assertEqual(spawn.call_args.args[0][1], '--playback')
                self.assertEqual(spawn.call_args.args[0][-1], '-')
                self.assertNotIn('--raw', spawn.call_args.args[0])
                self.assertFalse((Path(td) / 'audio-stream.sock').exists())

    def test_stream_defaults_do_not_start_host_audio(self):
        with tempfile.TemporaryDirectory() as td, patch.object(audio.subprocess, 'Popen') as spawn:
            with audio.stream_channel(td): pass
            spawn.assert_not_called()

    def test_device_grants_use_private_clips_and_expire(self):
        pcm = b'\x00\x01' * 16000
        with patch.object(audio.subprocess, 'check_output', return_value=pcm) as capture, patch.object(audio.subprocess, 'run') as play:
            with audio.devices(None, None):
                pass
            capture.assert_not_called()
            play.assert_not_called()
            with audio.devices(None, None, 1, True) as (mic, speaker):
                self.assertEqual(audio._wav(mic), pcm)
                audio._write_wav(speaker, pcm)
            self.assertFalse(mic.exists() or speaker.exists())
            self.assertEqual(play.call_args.kwargs['input'], pcm)
        with self.assertRaises(ValueError):
            with audio.devices(None, None, 61):
                pass

    def test_stage_granted_microphone_and_exclusive_capture_path(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'private'
            root.mkdir(mode=0o700)
            mic = Path(td) / 'mic.wav'
            mic.write_bytes(wav(b'\x01\0' * 4))
            result = audio.stage(root, mic, root / 'speaker.wav')
            self.assertEqual((root / 'microphone.wav').read_bytes(), mic.read_bytes())
            self.assertEqual(result['speaker'], root / 'speaker.wav')
            (root / 'speaker.sock').touch(mode=0o600)
            with self.assertRaises(FileExistsError):
                with audio.speaker_channel(root, root / 'reserved.wav'):
                    pass

    def test_stage_rejects_oversize_microphone(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'private'
            root.mkdir(mode=0o700)
            mic = Path(td) / 'bad.wav'
            mic.write_bytes(wav(b'\0' * (audio.MAX_PCM + 2)))
            with self.assertRaises(ValueError):
                audio.stage(root, mic, None)

    def test_reject_invalid_frames_and_existing_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / 'out.wav'
            for packet in (b'3\nabc', b'4098\n', b'4\nxx', b'junk\n'):
                with self.assertRaises(ValueError):
                    with audio.speaker_channel(root, target):
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                            client.settimeout(3)
                            client.connect(str(root/'speaker.sock'))
                            client.sendall(packet)
                            client.shutdown(socket.SHUT_WR)
                            try:
                                self.assertEqual(client.recv(3), b'')
                            except ConnectionResetError:
                                pass
                self.assertFalse(target.exists())
            target.write_bytes(b'original')
            with self.assertRaises(FileExistsError):
                with audio.speaker_channel(root,target):
                    pass
            self.assertEqual(target.read_bytes(), b'original')

    def test_broker_frames_and_writes_finalized_wav(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / 'private'
            root.mkdir(mode=0o700)
            target = root / 'capture.wav'
            with audio.speaker_channel(root, target):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(3)
                    client.connect(str(root / 'speaker.sock'))
                    client.sendall(b'4\n\x10\0\x20\0')
                    self.assertEqual(client.recv(3), b'ok\n')
            self.assertEqual(target.read_bytes(), wav(b'\x10\0\x20\0'))


if __name__ == '__main__':
    unittest.main()
