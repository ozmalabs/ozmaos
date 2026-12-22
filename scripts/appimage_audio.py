"""Explicit, bounded AppImage audio staging and virtio-stream broker.

WAV input/output and live PipeWire permissions are independent. Only explicit
device options can start a host capture or playback process.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import stat
import struct
import sys
import threading
import time

RATE = 16000
CHANNELS = 1
SAMPLE_WIDTH = 2
MAX_SECONDS = 60
MAX_PCM = RATE * CHANNELS * SAMPLE_WIDTH * MAX_SECONDS
MAX_FRAME = 4096
WAV_HEADER_SIZE = 44

PLAY = r'''#!/bin/sh
set -eu
bb=/bin/busybox
exec 3<>/dev/ozspeaker
tmp=$($bb mktemp /tmp/audio.XXXXXX)
trap '$bb rm -f "$tmp"' EXIT
while :; do
    $bb head -c 4096 > "$tmp"
    n=$($bb wc -c < "$tmp")
    test "$n" -gt 0 || exit 0
    printf '%s\n' "$n" >&3
    $bb cat "$tmp" >&3
    IFS= read -r -t 3 ack <&3
    test "$ack" = ok || exit 1
done
'''
RECORD = r'''#!/bin/sh
exec /bin/busybox tail -c +45 /microphone.wav
'''

# The stream sockets use bounded decimal-length framing in both directions.
STREAM_RECORD = r'''#!/bin/sh
set -eu
exec 3<>/dev/ozinput
printf 'ready\n' >&3
while :; do
    IFS= read -r -t 3 n <&3 || exit 0
    case "$n" in ''|*[!0-9]*) exit 1;; esac
    test "$n" -gt 0 && test "$n" -le 4096 || exit 1
    /bin/busybox head -c "$n" <&3
    printf 'ok\n' >&3
done
'''
STREAM_PLAY = r'''#!/bin/sh
set -eu
tmp=$(/bin/busybox mktemp /tmp/audio.XXXXXX)
trap '/bin/busybox rm -f "$tmp"' EXIT
exec 3<>/dev/ozstream
printf 'ready\n' >&3
while :; do
    /bin/busybox head -c 4096 > "$tmp"
    n=$(/bin/busybox wc -c < "$tmp")
    test "$n" -gt 0 || exit 0
    printf '%s\n' "$n" >&3
    /bin/busybox cat "$tmp" >&3
    IFS= read -r -t 3 ack <&3
    test "$ack" = ok || exit 1
done
'''

def _wav(path: Path):
    """Validate canonical mono 16 kHz PCM16 WAV and return its PCM payload."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('expected regular WAV file')
        header = source.read(WAV_HEADER_SIZE)
        if len(header) != WAV_HEADER_SIZE:
            raise ValueError('truncated WAV')
        riff, size, wave, fmt, fmt_size, encoding, channels, rate, byte_rate, align, bits, data, length = struct.unpack('<4sI4s4sIHHIIHH4sI', header)
        if (riff, wave, fmt, fmt_size, encoding, channels, rate, byte_rate, align, bits, data) != (b'RIFF', b'WAVE', b'fmt ', 16, 1, 1, RATE, RATE*2, 2, 16, b'data'):
            raise ValueError('WAV must be mono 16 kHz PCM16')
        if length > MAX_PCM or length % 2 or size != 36 + length:
            raise ValueError('WAV exceeds audio bounds or has invalid length')
        pcm = source.read(length + 1)
        if len(pcm) != length:
            raise ValueError('WAV payload length mismatch')
        return pcm


def _write_wav(path: Path, pcm: bytes):
    if len(pcm) > MAX_PCM or len(pcm) % 2:
        raise ValueError('invalid PCM size')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(struct.pack('<4sI4s4sIHHIIHH4sI', b'RIFF', 36+len(pcm), b'WAVE', b'fmt ', 16, 1, 1, RATE, RATE*2, 2, 16, b'data', len(pcm)))
        out.write(pcm)


def stage(root, microphone: Path | None, speaker: Path | None):
    """Stage an optional granted microphone WAV. Output is published at channel close."""
    root = Path(root)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError('audio staging root must be a private directory owned by this user')
    staged = {}
    if microphone is not None:
        pcm = _wav(Path(microphone))
        target = root / 'microphone.wav'
        _write_wav(target, pcm)
        staged['microphone'] = target
    if speaker is not None:
        staged['speaker'] = Path(speaker)
    return staged


def _read_exact(conn, size, timeout=3):
    data = bytearray()
    deadline = time.monotonic() + timeout
    while len(data) < size:
        if time.monotonic() >= deadline:
            raise TimeoutError('audio receive deadline')
        part = conn.recv(size-len(data))
        if not part:
            raise ValueError('truncated audio frame')
        data.extend(part)
    return bytes(data)


@contextmanager
def stream_channel(tmp, stream_input=False, stream_output=False, revoke_path=None):
    """Expose independently enabled live input/output PCM sockets.

    Input means host microphone -> guest; output means guest -> host speakers.
    Each direction is an explicit opt-in. `pw-cat` is spawned only for an
    enabled direction, with fixed format, bounded lifetime and no shell.
    """
    if type(stream_input) is not bool or type(stream_output) is not bool:
        raise ValueError('stream flags must be booleans')
    if not (stream_input or stream_output):
        yield
        return
    root = Path(tmp)
    shares = {}
    if stream_output:
        shares['output'] = root / 'audio-stream.sock'
    if stream_input:
        shares['input'] = root / 'audio-input.sock'
    for share in shares.values():
        if share.exists() or share.is_symlink():
            raise FileExistsError(share)
    done = threading.Event()
    failures = []
    process_groups = []
    def revoked():
        if revoke_path is None:
            return False
        try:
            Path(revoke_path).lstat()
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return True

    def watch():
        while not done.wait(.05):
            if revoked():
                done.set()
                for group in process_groups:
                    for proc in group:
                        proc.terminate()
                return
    ready = {share: threading.Event() for share in shares.values()}
    def broker(direction, share):
        processes = []
        process_groups.append(processes)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(str(share))
            share.chmod(0o600)
            listener.listen(1)
            listener.settimeout(.2)
            ready[share].set()
            conn = None
            try:
                while not done.is_set():
                    try:
                        conn, _ = listener.accept()
                        break
                    except TimeoutError:
                        continue
                if conn is None:
                    return
                with conn:
                    # QEMU may take a while to launch the guest helper; do not
                    # open capture/playback until its explicit ready marker.
                    conn.settimeout(.2)
                    while not done.is_set():
                        try:
                            first = conn.recv(1)
                            break
                        except TimeoutError:
                            continue
                    else:
                        return
                    if not first:
                        return
                    conn.settimeout(3)
                    if first + _read_exact(conn, 5) != b'ready\n':
                        raise ValueError('stream guest did not send ready handshake')
                    if done.is_set() or revoked():
                        return
                    if direction == 'input':
                        mic = subprocess.Popen(['/usr/bin/pw-cat', '--record', '--format', 's16', '--rate', str(RATE), '--channels', '1', '-'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                        processes.append(mic)
                    else:
                        out = subprocess.Popen(['/usr/bin/pw-cat', '--playback', '--format', 's16', '--rate', str(RATE), '--channels', '1', '-'], stdin=subprocess.PIPE, stderr=subprocess.DEVNULL)
                        processes.append(out)
                    timer = threading.Timer(MAX_SECONDS, lambda: [p.terminate() for p in processes])
                    timer.daemon = True
                    timer.start()
                    sent = received = 0
                    deadline = time.monotonic() + MAX_SECONDS
                    while not done.is_set():
                        if time.monotonic() >= deadline:
                            break
                        if revoked():
                            break
                        if direction == 'input':
                            chunk = mic.stdout.read(MAX_FRAME)
                            if not chunk or done.is_set() or revoked():
                                break
                            chunk = chunk[:len(chunk) - len(chunk) % 2]
                            if not chunk:
                                continue
                            if sent + len(chunk) > MAX_PCM:
                                raise ValueError('stream input exceeds audio bound')
                            conn.sendall(str(len(chunk)).encode() + b'\n' + chunk)
                            try:
                                ack = _read_exact(conn, 3)
                            except ValueError:
                                break
                            if ack != b'ok\n':
                                raise ValueError('invalid stream acknowledgement')
                            sent += len(chunk)
                        else:
                            line = bytearray()
                            try:
                                while len(line) < 5 and not line.endswith(b'\n'):
                                    line.extend(_read_exact(conn, 1))
                            except ValueError:
                                if not line:
                                    break
                                raise
                            if not line.endswith(b'\n') or not line[:-1].isdigit():
                                raise ValueError('invalid stream frame')
                            length = int(line[:-1])
                            if not 0 < length <= MAX_FRAME or length % 2 or received + length > MAX_PCM:
                                raise ValueError('stream frame outside bounds')
                            data = _read_exact(conn, length)
                            if done.is_set() or revoked():
                                return
                            out.stdin.write(data); out.stdin.flush()
                            conn.sendall(b'ok\n')
                            received += length
            except (OSError, ValueError, TimeoutError) as exc:
                if not done.is_set():
                    failures.append(exc)
            finally:
                if 'timer' in locals():
                    timer.cancel()
                for proc in processes:
                    proc.terminate()
        finally:
            listener.close()

    workers = [threading.Thread(target=broker, args=(direction, share), daemon=True)
               for direction, share in shares.items()]
    if revoke_path is not None:
        workers.append(threading.Thread(target=watch, daemon=True))
    for worker in workers: worker.start()
    try:
        for event in ready.values():
            if not event.wait(3):
                raise TimeoutError('audio socket setup deadline')
        yield
    finally:
        done.set()
        for processes in process_groups:
            for proc in processes: proc.terminate()
        for worker in workers: worker.join(timeout=4)
        for processes in process_groups:
            for proc in processes:
                try: proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()
                for pipe in (proc.stdout, proc.stdin):
                    if pipe:
                        try: pipe.close()
                        except (OSError, ValueError): pass
        for share in shares.values(): share.unlink(missing_ok=True)
    if failures:
        raise failures[0]


@contextmanager
def speaker_channel(tmp, speaker):
    if speaker is None:
        yield
        return
    share = Path(tmp) / 'speaker.sock'
    if share.exists() or share.is_symlink():
        raise FileExistsError(share)
    if Path(speaker).exists() or Path(speaker).is_symlink():
        raise FileExistsError(speaker)
    done = threading.Event()
    failures = []
    pcm = bytearray()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(share))
        share.chmod(0o600)
        listener.listen(1)
        listener.settimeout(0.2)
        def broker():
            try:
                while not done.is_set():
                    try:
                        conn, _ = listener.accept()
                        break
                    except TimeoutError:
                        continue
                else:
                    return
                with conn:
                    conn.settimeout(.2)
                    while not done.is_set():
                        try:
                            line = conn.recv(1)
                        except TimeoutError:
                            continue
                        if not line:
                            return
                        conn.settimeout(3)
                        while len(line) < 5 and not line.endswith(b'\n'):
                            line += _read_exact(conn, 1)
                        if not line.endswith(b'\n') or not line[:-1].isdigit():
                            raise ValueError('invalid audio frame')
                        length = int(line[:-1])
                        if not 0 < length <= MAX_FRAME or length % 2 or len(pcm) + length > MAX_PCM:
                            raise ValueError('audio frame outside bounds')
                        pcm.extend(_read_exact(conn, length))
                        conn.sendall(b'ok\n')
                        conn.settimeout(.2)
            except (OSError, ValueError) as exc:
                failures.append(exc)
        worker = threading.Thread(target=broker, daemon=True)
        worker.start()
        try:
            yield
        finally:
            done.set()
            worker.join()
            share.unlink(missing_ok=True)
        if failures:
            raise failures[0]
        if pcm:
            _write_wav(speaker, pcm)


@contextmanager
def devices(microphone, speaker, record_seconds=None, play=False):
    """Host-only ALSA opt-in: pre-record a clip and/or play after guest exit."""
    if record_seconds is not None and (microphone is not None or type(record_seconds) is not int
                                       or not 1 <= record_seconds <= MAX_SECONDS):
        raise ValueError('recording requires 1..60 seconds and no input file')
    if play and speaker is not None:
        raise ValueError('choose speaker file or device playback')
    if not play and record_seconds is None:
        yield microphone, speaker
        return
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        if record_seconds:
            microphone = Path(tmp) / 'input.wav'
            print(f'Recording {record_seconds} seconds from the default microphone', flush=True, file=sys.stderr)
            raw = subprocess.check_output(['/usr/bin/arecord', '-q', '-t', 'raw', '-c', '1', '-r', str(RATE),
                                           '-f', 'S16_LE', '-d', str(record_seconds)], timeout=record_seconds+5)
            if len(raw) != RATE * SAMPLE_WIDTH * record_seconds:
                raise ValueError('incomplete recording')
            _write_wav(microphone, raw)
        if play:
            speaker = Path(tmp) / 'output.wav'
        yield microphone, speaker
        if play and speaker.exists():
            subprocess.run(['/usr/bin/aplay','-q','-t','raw','-c','1','-r',str(RATE),'-f','S16_LE'],
                           input=_wav(speaker), timeout=MAX_SECONDS+5, check=True)
