"""Local Tk viewer and input forwarder for an AppImage display frame."""

import argparse
import os
import stat
from pathlib import Path
import re
import socket
import tkinter as tk


WIDTH = 320
HEIGHT = 200
HEADER = b'P6\n320 200\n255\n'
FRAME_SIZE = len(HEADER) + WIDTH * HEIGHT * 3
KEYSYM = re.compile(r'^[A-Za-z0-9_]{1,32}$')


def view(directory: Path, title: str) -> None:
    """Open a local window, showing frames and sending local input events."""
    directory = Path(directory)
    mode = directory.lstat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
        raise PermissionError('requires a private local display directory')
    window = tk.Tk()
    window.title(title)
    window.resizable(False, False)
    canvas = tk.Canvas(window, width=WIDTH * 2, height=HEIGHT * 2,
                       highlightthickness=0)
    canvas.pack()
    image = tk.PhotoImage(width=WIDTH, height=HEIGHT)
    item = canvas.create_image(0, 0, image=image, anchor='nw')
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.setblocking(False)
    destination = str(directory / 'input.sock')
    buttons = set()

    def send(line: str) -> None:
        try:
            sock.sendto(line.encode('ascii'), destination)
        except (BlockingIOError, OSError):
            pass

    def poll() -> None:
        try:
            fd = os.open(directory / 'frame.ppm', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as frame:
                data = frame.read(FRAME_SIZE + 1)
            if len(data) == FRAME_SIZE and data.startswith(HEADER):
                image.configure(data=data, format='PPM')
                scaled = image.zoom(2, 2)
                canvas.itemconfigure(item, image=scaled)
                canvas.image = scaled
        except (OSError, tk.TclError):
            pass
        try:
            window.after(100, poll)
        except tk.TclError:
            pass

    def key(event, state: str) -> None:
        symbol = event.keysym
        if KEYSYM.fullmatch(symbol):
            send(f'key {state} {symbol}\n')

    def coords(event):
        return (max(0, min(WIDTH - 1, event.x // 2)),
                max(0, min(HEIGHT - 1, event.y // 2)))

    def mouse(event) -> None:
        x, y = coords(event)
        mask = sum(1 << (button - 1) for button in buttons if 1 <= button <= 3)
        send(f'mouse {x} {y} {mask}\n')

    def button_down(event) -> None:
        if 1 <= event.num <= 3:
            buttons.add(event.num)
        mouse(event)

    def button_up(event) -> None:
        buttons.discard(event.num)
        mouse(event)

    window.bind('<KeyPress>', lambda e: key(e, 'down'))
    window.bind('<KeyRelease>', lambda e: key(e, 'up'))
    canvas.bind('<Motion>', mouse)
    for button in (1, 2, 3):
        canvas.bind(f'<ButtonPress-{button}>', button_down)
        canvas.bind(f'<ButtonRelease-{button}>', button_up)

    def close() -> None:
        sock.close()
        window.destroy()

    window.protocol('WM_DELETE_WINDOW', close)
    window.focus_set()
    window.after(0, poll)
    try:
        window.mainloop()
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--title', default='AppImage display')
    args = parser.parse_args()
    view(args.directory, args.title)


if __name__ == '__main__':
    main()
