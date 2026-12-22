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
DIMENSIONS = ((320, 200), (640, 400), (800, 600))
HEADERS = {size: f'P6\n{size[0]} {size[1]}\n255\n'.encode('ascii')
           for size in DIMENSIONS}
MAX_FRAME_SIZE = max(len(header) + width * height * 3
                     for (width, height), header in HEADERS.items())
# Kept as the default frame contract for callers that used these constants.
HEADER = HEADERS[(WIDTH, HEIGHT)]
FRAME_SIZE = len(HEADER) + WIDTH * HEIGHT * 3
KEYSYM = re.compile(r'^[A-Za-z0-9_]{1,32}$')


def parse_frame(data: bytes):
    """Return (width, height) for a complete allowed P6 frame, else None."""
    for (width, height), header in HEADERS.items():
        size = len(header) + width * height * 3
        if len(data) == size and data.startswith(header):
            return width, height
    return None


def zoom_for_fit(width: int, height: int, available_width: int,
                 available_height: int) -> int:
    """Choose an integer display scale, capped at four (minimum one)."""
    return max(1, min(4, available_width // width, available_height // height))


def view(directory: Path, title: str) -> None:
    """Open a local window, showing frames and sending local input events."""
    directory = Path(directory)
    mode = directory.lstat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
        raise PermissionError('requires a private local display directory')
    window = tk.Tk()
    window.title(title)
    window.resizable(True, True)
    canvas = tk.Canvas(window, width=WIDTH * 2, height=HEIGHT * 2,
                       highlightthickness=0)
    canvas.pack(fill='both', expand=True)
    image = tk.PhotoImage()
    item = canvas.create_image(0, 0, image=image, anchor='nw')
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.setblocking(False)
    destination = str(directory / 'input.sock')
    buttons = set()
    current_data = None
    source_size = (WIDTH, HEIGHT)
    zoomed = None

    def send(line: str) -> None:
        try:
            sock.sendto(line.encode('ascii'), destination)
        except (BlockingIOError, OSError):
            pass

    def resize(_event=None) -> None:
        nonlocal zoomed
        width, height = source_size
        scale = zoom_for_fit(width, height, max(width, canvas.winfo_width()),
                             max(height, canvas.winfo_height()))
        if zoomed is None or zoomed[0] != scale:
            zoomed = (scale, image.zoom(scale, scale))
        canvas.itemconfigure(item, image=zoomed[1])
        canvas.image = zoomed[1]

    canvas.bind('<Configure>', resize)

    def poll() -> None:
        nonlocal current_data, source_size, zoomed
        try:
            fd = os.open(directory / 'frame.ppm', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as frame:
                data = frame.read(MAX_FRAME_SIZE + 1)
            dimensions = parse_frame(data)
            if dimensions is not None and data != current_data:
                image.configure(data=data, format='PPM', width=dimensions[0], height=dimensions[1])
                window.minsize(*dimensions)
                current_data, source_size, zoomed = data, dimensions, None
                resize()
        except (OSError, tk.TclError):
            pass
        try:
            window.after(100, poll)
        except tk.TclError:
            pass

    def key(event, state: str) -> None:
        if os.getenv("OZMA_EVDEV_KEYS") == "1" and 9 <= event.keycode <= 263:
            send(f"code {state} {event.keycode - 8}\n")
            return
        symbol = event.keysym
        if KEYSYM.fullmatch(symbol):
            send(f'key {state} {symbol}\n')

    def coords(event):
        width, height = source_size
        scale = zoomed[0] if zoomed else 1
        return (max(0, min(width - 1, event.x // scale)),
                max(0, min(height - 1, event.y // scale)))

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
    window.bind('<Alt-F4>', lambda e: send('close\n'))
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
