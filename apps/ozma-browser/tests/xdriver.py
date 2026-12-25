"""Minimal X11 driver for the private Xvfb display (no window manager)."""

import ctypes as c
import time


class XError(c.Structure):
    _fields_ = [('type', c.c_int), ('display', c.c_void_p), ('resource', c.c_ulong),
                ('serial', c.c_ulong), ('code', c.c_ubyte), ('request', c.c_ubyte),
                ('minor', c.c_ubyte)]


ErrorHandler = c.CFUNCTYPE(c.c_int, c.c_void_p, c.POINTER(XError))


def bind(lib, name, result, *arguments):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, arguments
    return fn


class Display:
    def __init__(self):
        x = c.CDLL('libX11.so.6')
        xt = c.CDLL('libXtst.so.6')
        ptr, window, integer = c.c_void_p, c.c_ulong, c.c_int
        self.d = bind(x, 'XOpenDisplay', ptr, c.c_char_p)(None)
        if not self.d:
            raise RuntimeError('Cannot open private Xvfb display')
        self.root = bind(x, 'XDefaultRootWindow', window, ptr)(self.d)
        self.name = bind(x, 'XInternAtom', window, ptr, c.c_char_p, integer)(
            self.d, b'_NET_WM_NAME', 0)
        self.tree = bind(x, 'XQueryTree', integer, ptr, window, ptr, ptr, ptr, ptr)
        self.prop = bind(x, 'XGetWindowProperty', integer, ptr, window, window,
                         c.c_long, c.c_long, integer, window, ptr, ptr, ptr, ptr, ptr)
        self.free = bind(x, 'XFree', integer, ptr)
        self.focus = bind(x, 'XSetInputFocus', integer, ptr, window, integer, window)
        self.symbol = bind(x, 'XStringToKeysym', window, c.c_char_p)
        self.code = bind(x, 'XKeysymToKeycode', c.c_ubyte, ptr, window)
        self.fake = bind(xt, 'XTestFakeKeyEvent', integer, ptr, c.c_uint, integer, window)
        self.sync = bind(x, 'XSync', integer, ptr, integer)
        self.close = bind(x, 'XCloseDisplay', integer, ptr)
        self.handler = bind(x, 'XSetErrorHandler', ptr, ptr)

    def title(self, win):
        kind, size, remaining = c.c_ulong(), c.c_ulong(), c.c_ulong()
        fmt, data = c.c_int(), c.c_void_p()
        status = self.prop(self.d, win, self.name, 0, 1024, 0, 0, c.byref(kind),
                           c.byref(fmt), c.byref(size), c.byref(remaining), c.byref(data))
        try:
            if not status and fmt.value == 8:
                return c.string_at(data, size.value).decode('utf8', 'replace')
            return ''
        finally:
            if data.value:
                self.free(data)

    def windows(self):
        root, parent = c.c_ulong(), c.c_ulong()
        children, count = c.POINTER(c.c_ulong)(), c.c_uint()
        if not self.tree(self.d, self.root, c.byref(root), c.byref(parent),
                         c.byref(children), c.byref(count)):
            raise RuntimeError('XQueryTree failed')
        try:
            # A transient helper window may vanish between XQueryTree and
            # XGetWindowProperty. Scope the handler to this single-threaded
            # enumeration; all other protocol errors remain fatal.
            self.sync(self.d, 0)
            vanished, errors = set(), []

            @ErrorHandler
            def trap(display, event):
                e = event.contents
                if display == self.d and e.code == 3 and e.request == 20:
                    vanished.add(e.resource)
                else:
                    errors.append((e.code, e.request))
                return 0

            previous = self.handler(trap)
            try:
                titles = {w: self.title(w) for w in children[:count.value]} if count.value else {}
                self.sync(self.d, 0)
            finally:
                self.handler(previous)
            if errors:
                raise RuntimeError(f'X11 enumeration errors: {errors}')
            return {w: title for w, title in titles.items() if w not in vanished}
        finally:
            if children:
                self.free(children)

    def keys(self, *names):
        codes = [self.code(self.d, self.symbol(name.encode())) for name in names]
        if not all(codes):
            raise ValueError(f'Unknown X key: {names}')
        for pressed, sequence in [(1, codes), (0, reversed(codes))]:
            for code in sequence:
                if not self.fake(self.d, code, pressed, 0):
                    raise RuntimeError('XTEST keystroke failed')
        self.sync(self.d, 0)
        time.sleep(0.012)

    def address(self, text, append=False):
        self.keys('Control_L', 'l')
        if append:
            self.keys('End')
        for char in text:
            if char == ':':
                self.keys('Shift_L', 'semicolon')
            else:
                self.keys({'/': 'slash', '.': 'period', '-': 'minus', '=': 'equal'}.get(char, char))
        self.keys('Return')
