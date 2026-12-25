"""Pressure-only X11 enumeration; preserve the pinned comparison driver."""
import ctypes as c
from xdriver import Display as Base, bind

class XError(c.Structure):
    _fields_ = [('type', c.c_int), ('display', c.c_void_p), ('resource', c.c_ulong),
                ('serial', c.c_ulong), ('code', c.c_ubyte), ('request', c.c_ubyte),
                ('minor', c.c_ubyte)]


ErrorHandler = c.CFUNCTYPE(c.c_int, c.c_void_p, c.POINTER(XError))


class Display(Base):
    def __init__(self):
        super().__init__()
        self.handler = bind(c.CDLL('libX11.so.6'), 'XSetErrorHandler', c.c_void_p, c.c_void_p)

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
