// Test driver for a private Xvfb display with no window manager.
#include <X11/Xlib.h>
#include <X11/keysym.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>

extern int XTestFakeKeyEvent(Display *, unsigned int, Bool, unsigned long);

static Window find_dialog(Display *d, const char *title) {
    Window root, parent, *children, found = None;
    unsigned count;
    assert(XQueryTree(d, DefaultRootWindow(d), &root, &parent, &children, &count));
    for (unsigned i = 0; i < count; ++i) {
        XWindowAttributes attr;
        char *name = NULL;
        if (XGetWindowAttributes(d, children[i], &attr) && attr.map_state == IsViewable &&
            XFetchName(d, children[i], &name)) {
            if (strcmp(name, title) == 0) found = children[i];
            XFree(name);
        }
    }
    XFree(children);
    return found;
}

static void key(Display *d, KeySym sym) {
    KeyCode code = XKeysymToKeycode(d, sym);
    assert(code && XTestFakeKeyEvent(d, code, True, 0));
    assert(XTestFakeKeyEvent(d, code, False, 20));
}

int main(int argc, char **argv) {
    assert(argc == 3);
    Display *d = XOpenDisplay(NULL);
    assert(d);
    Window w = None;
    for (int i = 0; i < 500 && !w; ++i) {
        usleep(20000);
        w = find_dialog(d, argv[1]);
    }
    assert(w);
    XSetInputFocus(d, w, RevertToParent, CurrentTime);
    XSync(d, False);
    const char *action = argv[2];
    if (!strcmp(action, "allow")) {
        key(d, XK_Tab);
        key(d, XK_space);
    } else if (!strcmp(action, "deny")) {
        key(d, XK_space);
    } else if (!strcmp(action, "escape")) {
        key(d, XK_Escape);
    } else if (!strcmp(action, "default")) {
        key(d, XK_Return);
    } else if (!strcmp(action, "close")) {
        XEvent e = {0};
        e.xclient.type = ClientMessage;
        e.xclient.window = w;
        e.xclient.message_type = XInternAtom(d, "WM_PROTOCOLS", False);
        e.xclient.format = 32;
        e.xclient.data.l[0] = XInternAtom(d, "WM_DELETE_WINDOW", False);
        e.xclient.data.l[1] = CurrentTime;
        assert(XSendEvent(d, w, False, NoEventMask, &e));
    } else {
        assert(!strcmp(action, "timeout"));
    }
    XCloseDisplay(d);
}
