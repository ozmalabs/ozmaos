/* Optional GLX presentation for validated Ozma guest RGB frames. */
#define _GNU_SOURCE
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GL/glx.h>
#include <X11/Xutil.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdlib.h>

static unsigned char frame[15 + 800 * 600 * 3];
static int w, h;
static int load_frame(int dir) {
  static int previous = -1;
  struct stat st, prior;
  int fd =
      openat(dir, "frame.ppm", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return 0;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
      st.st_size < 15 || st.st_size > sizeof frame)
    goto invalid;
  if (previous >= 0 && !fstat(previous, &prior) && prior.st_dev == st.st_dev &&
      prior.st_ino == st.st_ino)
    goto invalid;
  for (ssize_t i = 0; i < st.st_size;) {
    ssize_t n = read(fd, frame + i, st.st_size - i);
    if (n <= 0)
      goto invalid;
    i += n;
  }
  const int modes[][2] = {{320, 200}, {640, 400}, {800, 600}};
  for (int i = 0; i < 3; i++) {
    int x = modes[i][0], y = modes[i][1];
    char header[16];
    snprintf(header, sizeof header, "P6\n%d %d\n255\n", x, y);
    if (st.st_size != 15 + 3 * x * y || memcmp(frame, header, 15))
      continue;
    w = x;
    h = y;
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB, w, h, 0, GL_RGB, GL_UNSIGNED_BYTE,
                 frame + 15);
    if (previous >= 0)
      close(previous);
    previous = fd;
    return 1;
  }
invalid:
  close(fd);
  return 0;
}
static int offscreen(void) {
  PFNEGLQUERYDEVICESEXTPROC query =
      (PFNEGLQUERYDEVICESEXTPROC)eglGetProcAddress("eglQueryDevicesEXT");
  EGLDeviceEXT devices[16];
  EGLint n = 0;
  if (!query || !query(16, devices, &n))
    return 0;
  for (int i = 0; i < n; i++) {
    EGLDisplay display =
        eglGetPlatformDisplay(EGL_PLATFORM_DEVICE_EXT, devices[i], NULL);
    if (!eglInitialize(display, NULL, NULL) || !eglBindAPI(EGL_OPENGL_API))
      continue;
    EGLint params[] = {EGL_SURFACE_TYPE,
                       EGL_PBUFFER_BIT,
                       EGL_RENDERABLE_TYPE,
                       EGL_OPENGL_BIT,
                       EGL_RED_SIZE,
                       8,
                       EGL_GREEN_SIZE,
                       8,
                       EGL_BLUE_SIZE,
                       8,
                       EGL_NONE};
    EGLConfig cfg;
    EGLint found;
    if (!eglChooseConfig(display, params, &cfg, 1, &found) || !found)
      continue;
    EGLint dimensions[] = {EGL_WIDTH, 640, EGL_HEIGHT, 400, EGL_NONE};
    EGLSurface surface = eglCreatePbufferSurface(display, cfg, dimensions);
    EGLContext context = eglCreateContext(display, cfg, EGL_NO_CONTEXT, NULL);
    if (surface != EGL_NO_SURFACE && context != EGL_NO_CONTEXT &&
        eglMakeCurrent(display, surface, surface, context))
      return 1;
    eglTerminate(display);
  }
  return 0;
}
int main(int argc, char **argv) {
  int egl = argc == 3 && !strcmp(argv[2], "--egl-check");
  int check = argc == 3 && !strcmp(argv[2], "--check");
  if (argc != 2 && !check && !egl) {
    fprintf(stderr, "usage: gl-viewer DISPLAY_DIR [--check|--egl-check]\n");
    return 2;
  }
  int dir = open(argv[1], O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  if (dir < 0 || fstat(dir, &st) || st.st_uid != geteuid() ||
      (st.st_mode & 077) || fchdir(dir))
    return 2;
  int sock = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "input.sock"};
  Display *d = NULL;
  Window win = 0;
  Atom quit = 0;
  int width = 640, height = 400, mask = 0, redraw = 1;
  if (egl) {
    if (!offscreen())
      return 2;
    check = 1;
  } else {
    d = XOpenDisplay(NULL);
    if (!d || sock < 0)
      return 2;
    int attrs[] = {GLX_RGBA,
                   GLX_DOUBLEBUFFER,
                   GLX_RED_SIZE,
                   8,
                   GLX_GREEN_SIZE,
                   8,
                   GLX_BLUE_SIZE,
                   8,
                   None};
    XVisualInfo *visual = glXChooseVisual(d, DefaultScreen(d), attrs);
    if (!visual)
      return 2;
    Window root = RootWindow(d, visual->screen);
    const char *parent = getenv("OZMA_VIEWER_PARENT");
    if (parent) root = strtoul(parent, NULL, 10);
    XSetWindowAttributes options = {
        .colormap = XCreateColormap(d, root, visual->visual, AllocNone),
        .event_mask = StructureNotifyMask | ExposureMask | KeyPressMask |
                      KeyReleaseMask | ButtonPressMask | ButtonReleaseMask |
                      PointerMotionMask};
    win = XCreateWindow(d, root, 0, 0, width, height, 0, visual->depth,
                        InputOutput, visual->visual, CWColormap | CWEventMask,
                        &options);
    quit = XInternAtom(d, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(d, win, &quit, 1);
    XStoreName(d, win, "OzmaOS · GL guest display");
    XMapWindow(d, win);
    GLXContext ctx = glXCreateContext(d, visual, NULL, True);
    if (!ctx || !glXMakeCurrent(d, win, ctx))
      return 2;
  }
  fprintf(stderr, "Renderer: %s\n", glGetString(GL_RENDERER));
  glEnable(GL_TEXTURE_2D);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
  glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
  for (;;) {
    while (d && XPending(d)) {
      XEvent e;
      XNextEvent(d, &e);
      char line[64] = {0};
      if (e.type == ClientMessage && (Atom)e.xclient.data.l[0] == quit)
        return 0;
      if (e.type == ConfigureNotify) {
        width = e.xconfigure.width;
        height = e.xconfigure.height;
        redraw = 1;
      }
      if (e.type == Expose)
        redraw = 1;
      if ((e.type == KeyPress || e.type == KeyRelease) && e.xkey.keycode > 8)
        snprintf(line, sizeof line, "code %s %u\n",
                 e.type == KeyPress ? "down" : "up", e.xkey.keycode - 8);
      if (w && (e.type == ButtonPress || e.type == ButtonRelease ||
                e.type == MotionNotify)) {
        if (e.type != MotionNotify && e.xbutton.button >= 1 &&
            e.xbutton.button <= 3) {
          int bit = 1 << (e.xbutton.button - 1);
          mask = e.type == ButtonPress ? mask | bit : mask & ~bit;
        }
        int x = e.xbutton.x * w / width, y = e.xbutton.y * h / height;
        snprintf(line, sizeof line, "mouse %d %d %d\n",
                 x < 0    ? 0
                 : x >= w ? w - 1
                          : x,
                 y < 0    ? 0
                 : y >= h ? h - 1
                          : y,
                 mask);
      }
      if (line[0])
        sendto(sock, line, strlen(line), 0, (void *)&addr, sizeof addr);
    }
    redraw |= load_frame(dir);
    if (check && !w)
      return 1;
    if (w && redraw) {
      glViewport(0, 0, width, height);
      glBegin(GL_QUADS);
      glTexCoord2f(0, 1);
      glVertex2f(-1, -1);
      glTexCoord2f(1, 1);
      glVertex2f(1, -1);
      glTexCoord2f(1, 0);
      glVertex2f(1, 1);
      glTexCoord2f(0, 0);
      glVertex2f(-1, 1);
      glEnd();
      if (check) {
        unsigned char pixel[4] = {0};
        glReadPixels(0, height - 1, 1, 1, GL_RGB, GL_UNSIGNED_BYTE, pixel);
        return glGetError() != GL_NO_ERROR || memcmp(pixel, frame + 15, 3) != 0;
      }
      glXSwapBuffers(d, win);
      redraw = 0;
    }
    usleep(16000);
  }
}
