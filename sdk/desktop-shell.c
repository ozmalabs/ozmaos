#define _GNU_SOURCE
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <errno.h>
#include <json-c/json.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_APPS 256
typedef struct {
  char id[65], title[160];
  int revision, workspace, running;
  Window win;
  pid_t pid, viewer;
  char dir[80];
} App;
static App apps[MAX_APPS];
static int count, workspace, offset;
static Display *d;
static Window root, shell, listwin, taskwin, wswin;
static GC gc;
static unsigned long fg, bg, accent;
static const char *catalog, *catalog_root, *kernel, *busybox;
static Atom close_atom;

static int run(char *const args[], char *output, size_t cap) {
  int p[2];
  if (pipe(p))
    return -1;
  pid_t child = fork();
  if (child < 0) {
    close(p[0]);
    close(p[1]);
    return -1;
  }
  if (!child) {
    close(p[0]);
    dup2(p[1], STDOUT_FILENO);
    close(p[1]);
    execvp(args[0], args);
    _exit(127);
  }
  close(p[1]);
  size_t n = 0;
  ssize_t got;
  while ((got = read(p[0], output + n, cap - n - 1)) > 0) {
    n += got;
    if (n + 1 >= cap)
      break;
  }
  output[n] = 0;
  close(p[0]);
  int status;
  while (waitpid(child, &status, 0) < 0)
    if (errno != EINTR)
      return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
static int list_apps(void) {
  char out[65536];
  char *args[] = {"python3", (char *)catalog, (char *)catalog_root,
                  "desktop-list", NULL};
  if (run(args, out, sizeof out))
    return -1;
  count = 0;
  json_object *rows = json_tokener_parse(out);
  if (!json_object_is_type(rows, json_type_array))
    return -1;
  for (size_t i = 0; i < json_object_array_length(rows) && count < MAX_APPS;
       i++) {
    json_object *row = json_object_array_get_idx(rows, i);
    const char *id = json_object_get_string(json_object_object_get(row, "id"));
    int rev = json_object_get_int(json_object_object_get(row, "revision"));
    if (!id || strlen(id) != 32 || strspn(id, "0123456789abcdef") != 32 ||
        rev < 1)
      return -1;
    App *app = &apps[count++];
    strcpy(app->id, id);
    app->revision = rev;
    snprintf(app->title, sizeof app->title, "%.12s r%d", id, rev);
  }
  json_object_put(rows);
  return 0;
}
static void text(Window w, int x, int y, const char *s, unsigned long color) {
  XSetForeground(d, gc, color);
  XDrawString(d, w, gc, x, y, s, (int)strlen(s));
}
static void redraw(void) {
  XClearWindow(d, shell);
  XClearWindow(d, listwin);
  XClearWindow(d, taskwin);
  XClearWindow(d, wswin);
  text(shell, 18, 26, "Ozma Desktop · approved catalog", accent);
  text(wswin, 8, 20, "Workspace 1", workspace == 0 ? accent : fg);
  text(wswin, 8, 48, "Workspace 2", workspace == 1 ? accent : fg);
  text(listwin, 12, 18, "Installed applications — click to launch", fg);
  for (int i = offset; i < count; i++) {
    int y = 42 + (i - offset) * 30;
    if (y > 490)
      break;
    XSetForeground(d, gc, apps[i].running ? 0x244c35 : bg);
    XFillRectangle(d, listwin, gc, 8, y - 17, 560, 25);
    char line[220];
    snprintf(line, sizeof line, "%s  %s", apps[i].title,
             apps[i].running ? "[running]" : "");
    text(listwin, 16, y, line, fg);
  }
  int x = 8;
  for (int i = 0; i < count; i++)
    if (apps[i].running) {
      text(taskwin, x, 20, apps[i].title, accent);
      x += 130;
    }
}
static void launch(int i) {
  App *a = &apps[i];
  if (a->running) {
    a->workspace = workspace;
    XMapRaised(d, a->win);
    return;
  }
  char prompt[260];
  snprintf(prompt, sizeof prompt, "Run %s r%d for 15 min? Y confirms", a->id,
           a->revision);
  Window dialog = XCreateSimpleWindow(d, shell, 150, 170, 500, 64, 1, fg, bg);
  XSelectInput(d, dialog, ExposureMask | KeyPressMask);
  XMapRaised(d, dialog);
  XSetInputFocus(d, dialog, RevertToParent, CurrentTime);
  XSetForeground(d, gc, fg);
  XDrawString(d, dialog, gc, 12, 34, prompt, (int)strlen(prompt));
  XEvent e;
  int yes = 0;
  for (;;) {
    XNextEvent(d, &e);
    if (e.type == Expose && e.xexpose.window == dialog)
      text(dialog, 12, 34, prompt, fg);
    if (e.type == KeyPress && e.xkey.window == dialog) {
      char k[8] = {0};
      KeySym sym;
      XLookupString(&e.xkey, k, sizeof k, &sym, NULL);
      yes = (k[0] == 'y' || k[0] == 'Y');
      break;
    }
  }
  XDestroyWindow(d, dialog);
  if (!yes)
    return;
  char temp[] = "/tmp/ozma-desktop-XXXXXX";
  char *dir = mkdtemp(temp);
  if (!dir)
    return;
  chmod(dir, 0700);
  strcpy(a->dir, dir);
  a->win = XCreateSimpleWindow(d, root, 100, 100, 640, 400, 1, fg, bg);
  XStoreName(d, a->win, a->title);
  XSetWMProtocols(d, a->win, &close_atom, 1);
  XSelectInput(d, a->win, ExposureMask | StructureNotifyMask);
  XMapWindow(d, a->win);
  XSync(d, False);
  a->workspace = workspace;
  a->running = 1;
  pid_t pid = fork();
  if (pid == 0) {
    char revision[24];
    snprintf(revision, sizeof revision, "%d", a->revision);
    char *args[] = {"python3",
                    (char *)catalog,
                    (char *)catalog_root,
                    "run",
                    a->id,
                    revision,
                    "--wayland",
                    "--session-seconds",
                    "900",
                    "--display-dir",
                    dir,
                    "--approve-dev-guest",
                    (char *)kernel,
                    (char *)busybox,
                    NULL};
    execvp(args[0], args);
    _exit(127);
  }
  a->pid = pid;
  if (pid < 0) {
    a->running = 0;
    XDestroyWindow(d, a->win);
    rmdir(dir);
    return;
  }
  a->viewer = fork();
  if (!a->viewer) {
    char parent[32];
    snprintf(parent, sizeof parent, "%lu", a->win);
    setenv("OZMA_VIEWER_PARENT", parent, 1);
    execlp("gl-viewer", "gl-viewer", dir, (char *)NULL);
    _exit(127);
  }
  redraw();
}
int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: %s CATALOG-CLI CATALOG-ROOT KERNEL BUSYBOX\n",
            argv[0]);
    return 2;
  }
  catalog = argv[1];
  catalog_root = argv[2];
  kernel = argv[3];
  busybox = argv[4];
  if (list_apps())
    return 1;
  d = XOpenDisplay(NULL);
  if (!d) {
    fprintf(stderr, "cannot open X display\n");
    return 1;
  }
  int screen = DefaultScreen(d);
  root = RootWindow(d, screen);
  fg = WhitePixel(d, screen);
  bg = BlackPixel(d, screen);
  accent = 0xffcc66;
  shell = XCreateSimpleWindow(d, root, 60, 50, 760, 560, 1, fg, bg);
  XStoreName(d, shell, "Ozma Desktop");
  XSelectInput(d, shell, ExposureMask | StructureNotifyMask);
  listwin = XCreateSimpleWindow(d, shell, 10, 42, 580, 500, 0, fg, bg);
  taskwin = XCreateSimpleWindow(d, shell, 10, 526, 580, 28, 0, fg, bg);
  wswin = XCreateSimpleWindow(d, shell, 600, 42, 150, 66, 0, fg, bg);
  XSelectInput(d, listwin, ExposureMask | ButtonPressMask);
  XSelectInput(d, taskwin, ExposureMask | ButtonPressMask);
  XSelectInput(d, wswin, ExposureMask | ButtonPressMask);
  gc = XCreateGC(d, shell, 0, NULL);
  close_atom = XInternAtom(d, "WM_DELETE_WINDOW", False);
  XSetWMProtocols(d, shell, &close_atom, 1);
  XMapSubwindows(d, shell);
  XMapWindow(d, shell);
  redraw();
  for (;;) {
    int active = 0;
    for (int i = 0; i < count; i++)
      if (apps[i].running) {
        App *a = &apps[i];
        if (waitpid(a->pid, NULL, WNOHANG) == a->pid) {
          if (a->viewer > 0) {
            kill(a->viewer, SIGTERM);
            waitpid(a->viewer, NULL, 0);
          }
          XDestroyWindow(d, a->win);
          a->running = 0;
          char frame[128];
          snprintf(frame, sizeof frame, "%s/frame.ppm", a->dir);
          unlink(frame);
          rmdir(a->dir);
          redraw();
        } else
          active++;
      }
    if (!XPending(d)) {
      struct pollfd fd = {ConnectionNumber(d), POLLIN, 0};
      poll(&fd, 1, 200);
      continue;
    }
    XEvent e;
    XNextEvent(d, &e);
    if (e.type == ClientMessage && e.xclient.data.l[0] == (long)close_atom) {
      if (e.xclient.window == shell && !active)
        break;
      for (int i = 0; i < count; i++) {
        App *a = &apps[i];
        if (!a->running || a->win != e.xclient.window)
          continue;
        struct sockaddr_un addr = {.sun_family = AF_UNIX};
        snprintf(addr.sun_path, sizeof addr.sun_path, "%s/input.sock", a->dir);
        int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (fd >= 0) {
          if (sendto(fd, "close\n", 6, 0, (void *)&addr, sizeof addr) < 0)
            perror("guest close request");
          close(fd);
        }
      }
    }
    if (e.type == Expose)
      redraw();
    if (e.type == ButtonPress) {
      if (e.xbutton.window == listwin) {
        if (e.xbutton.button == 4 || e.xbutton.button == 5) {
          if (e.xbutton.button == 4 && offset > 0)
            offset--;
          else if (e.xbutton.button == 5 && offset + 15 < count)
            offset++;
          redraw();
          continue;
        }
        if (e.xbutton.y < 25 || e.xbutton.button != 1)
          continue;
        int i = offset + (e.xbutton.y - 25) / 30;
        if (i >= 0 && i < count)
          launch(i);
      } else if (e.xbutton.window == taskwin) {
        int x = 8;
        for (int i = 0; i < count; i++)
          if (apps[i].running) {
            if (e.xbutton.x >= x && e.xbutton.x < x + 130) {
              launch(i);
              break;
            }
            x += 130;
          }
      } else if (e.xbutton.window == wswin) {
        workspace = e.xbutton.y >= 32;
        for (int i = 0; i < count; i++)
          if (apps[i].running) {
            if (apps[i].workspace == workspace)
              XMapWindow(d, apps[i].win);
            else
              XUnmapWindow(d, apps[i].win);
          }
        redraw();
      }
    }
  }
  XCloseDisplay(d);
  return 0;
}
