/* Bounded multi-window development compositor for a disposable, unprivileged
 * guest.
 */
#define _GNU_SOURCE
#include "wayland-seat.h"
#include "xdg-shell-server.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wayland-server.h>
#include <zlib.h>

#include <pthread.h>
#include <stdatomic.h>
static struct wl_display *server;
#define LIMIT 16
struct window {
  struct window *parent;
  int grabbed;
  struct wl_resource *surface, *xdg, *top, *pending, *callback;
  struct wl_listener buffer_gone;
  int configured, mapped, x, y, w, h, scale, unmap, popup, dx, dy, ready;
  uint32_t serial;
  unsigned char *pixels;
};
static struct window windows[LIMIT], *stack[LIMIT];
static int count, port, dirty, width = 640, height = 400;
static struct window *drag;
static int edge, start_x, start_y, start_w, start_h;
static unsigned char rgb[800 * 600 * 3], packed[sizeof rgb + 4096];
static atomic_int sending;
static pthread_t writer;
#include "wayland-clipboard.h"
static void focus(struct window *win) {
  seat_origin(win ? win->x : 0, win ? win->y : 0);
  seat_focus(win ? win->surface : NULL);
  clipboard_focus();
}
static void hide(struct window *win) {
  if (drag == win)
    drag = NULL;
  if (!win->mapped)
    return;
  win->grabbed = 0;
  for (int i = 0; i < count; i++)
    if (stack[i] == win) {
      memmove(stack + i, stack + i + 1, (count - i - 1) * sizeof *stack);
      count--;
      break;
    }
  win->mapped = 0;
  dirty = 1;
  focus(count ? stack[count - 1] : NULL);
}
static void raise_window(struct window *win) {
  if (win->mapped && stack[count - 1] == win)
    return;
  hide(win);
  stack[count++] = win;
  win->mapped = 1;
  dirty = 1;
  focus(win);
}
static void destroy(struct wl_client *c, struct wl_resource *r) {
  wl_resource_destroy(r);
}
static void ignore(struct wl_client *c, struct wl_resource *r) {}
static void text(struct wl_client *c, struct wl_resource *r, const char *s) {}
static void size(struct wl_client *c, struct wl_resource *r, int32_t x,
                 int32_t y) {}
static void area(struct wl_client *c, struct wl_resource *r, int32_t x,
                 int32_t y, int32_t w, int32_t h) {}
static void object(struct wl_client *c, struct wl_resource *r,
                   struct wl_resource *o) {}
static void unsupported(struct wl_client *c, struct wl_resource *r,
                        uint32_t id) {
  wl_resource_post_error(r, 0, "unsupported surface role");
}

static void detached(struct wl_listener *listener, void *data) {
  struct window *win = wl_container_of(listener, win, buffer_gone);
  wl_list_remove(&listener->link);
  win->pending = NULL;
}
static void attach(struct wl_client *c, struct wl_resource *r,
                   struct wl_resource *b, int32_t x, int32_t y) {
  struct window *win = wl_resource_get_user_data(r);
  if (win->pending)
    detached(&win->buffer_gone, NULL);
  win->pending = b;
  win->unmap = !b;
  if (b) {
    win->buffer_gone.notify = detached;
    wl_resource_add_destroy_listener(b, &win->buffer_gone);
  }
}
static void clear_resource(struct wl_resource *r) {
  struct window *win = wl_resource_get_user_data(r);
  if (r == win->top || r == win->surface || r == win->xdg) {
    for (int i = 0; i < LIMIT; i++)
      if (windows[i].parent == win) {
        windows[i].parent = NULL;
        if (windows[i].popup && windows[i].top) {
          xdg_popup_send_popup_done(windows[i].top);
          hide(&windows[i]);
        }
      }
    win->parent = NULL;
  }
  if (r == win->surface) {
    hide(win);
    if (win->pending)
      detached(&win->buffer_gone, NULL);
    free(win->pixels);
    win->pixels = NULL;
    win->surface = NULL;
  }
  if (r == win->top) {
    hide(win);
    win->top = NULL;
    win->configured = win->serial = win->popup = 0;
  }
  if (r == win->xdg) {
    hide(win);
    win->xdg = NULL;
  }
  if (r == win->callback)
    win->callback = NULL;
}
static void frame(struct wl_client *c, struct wl_resource *r, uint32_t id) {
  struct window *win = wl_resource_get_user_data(r);
  if (win->callback) {
    wl_resource_post_error(r, 0, "one outstanding callback supported");
    return;
  }
  win->callback = wl_resource_create(c, &wl_callback_interface, 1, id);
  if (win->callback)
    wl_resource_set_implementation(win->callback, NULL, win, clear_resource);
}
static int send_all(const void *data, size_t length) {
  const unsigned char *p = data;
  while (length) {
    ssize_t n = write(port, p, length);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return -1;
    p += n;
    length -= n;
  }
  return 0;
}
static int response(char *line, size_t capacity) {
  for (size_t i = 0; i + 1 < capacity; ++i) {
    if (read(port, line + i, 1) != 1)
      return -1;
    if (line[i] == '\n') {
      line[i] = 0;
      return 0;
    }
  }
  return -1;
}
static int present(void) {
  z_stream stream = {0};
  if (deflateInit2(&stream, 1, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY) != Z_OK)
    return -1;
  stream.next_in = rgb;
  stream.avail_in = width * height * 3;
  stream.next_out = packed;
  stream.avail_out = sizeof packed;
  int result = deflate(&stream, Z_FINISH);
  size_t length = stream.total_out;
  deflateEnd(&stream);
  char line[80];
  int n = snprintf(line, sizeof line, "gzip %zu frame %d %d\n", length, width,
                   height);
  if (result != Z_STREAM_END || send_all(line, n) || send_all(packed, length) ||
      response(line, sizeof line) || strcmp(line, "ok"))
    return -1;
  return 0;
}
static void *publish(void *unused) {
  atomic_store(&sending, present() ? -1 : 2);
  return NULL;
}
static void compose(void) {
  memset(rgb, 0, sizeof rgb);
  for (int i = 0; i < count; i++) {
    struct window *win = stack[i];
    for (int y = 0; y < win->h && win->y + y < height; y++)
      for (int x = 0; x < win->w && win->x + x < width; x++) {
        unsigned char *dst = rgb + 3 * ((win->y + y) * width + win->x + x),
                      *src = win->pixels + 4 * (y * win->w + x);
        for (int j = 0; j < 3; j++) {
          int v = src[2 - j] + dst[j] * (255 - src[3]) / 255;
          dst[j] = v > 255 ? 255 : v;
        }
      }
  }
  atomic_store(&sending, 1);
  dirty = 0;
  if (pthread_create(&writer, NULL, publish, NULL))
    wl_display_terminate(server);
}
static void commit(struct wl_client *c, struct wl_resource *r) {
  struct window *win = wl_resource_get_user_data(r);
  if (win->callback)
    win->ready = 1;
  if (win->unmap) {
    hide(win);
    win->unmap = 0;
    win->configured = win->serial = 0;
    return;
  }
  if (win->top && win->xdg && !win->serial) {
    struct wl_array states;
    wl_array_init(&states);
    if (win->popup)
      xdg_popup_send_configure(win->top, win->dx, win->dy, win->w, win->h);
    else
      xdg_toplevel_send_configure(win->top, width - win->x, height - win->y,
                                  &states);
    win->serial = wl_display_next_serial(server);
    xdg_surface_send_configure(win->xdg, win->serial);
  }
  if (win->pending) {
    if (!win->top || !win->xdg) {
      wl_buffer_send_release(win->pending);
      detached(&win->buffer_gone, NULL);
      return;
    }
    struct wl_shm_buffer *b = wl_shm_buffer_get(win->pending);
    if ((!win->configured && !win->mapped) || !b) {
      wl_resource_post_error(r, 0, "expected configured shm buffer");
      return;
    }
    int w = wl_shm_buffer_get_width(b), h = wl_shm_buffer_get_height(b),
        stride = wl_shm_buffer_get_stride(b);
    uint32_t format = wl_shm_buffer_get_format(b);
    if (w < 1 || h < 1 || w > 2048 || h > 1536 || w % win->scale ||
        h % win->scale || stride < w * 4 || stride > 65536 ||
        (format != WL_SHM_FORMAT_XRGB8888 &&
         format != WL_SHM_FORMAT_ARGB8888)) {
      wl_resource_post_error(r, 0, "unsupported shm geometry or format");
      return;
    }
    win->w = w / win->scale;
    win->h = h / win->scale;
    int cols = win->w > width ? width : win->w,
        rows = win->h > height ? height : win->h;
    win->w = cols;
    win->h = rows;
    free(win->pixels);
    win->pixels = malloc(rows * cols * 4);
    if (!win->pixels) {
      hide(win);
      wl_client_post_no_memory(c);
      return;
    }
    wl_shm_buffer_begin_access(b);
    const unsigned char *src = wl_shm_buffer_get_data(b);
    for (int y = 0; y < rows; y++)
      for (int x = 0; x < cols; x++) {
        unsigned char *dst = win->pixels + 4 * (y * cols + x);
        memcpy(dst, src + (y * stride + x * 4) * win->scale, 4);
        if (format == WL_SHM_FORMAT_XRGB8888)
          dst[3] = 255;
      }
    wl_shm_buffer_end_access(b);
    wl_buffer_send_release(win->pending);
    detached(&win->buffer_gone, NULL);
    if (!win->mapped)
      raise_window(win);
    dirty = 1;
  }
}
static void scale(struct wl_client *c, struct wl_resource *r, int32_t value) {
  struct window *win = wl_resource_get_user_data(r);
  if (value < 1 || value > 4)
    wl_resource_post_error(r, WL_SURFACE_ERROR_INVALID_SCALE,
                           "scale out of range");
  else
    win->scale = value;
}
static void transform(struct wl_client *c, struct wl_resource *r,
                      int32_t value) {
  if (value != WL_OUTPUT_TRANSFORM_NORMAL)
    wl_resource_post_error(r, WL_SURFACE_ERROR_INVALID_TRANSFORM,
                           "unsupported transform");
}
static const struct wl_surface_interface surface_ops = {
    .set_buffer_scale = scale,
    .set_buffer_transform = transform,
    .destroy = destroy,
    .attach = attach,
    .damage = area,
    .frame = frame,
    .set_opaque_region = object,
    .set_input_region = object,
    .commit = commit,
    .damage_buffer = area};
static void make_surface(struct wl_client *c, struct wl_resource *r,
                         uint32_t id) {
  for (int i = 0; i < LIMIT; i++) {
    struct window *win = windows + i;
    if (win->surface || win->xdg || win->top || win->callback)
      continue;
    *win = (struct window){.scale = 1};
    win->surface = wl_resource_create(c, &wl_surface_interface,
                                      wl_resource_get_version(r), id);
    if (win->surface)
      wl_resource_set_implementation(win->surface, &surface_ops, win,
                                     clear_resource);
    return;
  }
  unsupported(c, r, id);
}
static const struct wl_region_interface region_ops = {
    .destroy = destroy, .add = area, .subtract = area};
static void region(struct wl_client *c, struct wl_resource *r, uint32_t id) {
  struct wl_resource *reg = wl_resource_create(c, &wl_region_interface, 1, id);
  if (reg)
    wl_resource_set_implementation(reg, &region_ops, NULL, NULL);
}
static const struct wl_compositor_interface compositor_ops = {
    .create_surface = make_surface, .create_region = region};
static void move_window(struct wl_client *c, struct wl_resource *r,
                        struct wl_resource *seat, uint32_t serial) {
  struct window *win = wl_resource_get_user_data(r);
  struct ozma_seat_client *device = wl_resource_get_user_data(seat);
  if (!win->mapped || win->surface != ozma_seat.focus ||
      !ozma_seat.mouse_mask || !serial || device->pointer_serial != serial)
    return;
  drag = win;
  edge = 0;
  start_x = ozma_seat.mouse_x - win->x;
  start_y = ozma_seat.mouse_y - win->y;
}
static void resize_window(struct wl_client *c, struct wl_resource *r,
                          struct wl_resource *seat, uint32_t serial,
                          uint32_t edges) {
  if (edges != XDG_TOPLEVEL_RESIZE_EDGE_RIGHT &&
      edges != XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM &&
      edges != XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM_RIGHT)
    return;
  drag = NULL;
  move_window(c, r, seat, serial);
  if (drag) {
    edge = edges;
    start_w = drag->w;
    start_h = drag->h;
  }
}
static void menu(struct wl_client *c, struct wl_resource *r,
                 struct wl_resource *seat, uint32_t serial, int32_t x,
                 int32_t y) {}
static void set_parent(struct wl_client *c, struct wl_resource *r,
                       struct wl_resource *parent) {
  struct window *win = wl_resource_get_user_data(r),
                *owner = parent ? wl_resource_get_user_data(parent) : NULL;
  for (struct window *p = owner; p; p = p->parent)
    if (p == win) {
      wl_resource_post_error(r, 0, "parent cycle");
      return;
    }
  win->parent = owner;
  if (owner && !win->mapped) {
    win->x = (owner->x + 24) % width;
    win->y = (owner->y + 24) % height;
  }
}
static const struct xdg_toplevel_interface top_ops = {.destroy = destroy,
                                                      .move = move_window,
                                                      .resize = resize_window,
                                                      .show_window_menu = menu,
                                                      .set_title = text,
                                                      .set_app_id = text,
                                                      .set_min_size = size,
                                                      .set_max_size = size,
                                                      .set_parent = set_parent,
                                                      .set_fullscreen = object,
                                                      .unset_fullscreen =
                                                          ignore,
                                                      .set_maximized = ignore,
                                                      .unset_maximized = ignore,
                                                      .set_minimized = ignore};
static void toplevel(struct wl_client *c, struct wl_resource *r, uint32_t id) {
  struct window *win = wl_resource_get_user_data(r);
  if (win->top || !win->surface) {
    unsupported(c, r, id);
    return;
  }
  win->x = win->y = (count % 6) * 24;
  win->top = wl_resource_create(c, &xdg_toplevel_interface, 1, id);
  if (win->top)
    wl_resource_set_implementation(win->top, &top_ops, win, clear_resource);
}
static void ack(struct wl_client *c, struct wl_resource *r, uint32_t value) {
  struct window *win = wl_resource_get_user_data(r);
  if (win->serial && win->serial == value)
    win->configured = 1;
  else
    wl_resource_post_error(r, 0, "invalid configure serial");
}
#include "wayland-popup.h"
static const struct xdg_surface_interface xdg_ops = {.destroy = destroy,
                                                     .get_toplevel = toplevel,
                                                     .get_popup = popup,
                                                     .set_window_geometry =
                                                         area,
                                                     .ack_configure = ack};
static void xdg_surface(struct wl_client *c, struct wl_resource *r, uint32_t id,
                        struct wl_resource *s) {
  struct window *win = wl_resource_get_user_data(s);
  if (win->xdg) {
    unsupported(c, r, id);
    return;
  }
  win->xdg = wl_resource_create(c, &xdg_surface_interface, 1, id);
  if (win->xdg)
    wl_resource_set_implementation(win->xdg, &xdg_ops, win, clear_resource);
}
static void pong(struct wl_client *c, struct wl_resource *r, uint32_t value) {}
static const struct xdg_wm_base_interface shell_ops = {
    .destroy = destroy,
    .create_positioner = positioner,
    .get_xdg_surface = xdg_surface,
    .pong = pong};
static void bind_global(struct wl_client *c, void *data, uint32_t v,
                        uint32_t id) {
  struct wl_resource *r = wl_resource_create(c, data, v, id);
  const void *ops = data == &wl_compositor_interface
                        ? (const void *)&compositor_ops
                        : (const void *)&shell_ops;
  if (r)
    wl_resource_set_implementation(r, ops, NULL, NULL);
}
static void output(struct wl_client *c, void *data, uint32_t v, uint32_t id) {
  struct wl_resource *r = wl_resource_create(c, &wl_output_interface, v, id);
  if (!r)
    return;
  wl_output_send_geometry(r, 0, 0, width / 4, height / 4, 0, "Ozma", "Guest",
                          0);
  wl_output_send_mode(r, 3, width, height, 25000);
  if (v >= 2) {
    wl_output_send_scale(r, 1);
    wl_output_send_done(r);
  }
}
static int input(void *timer) {
  char line[80];
  int state = atomic_load(&sending);
  if (state == 1)
    goto again;
  if (state) {
    pthread_join(writer, NULL);
    atomic_store(&sending, 0);
    if (state < 0) {
      wl_display_terminate(server);
      return 0;
    }
  }

  if (count && (state || !dirty)) {
    if (send_all("input\n", 6) || response(line, sizeof line)) {
      wl_display_terminate(server);
      return 0;
    }
    int x, y;
    unsigned mask;
    if (sscanf(line, "mouse %d %d %u", &x, &y, &mask) == 3 && mask &&
        !ozma_seat.mouse_mask) {
      struct window *front = stack[count - 1];
      if (front->grabbed &&
          (x < front->x || y < front->y || x >= front->x + front->w ||
           y >= front->y + front->h)) {
        xdg_popup_send_popup_done(front->top);
        hide(front);
        goto again;
      }
      for (int i = count - 1; i >= 0; i--) {
        struct window *w = stack[i];
        if (x >= w->x && x < w->x + w->w && y >= w->y && y < w->y + w->h) {
          for (int j = i + 1; j < count; j++)
            if (stack[j]->parent == w)
              w = stack[j];
          raise_window(w);
          break;
        }
      }
    }
    if (drag && sscanf(line, "mouse %d %d %u", &x, &y, &mask) == 3) {
      if (!edge) {
        drag->x = clamp(x - start_x, width);
        drag->y = clamp(y - start_y, height);
        seat_origin(drag->x, drag->y);
        dirty = 1;
      } else if (drag->configured) {
        int w = start_w + ((edge & 8) ? x - drag->x - start_x : 0),
            h = start_h + ((edge & 2) ? y - drag->y - start_y : 0);
        struct wl_array states;
        wl_array_init(&states);
        xdg_toplevel_send_configure(
            drag->top, 1 + clamp(w - 1, width - drag->x),
            1 + clamp(h - 1, height - drag->y), &states);
        drag->serial = wl_display_next_serial(server);
        drag->configured = 0;
        xdg_surface_send_configure(drag->xdg, drag->serial);
      }
      if (!mask)
        drag = NULL;
    }
    if (!strcmp(line,"close")) {
      struct window *front=stack[count-1];
      if(front->popup)xdg_popup_send_popup_done(front->top);
      else xdg_toplevel_send_close(front->top);
    } else if (strcmp(line, "none"))
      seat_input(line);
  }
  if (dirty && count)
    compose();
  for (int i = 0; i < LIMIT; i++) {
    struct window *win = windows + i;
    if (win->ready && win->callback) {
      win->ready = 0;
      wl_callback_send_done(win->callback, ozma_seat_time());
      wl_resource_destroy(win->callback);
    }
  }
again:
  wl_event_source_timer_update(*(struct wl_event_source **)timer, 40);
  return 0;
}
int main(void) {
  signal(SIGCHLD, SIG_IGN);
  port = open("/dev/ozdisplay", O_RDWR | O_CLOEXEC | O_NOCTTY);
  if (port < 0)
    return 1;
  server = wl_display_create();
  if (!server || wl_display_init_shm(server))
    return 2;
  wl_global_create(server, &wl_compositor_interface, 4,
                   (void *)&wl_compositor_interface, bind_global);
  wl_global_create(server, &xdg_wm_base_interface, 1,
                   (void *)&xdg_wm_base_interface, bind_global);
  const char *mode = getenv("OZMA_OUTPUT");
  if (mode && !strcmp(mode, "800x600")) {
    width = 800;
    height = 600;
  }
  if (mode && !strcmp(mode, "320x200")) {
    width = 320;
    height = 200;
  }
  wl_global_create(server, &wl_output_interface, 2, NULL, output);
  wl_global_create(server, &wl_data_device_manager_interface, 1, NULL,
                   data_manager);
  seat_init(server);
  struct wl_event_source *timer =
      wl_event_loop_add_timer(wl_display_get_event_loop(server), input, &timer);
  wl_event_source_timer_update(timer, 40);
  if (wl_display_add_socket(server, "wayland-0"))
    return 3;
  wl_display_run(server);
  wl_display_destroy_clients(server);
  wl_display_destroy(server);
  return 1;
}
