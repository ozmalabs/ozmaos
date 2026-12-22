/* Single-toplevel development compositor for a disposable, unprivileged guest.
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

static struct wl_display *server;
static struct wl_resource *surface, *xdg, *top, *pending, *callback;
static struct wl_listener buffer_gone;
static int port, configured, mapped;
static uint32_t serial;
static unsigned char rgb[640 * 400 * 3], packed[sizeof rgb + 4096];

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
  wl_list_remove(&listener->link);
  pending = NULL;
}
static void attach(struct wl_client *c, struct wl_resource *r,
                   struct wl_resource *b, int32_t x, int32_t y) {
  if (pending)
    detached(&buffer_gone, NULL);
  pending = b;
  if (b) {
    buffer_gone.notify = detached;
    wl_resource_add_destroy_listener(b, &buffer_gone);
  }
}
static void clear_resource(struct wl_resource *r) {
  if (r == surface) {
    seat_focus(NULL);
    if (pending)
      detached(&buffer_gone, NULL);
    surface = NULL;
    mapped = configured = 0;
  }
  if (r == top)
    top = NULL;
  if (r == xdg)
    xdg = NULL;
  if (r == callback)
    callback = NULL;
}
static void frame(struct wl_client *c, struct wl_resource *r, uint32_t id) {
  if (callback) {
    wl_resource_post_error(r, 0, "one outstanding callback supported");
    return;
  }
  callback = wl_resource_create(c, &wl_callback_interface, 1, id);
  if (callback)
    wl_resource_set_implementation(callback, NULL, NULL, clear_resource);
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
  stream.avail_in = sizeof rgb;
  stream.next_out = packed;
  stream.avail_out = sizeof packed;
  int result = deflate(&stream, Z_FINISH);
  size_t length = stream.total_out;
  deflateEnd(&stream);
  char line[80];
  int n = snprintf(line, sizeof line, "gzip %zu frame 640 400\n", length);
  if (result != Z_STREAM_END || send_all(line, n) || send_all(packed, length) ||
      response(line, sizeof line) || strcmp(line, "ok"))
    return -1;
  return 0;
}
static void commit(struct wl_client *c, struct wl_resource *r) {
  if (!top) {
    wl_resource_post_error(r, 0, "missing toplevel");
    return;
  }
  if (!serial) {
    struct wl_array states;
    wl_array_init(&states);
    xdg_toplevel_send_configure(top, 640, 400, &states);
    serial = wl_display_next_serial(server);
    xdg_surface_send_configure(xdg, serial);
  }
  if (pending) {
    struct wl_shm_buffer *b = wl_shm_buffer_get(pending);
    if (!configured || !b) {
      wl_resource_post_error(r, 0, "expected configured shm buffer");
      return;
    }
    int w = wl_shm_buffer_get_width(b), h = wl_shm_buffer_get_height(b),
        stride = wl_shm_buffer_get_stride(b);
    uint32_t format = wl_shm_buffer_get_format(b);
    if (w < 1 || h < 1 || w > 640 || h > 400 || stride < w * 4 ||
        stride > 65536 ||
        (format != WL_SHM_FORMAT_XRGB8888 &&
         format != WL_SHM_FORMAT_ARGB8888)) {
      wl_resource_post_error(r, 0, "unsupported shm geometry or format");
      return;
    }
    memset(rgb, 0, sizeof rgb);
    wl_shm_buffer_begin_access(b);
    const unsigned char *src = wl_shm_buffer_get_data(b);
    for (int y = 0; y < h; y++)
      for (int x = 0; x < w; x++) {
        const unsigned char *s = src + y * stride + x * 4;
        unsigned char *d = rgb + (640 * y + x) * 3;
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
      }
    wl_shm_buffer_end_access(b);
    wl_buffer_send_release(pending);
    detached(&buffer_gone, NULL);
    if (present()) {
      wl_display_terminate(server);
      return;
    }
    if (!mapped) {
      mapped = 1;
      seat_focus(surface);
    }
  }
  if (callback) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    wl_callback_send_done(callback, ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
    wl_resource_destroy(callback);
  }
}
static void scale(struct wl_client *c, struct wl_resource *r, int32_t value) {
  if (value != 1) wl_resource_post_error(r, WL_SURFACE_ERROR_INVALID_SCALE, "scale must be one");
}
static void transform(struct wl_client *c, struct wl_resource *r, int32_t value) {
  if (value != WL_OUTPUT_TRANSFORM_NORMAL)
    wl_resource_post_error(r, WL_SURFACE_ERROR_INVALID_TRANSFORM, "unsupported transform");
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
  if (surface) {
    unsupported(c, r, id);
    return;
  }
  serial = 0;
  surface = wl_resource_create(c, &wl_surface_interface,
                               wl_resource_get_version(r), id);
  wl_resource_set_implementation(surface, &surface_ops, NULL, clear_resource);
}
static const struct wl_region_interface region_ops = {
    .destroy = destroy, .add = area, .subtract = area};
static void region(struct wl_client *c, struct wl_resource *r, uint32_t id) {
  struct wl_resource *reg = wl_resource_create(c, &wl_region_interface, 1, id);
  wl_resource_set_implementation(reg, &region_ops, NULL, NULL);
}
static const struct wl_compositor_interface compositor_ops = {
    .create_surface = make_surface, .create_region = region};
static const struct xdg_toplevel_interface top_ops = {.destroy = destroy,
                                                      .set_title = text,
                                                      .set_app_id = text,
                                                      .set_min_size = size,
                                                      .set_max_size = size,
                                                      .set_parent = object,
                                                      .set_fullscreen = object,
                                                      .unset_fullscreen =
                                                          ignore,
                                                      .set_maximized = ignore,
                                                      .unset_maximized = ignore,
                                                      .set_minimized = ignore};
static void toplevel(struct wl_client *c, struct wl_resource *r, uint32_t id) {
  if (top) {
    unsupported(c, r, id);
    return;
  }
  top = wl_resource_create(c, &xdg_toplevel_interface, 1, id);
  wl_resource_set_implementation(top, &top_ops, NULL, clear_resource);
}
static void ack(struct wl_client *c, struct wl_resource *r, uint32_t value) {
  if (serial && serial == value)
    configured = 1;
  else
    wl_resource_post_error(r, 0, "invalid configure serial");
}
static const struct xdg_surface_interface xdg_ops = {.destroy = destroy,
                                                     .get_toplevel = toplevel,
                                                     .set_window_geometry =
                                                         area,
                                                     .ack_configure = ack};
static void xdg_surface(struct wl_client *c, struct wl_resource *r, uint32_t id,
                        struct wl_resource *s) {
  if (s != surface || xdg) {
    unsupported(c, r, id);
    return;
  }
  xdg = wl_resource_create(c, &xdg_surface_interface, 1, id);
  wl_resource_set_implementation(xdg, &xdg_ops, NULL, clear_resource);
}
static void pong(struct wl_client *c, struct wl_resource *r, uint32_t value) {}
static const struct xdg_wm_base_interface shell_ops = {
    .destroy = destroy,
    .create_positioner = unsupported,
    .get_xdg_surface = xdg_surface,
    .pong = pong};
static void bind_global(struct wl_client *c, void *data, uint32_t v,
                        uint32_t id) {
  struct wl_resource *r = wl_resource_create(c, data, v, id);
  const void *ops = data == &wl_compositor_interface
                        ? (const void *)&compositor_ops
                        : (const void *)&shell_ops;
  wl_resource_set_implementation(r, ops, NULL, NULL);
}
static int input(void *timer) {
  char line[80];
  if (mapped) {
    if (send_all("input\n", 6) || response(line, sizeof line)) {
      wl_display_terminate(server);
      return 0;
    }
    if (strcmp(line, "none"))
      seat_input(line);
  }
  wl_event_source_timer_update(*(struct wl_event_source **)timer, 40);
  return 0;
}
int main(void) {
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
