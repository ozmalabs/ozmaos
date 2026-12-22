/* Standard client fixture: prove wl_keyboard and wl_pointer delivery from the
 * host. */
#define _GNU_SOURCE
#include "xdg-shell-client.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>

static struct wl_compositor *compositor;
static struct wl_shm *shm;
static struct xdg_wm_base *shell;
static struct wl_surface *surface;
static struct wl_buffer *buffer;
static int seen_key, seen_mouse, seen_shift, resized, released;
static struct wl_seat *seat_device;
static struct wl_data_device_manager *manager;
static struct wl_data_device *device;
static int copied;
static uint32_t enter_serial;
static uint32_t popup_serial;
static int dismissed;
static void send_text(void *d, struct wl_data_source *src, const char *mime,
                      int fd) {
  assert(!strcmp(mime, "text/plain;charset=utf-8"));
  assert(write(fd, "guest reply", 11) == 11);
  close(fd);
  copied = 1;
}
static void offer(void *d, struct wl_data_device *dev,
                  struct wl_data_offer *o) {}
static void selection(void *d, struct wl_data_device *dev,
                      struct wl_data_offer *o) {
  if (!o)
    return;
  int fds[2];
  assert(!pipe(fds));
  wl_data_offer_receive(o, "text/plain;charset=utf-8", fds[1]);
  close(fds[1]);
  assert(wl_display_flush(d) >= 0);
  char data[32] = {0};
  size_t used = 0;
  ssize_t n;
  while ((n = read(fds[0], data + used, sizeof data - used)) > 0)
    used += n;
  close(fds[0]);
  assert(used == 7 && !memcmp(data, "Héllo\n", 7));
  static const struct wl_data_source_listener source_listener = {.send =
                                                                     send_text};
  struct wl_data_source *src =
      wl_data_device_manager_create_data_source(manager);
  wl_data_source_add_listener(src, &source_listener, NULL);
  wl_data_source_offer(src, "text/plain;charset=utf-8");
  wl_data_device_set_selection(dev, src, enter_serial);
}
static struct xdg_toplevel *main_window;
static void button(void *d, struct wl_pointer *p, uint32_t serial,
                   uint32_t time, uint32_t code, uint32_t state) {
  if (code != 0x110)
    return;
  if (state && released)
    popup_serial = serial;
  else if (state)
    xdg_toplevel_resize(main_window, seat_device, serial,
                        XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM_RIGHT);
  else
    released = 1;
}
static void modifiers(void *d, struct wl_keyboard *k, uint32_t serial,
                      uint32_t depressed, uint32_t latched, uint32_t locked,
                      uint32_t group) {
  if (depressed & 1)
    seen_shift = 1;
}

static void keymap(void *d, struct wl_keyboard *k, uint32_t fmt, int fd,
                   uint32_t len) {
  assert(fmt == WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 && len > 100);
  close(fd);
}
static void enter(void *d, struct wl_keyboard *k, uint32_t serial,
                  struct wl_surface *s, struct wl_array *keys) {
  enter_serial = serial;
}
static void key(void *d, struct wl_keyboard *k, uint32_t serial, uint32_t t,
                uint32_t code, uint32_t state) {
  if (code == 30 && state == WL_KEYBOARD_KEY_STATE_PRESSED)
    seen_key = 1;
}
static void pointer_enter(void *d, struct wl_pointer *p, uint32_t serial,
                          struct wl_surface *s, wl_fixed_t x, wl_fixed_t y) {}
static void motion(void *d, struct wl_pointer *p, uint32_t t, wl_fixed_t x,
                   wl_fixed_t y) {
  if (wl_fixed_to_int(x) == 12 && wl_fixed_to_int(y) == 34)
    seen_mouse = 1;
}
static void key_leave(void *d, struct wl_keyboard *k, uint32_t serial,
                      struct wl_surface *s) {}
static void pointer_leave(void *d, struct wl_pointer *p, uint32_t serial,
                          struct wl_surface *s) {}
static void capabilities(void *d, struct wl_seat *s, uint32_t caps) {
  seat_device = s;
  static const struct wl_keyboard_listener keys = {.keymap = keymap,
                                                   .enter = enter,
                                                   .leave = key_leave,
                                                   .key = key,
                                                   .modifiers = modifiers};
  static const struct wl_pointer_listener pointer = {.enter = pointer_enter,
                                                     .leave = pointer_leave,
                                                     .motion = motion,
                                                     .button = button};
  wl_keyboard_add_listener(wl_seat_get_keyboard(s), &keys, NULL);
  wl_pointer_add_listener(wl_seat_get_pointer(s), &pointer, NULL);
}
static void global(void *d, struct wl_registry *r, uint32_t name,
                   const char *type, uint32_t v) {
  static const struct wl_seat_listener seat = {.capabilities = capabilities};
  if (!strcmp(type, "wl_compositor"))
    compositor = wl_registry_bind(r, name, &wl_compositor_interface, 3);
  if (!strcmp(type, "wl_shm"))
    shm = wl_registry_bind(r, name, &wl_shm_interface, 1);
  if (!strcmp(type, "wl_data_device_manager"))
    manager = wl_registry_bind(r, name, &wl_data_device_manager_interface, 1);
  if (!strcmp(type, "xdg_wm_base"))
    shell = wl_registry_bind(r, name, &xdg_wm_base_interface, 1);
  if (!strcmp(type, "wl_seat"))
    wl_seat_add_listener(wl_registry_bind(r, name, &wl_seat_interface, 1),
                         &seat, NULL);
}
static void configure(void *d, struct xdg_surface *xdg, uint32_t serial) {
  xdg_surface_ack_configure(xdg, serial);
  wl_surface_attach(surface, buffer, 0, 0);
  wl_surface_commit(surface);
}
static void dimensions(void *d, struct xdg_toplevel *t, int32_t w, int32_t h,
                       struct wl_array *states) {
  if (t == main_window && w == 138 && h == 138)
    resized = 1;
}
static void placed(void *d, struct xdg_popup *p, int32_t x, int32_t y,
                   int32_t w, int32_t h) {
  assert(x == 8 && y == 16 && w == 32 && h == 32);
}
static void popup_done(void *data, struct xdg_popup *popup) { dismissed = 1; }
int main(int argc, char **argv) {
  int grab = argc == 2 && !strcmp(argv[1], "grab");
  static const struct wl_registry_listener registry = {.global = global};
  static const struct xdg_surface_listener listener = {.configure = configure};
  static const struct xdg_toplevel_listener role = {.configure = dimensions};
  struct wl_display *display = wl_display_connect(NULL);
  assert(display);
  wl_registry_add_listener(wl_display_get_registry(display), &registry, NULL);
  assert(wl_display_roundtrip(display) >= 0);
  assert(wl_display_roundtrip(display) >= 0);
  static const struct wl_data_device_listener devices = {
      .data_offer = offer, .selection = selection};
  device = wl_data_device_manager_get_data_device(manager, seat_device);
  wl_data_device_add_listener(device, &devices, display);
  int fd = memfd_create("frame", MFD_CLOEXEC);
  assert(fd >= 0 && !ftruncate(fd, 65536));
  struct wl_shm_pool *pool = wl_shm_create_pool(shm, fd, 65536);
  buffer =
      wl_shm_pool_create_buffer(pool, 0, 128, 128, 512, WL_SHM_FORMAT_XRGB8888);
  uint32_t *pixels =
      mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  assert(pixels != MAP_FAILED);
  int gpu = argc == 2 && !strcmp(argv[1], "virgl");
  if (gpu) {
    FILE *file = fopen("/tmp/virgl-frame", "rb");
    assert(file && fread(pixels, 1, 65536, file) == 65536);
    fclose(file);
  }
  close(fd);
  surface = wl_compositor_create_surface(compositor);
  struct xdg_surface *xdg = xdg_wm_base_get_xdg_surface(shell, surface);
  xdg_surface_add_listener(xdg, &listener, NULL);
  main_window = xdg_surface_get_toplevel(xdg);
  xdg_toplevel_add_listener(main_window, &role, NULL);
  wl_surface_commit(surface);
  assert(wl_display_roundtrip(display) >= 0);
  assert(wl_display_roundtrip(display) >= 0);
  if (gpu) {
    sleep(3);
    return 0;
  }
  while (!seen_key || !seen_mouse || !seen_shift || !resized || !released ||
         !copied)
    if (wl_display_dispatch(display) < 0)
      return 1;
  assert(wl_display_roundtrip(display) >= 0);
  assert(wl_display_roundtrip(display) >= 0);
  for (int i = 0; i < 16384; i++)
    pixels[i] = 0xff0000;
  surface = wl_compositor_create_surface(compositor);
  struct xdg_surface *dialog = xdg_wm_base_get_xdg_surface(shell, surface);
  xdg_surface_add_listener(dialog, &listener, NULL);
  struct xdg_toplevel *child = xdg_surface_get_toplevel(dialog);
  xdg_toplevel_set_parent(child, main_window);
  xdg_toplevel_add_listener(child, &role, NULL);
  wl_surface_set_buffer_scale(surface, 2);
  wl_surface_commit(surface);
  assert(wl_display_roundtrip(display) >= 0);
  assert(wl_display_roundtrip(display) >= 0);
  while (grab && !popup_serial)
    assert(wl_display_dispatch(display) >= 0);
  for (int i = 0; i < 16384; i++)
    pixels[i] = 0x00ff00;
  surface = wl_compositor_create_surface(compositor);
  struct xdg_surface *menu = xdg_wm_base_get_xdg_surface(shell, surface);
  xdg_surface_add_listener(menu, &listener, NULL);
  struct xdg_positioner *pos = xdg_wm_base_create_positioner(shell);
  xdg_positioner_set_size(pos, 32, 32);
  xdg_positioner_set_anchor_rect(pos, 8, 8, 8, 8);
  static const struct xdg_popup_listener popup_listener = {
      .configure = placed, .popup_done = popup_done};
  struct xdg_popup *popup = xdg_surface_get_popup(menu, dialog, pos);
  xdg_popup_add_listener(popup, &popup_listener, NULL);
  if (grab)
    xdg_popup_grab(popup, seat_device, popup_serial);
  wl_surface_set_buffer_scale(surface, 4);
  wl_surface_commit(surface);
  assert(wl_display_roundtrip(display) >= 0);
  assert(wl_display_roundtrip(display) >= 0);
  if (grab) {
    while (!dismissed)
      assert(wl_display_dispatch(display) >= 0);
    xdg_popup_destroy(popup);
    wl_display_flush(display);
  }
  sleep(1);
  return 0;
}
