/* Standard client fixture: prove wl_keyboard and wl_pointer delivery from the
 * host. */
#define _GNU_SOURCE
#include "xdg-shell-client.h"
#include <assert.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>

static struct wl_compositor *compositor;
static struct wl_shm *shm;
static struct xdg_wm_base *shell;
static struct wl_surface *surface;
static struct wl_buffer *buffer;
static int seen_key, seen_mouse;

static void keymap(void *d, struct wl_keyboard *k, uint32_t fmt, int fd,
                   uint32_t len) {
  assert(fmt == WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 && len > 100);
  close(fd);
}
static void enter(void *d, struct wl_keyboard *k, uint32_t serial,
                  struct wl_surface *s, struct wl_array *keys) {}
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
static void capabilities(void *d, struct wl_seat *s, uint32_t caps) {
  static const struct wl_keyboard_listener keys = {
      .keymap = keymap, .enter = enter, .key = key};
  static const struct wl_pointer_listener pointer = {.enter = pointer_enter,
                                                     .motion = motion};
  wl_keyboard_add_listener(wl_seat_get_keyboard(s), &keys, NULL);
  wl_pointer_add_listener(wl_seat_get_pointer(s), &pointer, NULL);
}
static void global(void *d, struct wl_registry *r, uint32_t name,
                   const char *type, uint32_t v) {
  static const struct wl_seat_listener seat = {.capabilities = capabilities};
  if (!strcmp(type, "wl_compositor"))
    compositor = wl_registry_bind(r, name, &wl_compositor_interface, 1);
  if (!strcmp(type, "wl_shm"))
    shm = wl_registry_bind(r, name, &wl_shm_interface, 1);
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
                       struct wl_array *states) {}
int main(void) {
  static const struct wl_registry_listener registry = {.global = global};
  static const struct xdg_surface_listener listener = {.configure = configure};
  static const struct xdg_toplevel_listener role = {.configure = dimensions};
  struct wl_display *display = wl_display_connect(NULL);
  assert(display);
  wl_registry_add_listener(wl_display_get_registry(display), &registry, NULL);
  assert(wl_display_roundtrip(display) >= 0);
  int fd = memfd_create("frame", MFD_CLOEXEC);
  assert(fd >= 0 && !ftruncate(fd, 65536));
  struct wl_shm_pool *pool = wl_shm_create_pool(shm, fd, 65536);
  buffer =
      wl_shm_pool_create_buffer(pool, 0, 128, 128, 512, WL_SHM_FORMAT_XRGB8888);
  close(fd);
  surface = wl_compositor_create_surface(compositor);
  struct xdg_surface *xdg = xdg_wm_base_get_xdg_surface(shell, surface);
  xdg_surface_add_listener(xdg, &listener, NULL);
  xdg_toplevel_add_listener(xdg_surface_get_toplevel(xdg), &role, NULL);
  wl_surface_commit(surface);
  while (!seen_key || !seen_mouse)
    if (wl_display_dispatch(display) < 0)
      return 1;
  return 0;
}
