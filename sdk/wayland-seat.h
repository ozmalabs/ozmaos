#ifndef OZMA_WAYLAND_SEAT_H
#define OZMA_WAYLAND_SEAT_H

#include <wayland-server.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

/* This header is intended to be included once in the compositor translation
 * unit.  Input keysyms use the conventional Tk/X11 names (e.g. A, Left,
 * Return, space). */

struct ozma_seat_client {
  struct wl_list link;
  struct wl_resource *resource;
  struct wl_resource *keyboard;
  struct wl_resource *pointer;
  uint32_t pointer_serial;
  uint32_t pointer_buttons;
};

struct ozma_seat_state {
  struct wl_display *display;
  struct wl_global *global;
  struct wl_list clients;
  struct wl_resource *focus;
  uint32_t serial;
  uint32_t keys[256];
  size_t key_count;
  int32_t mouse_x, mouse_y;
  uint32_t mouse_mask;
};

static struct ozma_seat_state ozma_seat;

static uint32_t ozma_seat_serial(void) {
  return wl_display_next_serial(ozma_seat.display);
}

static uint32_t ozma_seat_time(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint32_t)(ts.tv_sec * 1000u + ts.tv_nsec / 1000000u);
}

static void ozma_seat_send_keymap(struct wl_resource *keyboard) {
  int fd = open("/etc/ozma-keymap", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    wl_resource_post_error(keyboard, 0, "missing keymap");
    return;
  }
  off_t size = lseek(fd, 0, SEEK_END);
  lseek(fd, 0, SEEK_SET);
  wl_keyboard_send_keymap(keyboard, WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1, fd, size);
  close(fd);
  if (wl_resource_get_version(keyboard) >= 4)
    wl_keyboard_send_repeat_info(keyboard, 25, 500);
}

static void forget_device(struct wl_resource *resource) {
  struct ozma_seat_client *c = wl_resource_get_user_data(resource);
  if (c->keyboard == resource)
    c->keyboard = NULL;
  if (c->pointer == resource)
    c->pointer = NULL;
}

static void cursor(struct wl_client *c, struct wl_resource *p, uint32_t serial,
                   struct wl_resource *s, int32_t x, int32_t y) {}

static void ozma_seat_keyboard_release(struct wl_client *client,
                                       struct wl_resource *resource) {
  (void)client;
  wl_resource_destroy(resource);
}
static const struct wl_keyboard_interface ozma_keyboard_impl = {
    .release = ozma_seat_keyboard_release};

static void ozma_seat_pointer_release(struct wl_client *client,
                                      struct wl_resource *resource) {
  (void)client;
  wl_resource_destroy(resource);
}
static const struct wl_pointer_interface ozma_pointer_impl = {
    .set_cursor = cursor, .release = ozma_seat_pointer_release};

static void ozma_seat_device_destroy(struct wl_resource *resource) {
  struct ozma_seat_client *c = wl_resource_get_user_data(resource);
  if (!c)
    return;
  if (c->keyboard) {
    wl_resource_destroy(c->keyboard);
    c->keyboard = NULL;
  }
  if (c->pointer) {
    wl_resource_destroy(c->pointer);
    c->pointer = NULL;
  }
  wl_list_remove(&c->link);
  free(c);
}

static void ozma_seat_get_pointer(struct wl_client *client,
                                  struct wl_resource *seat, uint32_t id) {
  struct ozma_seat_client *c = wl_resource_get_user_data(seat);
  if (c->pointer) {
    wl_resource_post_error(seat, 0, "pointer already requested");
    return;
  }
  c->pointer = wl_resource_create(client, &wl_pointer_interface,
                                  wl_resource_get_version(seat), id);
  if (!c->pointer) {
    wl_client_post_no_memory(client);
    return;
  }
  wl_resource_set_implementation(c->pointer, &ozma_pointer_impl, c,
                                 forget_device);
  if (ozma_seat.focus && wl_resource_get_client(ozma_seat.focus) == client) {
    uint32_t serial = ozma_seat_serial();
    c->pointer_serial = serial;
    wl_pointer_send_enter(c->pointer, serial, ozma_seat.focus,
                          wl_fixed_from_int(ozma_seat.mouse_x),
                          wl_fixed_from_int(ozma_seat.mouse_y));
  }
}

static void ozma_seat_get_keyboard(struct wl_client *client,
                                   struct wl_resource *seat, uint32_t id) {
  struct ozma_seat_client *c = wl_resource_get_user_data(seat);
  if (c->keyboard) {
    wl_resource_post_error(seat, 0, "keyboard already requested");
    return;
  }
  c->keyboard = wl_resource_create(client, &wl_keyboard_interface,
                                   wl_resource_get_version(seat), id);
  if (!c->keyboard) {
    wl_client_post_no_memory(client);
    return;
  }
  wl_resource_set_implementation(c->keyboard, &ozma_keyboard_impl, c,
                                 forget_device);
  ozma_seat_send_keymap(c->keyboard);
  if (ozma_seat.focus && wl_resource_get_client(ozma_seat.focus) == client) {
    struct wl_array keys;
    wl_array_init(&keys);
    for (size_t i = 0; i < ozma_seat.key_count; ++i) {
      uint32_t *key = wl_array_add(&keys, sizeof *key);
      if (key) *key = ozma_seat.keys[i];
    }
    wl_keyboard_send_enter(c->keyboard, ozma_seat_serial(), ozma_seat.focus,
                           &keys);
    wl_array_release(&keys);
  }
}

static void ozma_seat_bind(struct wl_client *client, void *data,
                           uint32_t version, uint32_t id) {
  (void)data;
  struct wl_resource *r = wl_resource_create(client, &wl_seat_interface,
                                             version > 5 ? 5 : version, id);
  if (!r) {
    wl_client_post_no_memory(client);
    return;
  }
  struct ozma_seat_client *c = calloc(1, sizeof *c);
  if (!c) {
    wl_resource_destroy(r);
    wl_client_post_no_memory(client);
    return;
  }
  c->resource = r;
  wl_list_insert(ozma_seat.clients.prev, &c->link);
  static const struct wl_seat_interface impl = {
      .release = ozma_seat_keyboard_release,
      .get_pointer = ozma_seat_get_pointer,
      .get_keyboard = ozma_seat_get_keyboard};
  wl_resource_set_implementation(r, &impl, c, ozma_seat_device_destroy);
  wl_seat_send_capabilities(r, WL_SEAT_CAPABILITY_POINTER |
                                   WL_SEAT_CAPABILITY_KEYBOARD);
  if (wl_resource_get_version(r) >= WL_SEAT_NAME_SINCE_VERSION)
    wl_seat_send_name(r, "ozma-seat");
}

static void seat_init(struct wl_display *display) {
  memset(&ozma_seat, 0, sizeof ozma_seat);
  ozma_seat.display = display;
  wl_list_init(&ozma_seat.clients);
  ozma_seat.global =
      wl_global_create(display, &wl_seat_interface, 5, NULL, ozma_seat_bind);
}

static void seat_focus(struct wl_resource *surface) {

  if (ozma_seat.focus == surface)
    return;
  struct wl_resource *old = ozma_seat.focus;
  ozma_seat.focus = surface;
  struct ozma_seat_client *c;
  wl_list_for_each(c, &ozma_seat.clients, link) {
    if (c->keyboard) {
      if (old &&
          wl_resource_get_client(old) == wl_resource_get_client(c->resource))
        wl_keyboard_send_leave(c->keyboard, ozma_seat_serial(), old);
      if (surface && wl_resource_get_client(surface) ==
                         wl_resource_get_client(c->resource)) {
        struct wl_array keys;
        wl_array_init(&keys);
        for (size_t i = 0; i < ozma_seat.key_count; ++i) {
          uint32_t *p = wl_array_add(&keys, sizeof *p);
          if (p)
            *p = ozma_seat.keys[i];
        }
        wl_keyboard_send_enter(c->keyboard, ozma_seat_serial(), surface, &keys);
        wl_array_release(&keys);
      }
    }
    if (c->pointer) {
      if (old &&
          wl_resource_get_client(old) == wl_resource_get_client(c->resource))
        wl_pointer_send_leave(c->pointer, ozma_seat_serial(), old);
      if (surface && wl_resource_get_client(surface) ==
                         wl_resource_get_client(c->resource)) {
        uint32_t s = ozma_seat_serial();
        c->pointer_serial = s;
        wl_pointer_send_enter(c->pointer, s, surface,
                              wl_fixed_from_int(ozma_seat.mouse_x),
                              wl_fixed_from_int(ozma_seat.mouse_y));
      }
    }
  }
}

static uint32_t ozma_keycode(const char *s) {
  static const char *letters = "qwertyuiopasdfghjklzxcvbnm";
  if (strlen(s) == 1) {
    const char *p = strchr(letters, s[0] | 32);
    if (p)
      return (p - letters) + (p - letters < 10   ? 16
                              : p - letters < 19 ? 20
                                                 : 25);
    if (*s >= '0' && *s <= '9')
      return *s == '0' ? 11 : *s - '1' + 2;
  }
  static const struct {
    const char *name;
    unsigned code;
  } keys[] = {{"space", 57},     {"Return", 28},    {"Escape", 1},
              {"Tab", 15},       {"BackSpace", 14}, {"Left", 105},
              {"Right", 106},    {"Up", 103},       {"Down", 108},
              {"Delete", 111},   {"Shift_L", 42},   {"Shift_R", 54},
              {"Control_L", 29}, {"Alt_L", 56}};
  for (size_t i = 0; i < sizeof keys / sizeof *keys; i++)
    if (!strcmp(keys[i].name, s))
      return keys[i].code;
  return 0;
}

static void seat_input(const char *line) {
  char arg[64], extra[64];
  int x, y;
  unsigned mask;
  if (sscanf(line, "mouse %d %d %u %15s", &x, &y, &mask, extra) == 3) {
    uint32_t time = ozma_seat_time();
    uint32_t old = ozma_seat.mouse_mask;
    ozma_seat.mouse_x = x;
    ozma_seat.mouse_y = y;
    ozma_seat.mouse_mask = mask;
    struct ozma_seat_client *c;
    wl_list_for_each(c, &ozma_seat.clients,
                     link) if (c->pointer && ozma_seat.focus &&
                               wl_resource_get_client(c->resource) ==
                                   wl_resource_get_client(ozma_seat.focus)) {
      wl_pointer_send_motion(c->pointer, time, wl_fixed_from_int(x),
                             wl_fixed_from_int(y));
      for (unsigned b = 0; b < 3; b++)
        if (((old ^ mask) & (1u << b)) != 0) {
          uint32_t serial = ozma_seat_serial();
          c->pointer_serial = serial;
          wl_pointer_send_button(c->pointer, serial, time,
                                 0x110 + (b == 1   ? 2
                                          : b == 2 ? 1
                                                   : 0),
                                 (mask & (1u << b))
                                     ? WL_POINTER_BUTTON_STATE_PRESSED
                                     : WL_POINTER_BUTTON_STATE_RELEASED);
        }
      if (wl_resource_get_version(c->pointer) >= 5)
        wl_pointer_send_frame(c->pointer);
    }
    return;
  }
  char state[8];
  if (sscanf(line, "key %7s %63s %15s", state, arg, extra) != 2)
    return;
  uint32_t code = ozma_keycode(arg);
  if (!code)
    return;
  int down = !strcmp(state, "down");
  if (!down && strcmp(state, "up"))
    return;
  int found = 0;
  for (size_t i = 0; i < ozma_seat.key_count; i++)
    if (ozma_seat.keys[i] == code)
      found = 1;
  if (down && !found && ozma_seat.key_count < 256)
    ozma_seat.keys[ozma_seat.key_count++] = code;
  if (!down && found) {
    for (size_t i = 0; i < ozma_seat.key_count; i++)
      if (ozma_seat.keys[i] == code) {
        ozma_seat.keys[i] = ozma_seat.keys[--ozma_seat.key_count];
        break;
      }
  }
  if (down == found)
    return;
  if (!ozma_seat.focus)
    return;
  struct ozma_seat_client *c;
  wl_list_for_each(c, &ozma_seat.clients,
                   link) if (c->keyboard &&
                             wl_resource_get_client(c->resource) ==
                                 wl_resource_get_client(ozma_seat.focus))
      wl_keyboard_send_key(c->keyboard, ozma_seat_serial(), ozma_seat_time(),
                           code,
                           down ? WL_KEYBOARD_KEY_STATE_PRESSED
                                : WL_KEYBOARD_KEY_STATE_RELEASED);
}

#endif
