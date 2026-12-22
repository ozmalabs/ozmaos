/* Native data-device v1 clipboard. Include after seat/window declarations. */
#define CLIP_MIME "text/plain;charset=utf-8"
struct clipboard_device {
  struct wl_list link;
  struct wl_resource *resource;
};
static struct wl_list clipboard_devices;
static int clipboard_devices_ready;
static unsigned focus_epoch;
static int paste_used, copy_used;
static int focused(struct wl_client *client) {
  return ozma_seat.focus && wl_resource_get_client(ozma_seat.focus) == client;
}
/* One child per explicitly granted direction. No client I/O on the display
 * loop. */
static int transfer(int fd, int paste) {
  pid_t pid = fork();
  if (pid == 0) {
    alarm(5);
    if (dup2(fd, paste ? STDOUT_FILENO : STDIN_FILENO) < 0)
      _exit(125);
    close_range(3, ~0U, 0);
    const char *path = paste ? "/bin/ozma-paste" : "/bin/ozma-copy";
    execl(path, path, (char *)NULL);
    _exit(126);
  }
  close(fd);
  return pid > 0;
}
static void clipboard_offer_accept(struct wl_client *c, struct wl_resource *r,
                                   uint32_t serial, const char *mime) {}
static void clipboard_offer_receive(struct wl_client *c, struct wl_resource *r,
                                    const char *mime, int32_t fd) {
  if (paste_used || !focused(c) ||
      (uintptr_t)wl_resource_get_user_data(r) != focus_epoch ||
      strcmp(mime, CLIP_MIME) || access("/native-paste", F_OK)) {
    close(fd);
    return;
  }
  paste_used = transfer(fd, 1);
}
static void clipboard_offer_destroy(struct wl_client *c,
                                    struct wl_resource *r) {
  wl_resource_destroy(r);
}
static const struct wl_data_offer_interface clipboard_offer_ops = {
    .accept = clipboard_offer_accept,
    .receive = clipboard_offer_receive,
    .destroy = clipboard_offer_destroy};
static void clipboard_source_offer(struct wl_client *c, struct wl_resource *r,
                                   const char *mime) {
  if (!strcmp(mime, CLIP_MIME))
    wl_resource_set_user_data(r, (void *)CLIP_MIME);
  else if (!strcmp(mime, "text/plain") && !wl_resource_get_user_data(r))
    wl_resource_set_user_data(r, (void *)"text/plain");
}
static void clipboard_source_destroy(struct wl_client *c,
                                     struct wl_resource *r) {
  wl_resource_destroy(r);
}
static const struct wl_data_source_interface clipboard_source_ops = {
    .offer = clipboard_source_offer, .destroy = clipboard_source_destroy};
static void clipboard_selection(struct wl_client *c, struct wl_resource *r,
                                struct wl_resource *src, uint32_t serial) {
  if (!src)
    return;
  const char *mime = wl_resource_get_user_data(src);
  int valid_serial = 0;
  struct ozma_seat_client *seat;
  wl_list_for_each(seat, &ozma_seat.clients, link) {
    if (serial && wl_resource_get_client(seat->resource) == c &&
        (serial == seat->key_serial || serial == seat->enter_serial ||
         serial == seat->pointer_serial))
      valid_serial = 1;
  }
  if (copy_used || !focused(c) || !valid_serial || !mime ||
      access("/native-copy", F_OK)) {
    wl_data_source_send_cancelled(src);
    return;
  }
  int fds[2];
  if (pipe2(fds, O_CLOEXEC))
    return;
  copy_used = transfer(fds[0], 0);
  if (copy_used)
    wl_data_source_send_send(src, mime, fds[1]);
  close(fds[1]);
}
static void clipboard_device_release(struct wl_client *c,
                                     struct wl_resource *r) {
  wl_resource_destroy(r);
}
static void clipboard_device_selection(struct wl_client *c,
                                       struct wl_resource *r,
                                       struct wl_resource *src,
                                       uint32_t serial) {
  clipboard_selection(c, r, src, serial);
}
static void reject_drag(struct wl_client *client, struct wl_resource *device,
                        struct wl_resource *src, struct wl_resource *origin,
                        struct wl_resource *icon, uint32_t serial) {
  if (src)
    wl_data_source_send_cancelled(src);
}
static const struct wl_data_device_interface clipboard_device_ops = {
    .start_drag = reject_drag,
    .set_selection = clipboard_device_selection,
    .release = clipboard_device_release};
static void clipboard_device_gone(struct wl_resource *r) {
  struct clipboard_device *d = wl_resource_get_user_data(r);
  wl_list_remove(&d->link);
  free(d);
}
static void clipboard_manager_source(struct wl_client *c, struct wl_resource *r,
                                     uint32_t id) {
  struct wl_resource *src =
      wl_resource_create(c, &wl_data_source_interface, 1, id);
  if (src)
    wl_resource_set_implementation(src, &clipboard_source_ops, NULL, NULL);
}
static void offer_paste(struct wl_resource *dev);
static void clipboard_manager_device(struct wl_client *c, struct wl_resource *r,
                                     uint32_t id, struct wl_resource *seat) {
  struct wl_resource *dev =
      wl_resource_create(c, &wl_data_device_interface, 1, id);
  struct clipboard_device *d = calloc(1, sizeof *d);
  if (!dev || !d) {
    if (dev)
      wl_resource_destroy(dev);
    free(d);
    wl_client_post_no_memory(c);
    return;
  }
  if (!clipboard_devices_ready) {
    wl_list_init(&clipboard_devices);
    clipboard_devices_ready = 1;
  }
  d->resource = dev;
  wl_list_insert(clipboard_devices.prev, &d->link);
  wl_resource_set_implementation(dev, &clipboard_device_ops, d,
                                 clipboard_device_gone);
  offer_paste(dev);
}
static const struct wl_data_device_manager_interface clipboard_manager_ops = {
    .create_data_source = clipboard_manager_source,
    .get_data_device = clipboard_manager_device};
static void data_manager(struct wl_client *c, void *data, uint32_t v,
                         uint32_t id) {
  struct wl_resource *r =
      wl_resource_create(c, &wl_data_device_manager_interface, 1, id);
  if (r)
    wl_resource_set_implementation(r, &clipboard_manager_ops, NULL, NULL);
}
static void offer_paste(struct wl_resource *dev) {
  struct wl_client *client = wl_resource_get_client(dev);
  if (!focused(client))
    return;
  if (paste_used || access("/native-paste", F_OK)) {
    wl_data_device_send_selection(dev, NULL);
    return;
  }
  struct wl_resource *offer =
      wl_resource_create(client, &wl_data_offer_interface, 1, 0);
  if (!offer)
    return;
  wl_resource_set_implementation(offer, &clipboard_offer_ops,
                                 (void *)(uintptr_t)focus_epoch, NULL);
  wl_data_device_send_data_offer(dev, offer);
  wl_data_offer_send_offer(offer, CLIP_MIME);
  wl_data_device_send_selection(dev, offer);
}
static void clipboard_focus(void) {
  focus_epoch++;
  if (!clipboard_devices_ready)
    return;
  struct clipboard_device *d;
  wl_list_for_each(d, &clipboard_devices, link) offer_paste(d->resource);
}
