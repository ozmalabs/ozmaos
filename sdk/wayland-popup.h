/* Bounded xdg-shell v1 placement and pointer-initiated popup grabs. */
struct placement {
  int x, y, w, h, dx, dy;
};
static void release_pos(struct wl_resource *r) {
  free(wl_resource_get_user_data(r));
}
static void dimensions(struct wl_client *c, struct wl_resource *r, int32_t w,
                       int32_t h) {
  struct placement *p = wl_resource_get_user_data(r);
  if (w < 1 || w > 2048 || h < 1 || h > 1536) {
    wl_resource_post_error(r, 0, "bad size");
    return;
  }
  p->w = w;
  p->h = h;
}
static void anchor(struct wl_client *c, struct wl_resource *r, int32_t x,
                   int32_t y, int32_t w, int32_t h) {
  struct placement *p = wl_resource_get_user_data(r);
  if (w < 1 || h < 1 || w > 4096 || h > 4096 || x < -4096 || x > 4096 ||
      y < -4096 || y > 4096) {
    wl_resource_post_error(r, 0, "bad anchor");
    return;
  }
  p->x = x;
  p->y = y + h;
}
static void offset(struct wl_client *c, struct wl_resource *r, int32_t x,
                   int32_t y) {
  struct placement *p = wl_resource_get_user_data(r);
  if (x < -4096 || x > 4096 || y < -4096 || y > 4096) {
    wl_resource_post_error(r, 0, "bad offset");
    return;
  }
  p->dx = x;
  p->dy = y;
}
static void hint(struct wl_client *c, struct wl_resource *r, uint32_t value) {}
static void positioner(struct wl_client *c, struct wl_resource *r,
                       uint32_t id) {
  static const struct xdg_positioner_interface ops = {
      .destroy = destroy,
      .set_size = dimensions,
      .set_anchor_rect = anchor,
      .set_anchor = hint,
      .set_gravity = hint,
      .set_constraint_adjustment = hint,
      .set_offset = offset};
  struct wl_resource *pos =
      wl_resource_create(c, &xdg_positioner_interface, 1, id);
  if (!pos)
    return;
  struct placement *p = calloc(1, sizeof *p);
  if (!p) {
    wl_client_post_no_memory(c);
    return;
  }
  wl_resource_set_implementation(pos, &ops, p, release_pos);
}
static void grab(struct wl_client *c, struct wl_resource *r,
                 struct wl_resource *seat, uint32_t serial) {
  struct window *win = wl_resource_get_user_data(r);
  struct ozma_seat_client *device = wl_resource_get_user_data(seat);
  if (win->mapped || !win->parent || win->parent->surface != ozma_seat.focus ||
      !ozma_seat.mouse_mask || !serial || device->pointer_serial != serial) {
    xdg_popup_send_popup_done(r);
    return;
  }
  win->grabbed = 1;
}
static int clamp(int n, int limit) {
  return n < 0 ? 0 : n >= limit ? limit - 1 : n;
}
static void popup(struct wl_client *c, struct wl_resource *r, uint32_t id,
                  struct wl_resource *parent, struct wl_resource *pos) {
  static const struct xdg_popup_interface ops = {.destroy = destroy,
                                                 .grab = grab};
  struct window *win = wl_resource_get_user_data(r),
                *owner = parent ? wl_resource_get_user_data(parent) : NULL;
  struct placement *p = wl_resource_get_user_data(pos);
  if (!owner || !owner->mapped || !win->surface || win->top || !p->w || !p->h) {
    unsupported(c, r, id);
    return;
  }
  win->popup = 1;
  win->parent = owner;
  win->x = clamp(owner->x + p->x + p->dx, width);
  win->y = clamp(owner->y + p->y + p->dy, height);
  win->dx = win->x - owner->x;
  win->dy = win->y - owner->y;
  win->w = p->w;
  win->h = p->h;
  win->top = wl_resource_create(c, &xdg_popup_interface, 1, id);
  if (win->top)
    wl_resource_set_implementation(win->top, &ops, win, clear_resource);
}
