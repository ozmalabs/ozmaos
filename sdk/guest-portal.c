/* Guest-private FileChooser portal. Never launch on the host session bus. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <gio/gio.h>
#include <glib-unix.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEST "org.freedesktop.portal.Desktop"
#define ROOT "/tmp/home/Documents"
#define IFACE "org.freedesktop.portal.FileChooser"
#define SETTINGS "org.freedesktop.portal.Settings"
#define REQ "org.freedesktop.portal.Request"
#define PATH "/org/freedesktop/portal/desktop"
static GDBusConnection *bus;
static GHashTable *requests;
static guint serial;
typedef struct {
  char *path, *sender, *name;
  guint reg, timer;
  gboolean cancelled;
} Request;
static const char *xml =
    "<node><interface name='org.freedesktop.portal.FileChooser'><property "
    "name='version' type='u' access='read'/><method "
    "name='OpenFile'><arg type='s' direction='in'/><arg type='s' "
    "direction='in'/><arg type='a{sv}' direction='in'/><arg type='o' "
    "direction='out'/></method><method name='SaveFile'><arg type='s' "
    "direction='in'/><arg type='s' direction='in'/><arg type='a{sv}' "
    "direction='in'/><arg type='o' "
    "direction='out'/></method></interface></node>";
static const char *settings_xml =
    "<node><interface name='org.freedesktop.portal.Settings'>"
    "<method name='Read'><arg type='s' direction='in'/><arg type='s' "
    "direction='in'/>"
    "<arg type='v' direction='out'/></method>"
    "<method name='ReadAll'><arg type='as' direction='in'/><arg "
    "type='a{sa{sv}}' direction='out'/></method>"
    "</interface></node>";
static const char *root(void) {
  const char *p = g_getenv("OZMA_GUEST_DOCUMENTS");
  return p && g_path_is_absolute(p) ? p : ROOT;
}
static const char *reqxml =
    "<node><interface name='org.freedesktop.portal.Request'><method "
    "name='Close'/></interface></node>";
static void settings_call(GDBusConnection *c, const char *sender,
                          const char *object, const char *iface,
                          const char *method, GVariant *params,
                          GDBusMethodInvocation *inv, gpointer data) {
  if (!strcmp(method, "Read")) {
    const char *ns, *key;
    g_variant_get(params, "(&s&s)", &ns, &key);
    if (!strcmp(ns, "org.freedesktop.appearance") &&
        !strcmp(key, "color-scheme"))
      g_dbus_method_invocation_return_value(
          inv, g_variant_new("(@v)",
                             g_variant_new_variant(g_variant_new_uint32(0))));
    else
      g_dbus_method_invocation_return_dbus_error(
          inv, "org.freedesktop.portal.Error.NotFound",
          "Setting is not available");
  } else {
    GVariantBuilder outer, inner;
    GVariant *namespaces;
    g_variant_get(params, "(@as)", &namespaces);
    gboolean all = g_variant_n_children(namespaces) == 0, requested = all;
    for (gsize i = 0; i < g_variant_n_children(namespaces); i++) {
      GVariant *v = g_variant_get_child_value(namespaces, i);
      const char *pattern = g_variant_get_string(v, NULL);
      requested |= !strcmp(pattern, "org.freedesktop.appearance") ||
                   !strcmp(pattern, "org.freedesktop.*") ||
                   !strcmp(pattern, "*");
      g_variant_unref(v);
    }
    g_variant_builder_init(&outer, G_VARIANT_TYPE("a{sa{sv}}"));
    if (requested) {
      g_variant_builder_init(&inner, G_VARIANT_TYPE("a{sv}"));
      g_variant_builder_add(&inner, "{sv}", "color-scheme",
                            g_variant_new_uint32(0));
      g_variant_builder_add(&outer, "{s@a{sv}}", "org.freedesktop.appearance",
                            g_variant_builder_end(&inner));
    }
    g_variant_unref(namespaces);
    g_dbus_method_invocation_return_value(
        inv, g_variant_new("(@a{sa{sv}})", g_variant_builder_end(&outer)));
  }
}
static GVariant *property_get(GDBusConnection *c, const char *sender,
                              const char *object, const char *iface,
                              const char *name, GError **error, gpointer data) {
  if (!strcmp(name, "version"))
    return g_variant_new_uint32(4);
  return NULL;
}
static void chooser(GDBusConnection *, const char *, const char *, const char *,
                    const char *, GVariant *, GDBusMethodInvocation *,
                    gpointer);
static const GDBusInterfaceVTable vtable = {.method_call = chooser,
                                            .get_property = property_get};
static const GDBusInterfaceVTable settings_vtable = {.method_call =
                                                         settings_call};
static gboolean basename_ok(const char *s) {
  return s && *s && strlen(s) <= 128 && strcmp(s, ".") && strcmp(s, "..") &&
         !strchr(s, '/') && !strchr(s, '\\');
}
static void response(Request *r, guint code, const char *uri) {
  GVariantBuilder b;
  g_variant_builder_init(&b, G_VARIANT_TYPE_VARDICT);
  if (uri) {
    GVariantBuilder a;
    g_variant_builder_init(&a, G_VARIANT_TYPE("as"));
    g_variant_builder_add(&a, "s", uri);
    g_variant_builder_add(&b, "{sv}", "uris", g_variant_builder_end(&a));
  }
  g_dbus_connection_emit_signal(
      bus, r->sender, r->path, REQ, "Response",
      g_variant_new("(u@a{sv})", code, g_variant_builder_end(&b)), NULL);
}
static void dispose(gpointer data) {
  Request *r = data;
  if (r->timer)
    g_source_remove(r->timer);
  if (r->reg)
    g_dbus_connection_unregister_object(bus, r->reg);
  g_free(r->path);
  g_free(r->sender);
  g_free(r->name);
  g_free(r);
}
static void close_req(GDBusConnection *c, const char *sender, const char *path,
                      const char *i, const char *m, GVariant *p,
                      GDBusMethodInvocation *inv, gpointer data) {
  Request *r = data;
  if (strcmp(sender, r->sender)) {
    g_dbus_method_invocation_return_dbus_error(
        inv, "org.freedesktop.DBus.Error.AccessDenied",
        "Request belongs to another caller");
    return;
  }
  r->cancelled = TRUE;
  g_dbus_method_invocation_return_value(inv, NULL);
  g_hash_table_remove(requests, path);
}
static const GDBusInterfaceVTable close_vtable = {.method_call = close_req};
static gboolean finish(gpointer data) {
  Request *r = data;
  r->timer = 0;
  if (r->cancelled)
    return G_SOURCE_REMOVE;
  const char *dir = root();
  int d = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW), fd = -1;
  struct stat st;
  if (d >= 0) {
    fd = openat(d, r->name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    close(d);
  }
  if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
    char *full = g_build_filename(dir, r->name, NULL),
         *uri = g_filename_to_uri(full, NULL, NULL);
    response(r, 0, uri);
    g_free(uri);
    g_free(full);
  } else
    response(r, 1, NULL);
  if (fd >= 0)
    close(fd);
  g_hash_table_remove(requests, r->path);
  return G_SOURCE_REMOVE;
}
static void chooser(GDBusConnection *c, const char *sender, const char *object,
                    const char *iface, const char *method, GVariant *params,
                    GDBusMethodInvocation *inv, gpointer data) {
  const char *parent, *title;
  GVariant *opts;
  g_variant_get(params, "(&s&s@a{sv})", &parent, &title, &opts);
  gboolean multiple = FALSE, directory = FALSE;
  g_variant_lookup(opts, "directory", "b", &directory);
  g_variant_lookup(opts, "multiple", "b", &multiple);
  if (multiple || directory) {
    g_variant_unref(opts);
    g_dbus_method_invocation_return_dbus_error(
        inv, "org.freedesktop.portal.Error.NotAllowed",
        "Multi-selection and save targets are unsupported");
    return;
  }
  const char *current_name = NULL;
  g_variant_lookup(opts, "current_name", "&s", &current_name);
  if (!strcmp(method, "SaveFile") &&
      ((current_name &&
        g_strcmp0(current_name, g_getenv("OZMA_PORTAL_DOCUMENT"))) ||
       g_variant_lookup(opts, "current_folder", "^&ay", &current_name) ||
       g_variant_lookup(opts, "current_file", "^&ay", &current_name))) {
    g_variant_unref(opts);
    g_dbus_method_invocation_return_dbus_error(
        inv, "org.freedesktop.portal.Error.NotAllowed",
        "Save targets are unsupported");
    return;
  }
  const char *name = NULL;
  g_variant_lookup(opts, "document_name", "&s", &name);
  if (!name)
    name = g_getenv("OZMA_PORTAL_DOCUMENT");
  if (!basename_ok(name) || g_strcmp0(name, g_getenv("OZMA_PORTAL_DOCUMENT")) ||
      g_hash_table_size(requests) >= 16) {
    g_variant_unref(opts);
    g_dbus_method_invocation_return_dbus_error(
        inv, "org.freedesktop.DBus.Error.AccessDenied",
        "Only exact private Documents basenames are allowed");
    return;
  }
  const char *token = NULL;
  g_variant_lookup(opts, "handle_token", "&s", &token);
  char *t = token ? g_strdup(token) : g_strdup_printf("request%u", ++serial);
  gboolean safe = *t != 0 && strlen(t) <= 64;
  for (char *q = t; *q; q++)
    safe &= g_ascii_isalnum(*q) || *q == '_';
  if (!safe) {
    g_free(t);
    g_variant_unref(opts);
    g_dbus_method_invocation_return_dbus_error(
        inv, "org.freedesktop.DBus.Error.InvalidArgs", "Invalid handle token");
    return;
  }
  char *s = g_strdup(sender + 1);
  for (char *q = s; *q; q++)
    if (*q == '.')
      *q = '_';
  Request *r = g_new0(Request, 1);
  r->path = g_strdup_printf(PATH "/request/%s/%s", s, t);
  r->sender = g_strdup(sender);
  r->name = g_strdup(name);
  g_free(s);
  g_free(t);
  GError *e = NULL;
  GDBusNodeInfo *n = g_dbus_node_info_new_for_xml(reqxml, &e);
  r->reg = g_dbus_connection_register_object(bus, r->path, n->interfaces[0],
                                             &close_vtable, r, NULL, &e);
  g_dbus_node_info_unref(n);
  if (!r->reg) {
    g_dbus_method_invocation_return_gerror(inv, e);
    g_clear_error(&e);
    dispose(r);
  } else {
    g_hash_table_insert(requests, g_strdup(r->path), r);
    g_dbus_method_invocation_return_value(inv, g_variant_new("(o)", r->path));
    r->timer = g_timeout_add(100, finish, r);
  }
  g_variant_unref(opts);
}
static gboolean stop(gpointer p) {
  g_main_loop_quit(p);
  return G_SOURCE_REMOVE;
}
int main(void) {
  const char *addr = g_getenv("DBUS_SESSION_BUS_ADDRESS");
  if (!addr) {
    fputs("refusing to use an implicit/default bus; supply private "
          "DBUS_SESSION_BUS_ADDRESS\n",
          stderr);
    return 2;
  }
  GError *e = NULL;
  bus = g_dbus_connection_new_for_address_sync(
      addr,
      G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
          G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
      NULL, NULL, &e);
  if (!bus) {
    g_printerr("%s\n", e->message);
    return 1;
  }
  requests = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, dispose);
  GDBusNodeInfo *n = g_dbus_node_info_new_for_xml(xml, &e);
  guint id = g_dbus_connection_register_object(bus, PATH, n->interfaces[0],
                                               &vtable, NULL, NULL, &e);
  if (!id)
    return 1;
  GDBusNodeInfo *sn = g_dbus_node_info_new_for_xml(settings_xml, &e);
  guint sid = g_dbus_connection_register_object(
      bus, PATH, sn->interfaces[0], &settings_vtable, NULL, NULL, &e);
  g_dbus_node_info_unref(sn);
  if (!sid)
    return 1;
  GVariant *r = g_dbus_connection_call_sync(
      bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
      "org.freedesktop.DBus", "RequestName", g_variant_new("(su)", DEST, 4u),
      G_VARIANT_TYPE("(u)"), 0, -1, NULL, &e);
  if (!r) {
    g_printerr("%s\n", e->message);
    return 1;
  }
  guint owner;
  g_variant_get(r, "(u)", &owner);
  g_variant_unref(r);
  if (owner != 1)
    return 1;
  puts("ready");
  fflush(stdout);
  GMainLoop *l = g_main_loop_new(NULL, FALSE);
  g_unix_signal_add(SIGTERM, stop, l);
  g_unix_signal_add(SIGINT, stop, l);
  g_main_loop_run(l);
  g_hash_table_unref(requests);
  return 0;
}
