/* USB Wi-Fi — Linux tray app for rt2570d (GTK 3 + Ayatana AppIndicator).
 *
 * The indicator speaks StatusNotifierItem, so it shows up in KDE Plasma, XFCE, Cinnamon,
 * MATE, LXQt and Budgie, and in GNOME with the AppIndicator extension (on by default in
 * Ubuntu and Fedora). Talks to the daemon over /run/rt2570d.sock (protocol in
 * src/daemon.c); starting the driver goes through pkexec.
 *
 * When the kernel's rt2500usb driver runs the adapter, rt2570d is only a front end to
 * NetworkManager and the desktop's own network menu does the same job; this app then
 * shows that and offers what still works (status, networks, connect, disconnect). */
#include <gtk/gtk.h>
#include <libayatana-appindicator/app-indicator.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <sys/wait.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>

#define CTL_SOCK "/run/rt2570d.sock"
#define APP_PROTO 3

/* ---------------- control client ---------------- */

typedef struct { char **line; int n; } reply;      /* lines without the final END */

static void reply_free(reply *r) {
    if (!r) return;
    for (int i = 0; i < r->n; i++) g_free(r->line[i]);
    g_free(r->line); g_free(r);
}

/* One request (fields joined by tabs); NULL if the daemon isn't reachable. */
static reply *request(const char *const *f, int nf, int timeout_s) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return NULL;
    struct timeval tv = { timeout_s, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    snprintf(a.sun_path, sizeof a.sun_path, "%s", CTL_SOCK);
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) { close(fd); return NULL; }
    GString *q = g_string_new(NULL);
    for (int i = 0; i < nf; i++) { if (i) g_string_append_c(q, '\t'); g_string_append(q, f[i]); }
    g_string_append_c(q, '\n');
    int ok = write(fd, q->str, q->len) == (ssize_t)q->len;
    memset(q->str, 0, q->len);                       /* may hold a password */
    g_string_free(q, TRUE);
    if (!ok) { close(fd); return NULL; }
    GString *in = g_string_new(NULL); char buf[4096]; ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0) {
        g_string_append_len(in, buf, n);
        if (in->len >= 4 && !strcmp(in->str + in->len - 4, "END\n")) break;
    }
    close(fd);
    reply *r = g_new0(reply, 1);
    char **ls = g_strsplit(in->str, "\n", -1);
    g_string_free(in, TRUE);
    for (char **l = ls; *l; l++) {
        if (!strcmp(*l, "END")) break;
        if (!**l) continue;
        r->line = g_renew(char *, r->line, r->n + 1);
        r->line[r->n++] = g_strdup(*l);
    }
    g_strfreev(ls);
    return r;
}
static reply *req1(const char *a, int t) { const char *f[] = {a}; return request(f, 1, t); }

/* ---------------- state ---------------- */

typedef struct { char mac[18]; int signal; char ip[16]; int joined, limit; char name[33], kind[12]; } client;
/* what to call a device: its own name, else its address */
#define CLIENT_TITLE(c) (*(c)->name ? (c)->name : *(c)->ip ? (c)->ip : (c)->mac)
typedef struct { char ssid[33]; int signal, ch, secure; } network;
typedef struct { char name[32]; char ip[16]; } iface;

typedef struct {                       /* one snapshot from the daemon */
    int up;                            /* daemon reachable */
    GHashTable *st;                    /* STATUS key -> value */
    client cl[16]; int ncl;
    char blocked[16][18]; int nbl;
} snapshot;

static AppIndicator *ind;
static snapshot *cur;
static network nets[64]; static int nnets;
static iface ifs[16]; static int nifs;
static char built_key[8192];
static int building;                   /* ignore toggles while the menu is rebuilt */
static int scanning;
static char self_dir[PATH_MAX];
static int attached = 1;               /* adapter plugged in (checked while the driver is off) */

/* Is a WUSB54G v4 (13b1:000d) on the USB bus? Reads sysfs; no privileges needed. */
static int adapter_attached(void) {
    GDir *d = g_dir_open("/sys/bus/usb/devices", 0, NULL);
    const char *e; int found = 0;
    if (!d) return 1;                  /* can't tell: don't block starting the driver */
    while (!found && (e = g_dir_read_name(d))) {
        char *pv = g_strdup_printf("/sys/bus/usb/devices/%s/idVendor", e), *pp = g_strdup_printf("/sys/bus/usb/devices/%s/idProduct", e);
        char *v = NULL, *p = NULL;
        if (g_file_get_contents(pv, &v, NULL, NULL) && g_file_get_contents(pp, &p, NULL, NULL))
            found = !strncmp(v, "13b1", 4) && !strncmp(p, "000d", 4);
        g_free(v); g_free(p); g_free(pv); g_free(pp);
    }
    g_dir_close(d);
    return found;
}

static const char *sv(const char *k) {
    const char *v = cur && cur->st ? g_hash_table_lookup(cur->st, k) : NULL;
    return v ? v : "";
}
static int si(const char *k) { return atoi(sv(k)); }
static int is_admin(void) { return si("admin") == 1; }
static int ap_mode(void) { return !strcmp(sv("mode"), "ap"); }
static int kernel_mode(void) { return !strcmp(sv("mode"), "kernel"); }
static int connected(void) { return !strcmp(sv("state"), "connected"); }

static void snapshot_free(snapshot *s) {
    if (!s) return;
    if (s->st) g_hash_table_destroy(s->st);
    g_free(s);
}

static snapshot *fetch(void) {
    snapshot *s = g_new0(snapshot, 1);
    reply *r = req1("STATUS", 2);
    if (!r) return s;
    s->up = 1;
    s->st = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    for (int i = 0; i < r->n; i++) {
        char *t = strchr(r->line[i], '\t');
        g_hash_table_replace(s->st, g_strndup(r->line[i], t ? (gsize)(t - r->line[i]) : strlen(r->line[i])), g_strdup(t ? t + 1 : ""));
    }
    reply_free(r);
    const char *m = g_hash_table_lookup(s->st, "mode");
    if (m && !strcmp(m, "ap") && (r = req1("CLIENTS", 2))) {
        for (int i = 0; i < r->n; i++) {
            char **f = g_strsplit(r->line[i], "\t", -1);
            int k = g_strv_length(f);
            if (k >= 6 && !strcmp(f[0], "client") && s->ncl < 16) {
                client *c = &s->cl[s->ncl++];
                g_strlcpy(c->mac, f[1], sizeof c->mac); c->signal = atoi(f[2]);
                g_strlcpy(c->ip, f[3], sizeof c->ip); c->joined = atoi(f[4]); c->limit = atoi(f[5]);
                if (k >= 8) { g_strlcpy(c->name, f[6], sizeof c->name); g_strlcpy(c->kind, f[7], sizeof c->kind); }
            } else if (k >= 2 && !strcmp(f[0], "blocked") && s->nbl < 16) g_strlcpy(s->blocked[s->nbl++], f[1], 18);
            g_strfreev(f);
        }
        reply_free(r);
    }
    return s;
}

/* ---------------- background work ---------------- */

static void rebuild(void);
static void update_icon(void);
static void window_refresh(void);

static gboolean apply_snapshot(gpointer p) {
    snapshot_free(cur); cur = p;
    attached = cur->up || adapter_attached();
    update_icon(); rebuild();
    return G_SOURCE_REMOVE;
}
static gpointer poll_once(gpointer u) { (void)u; g_idle_add(apply_snapshot, fetch()); return NULL; }
static gboolean tick(gpointer u) { (void)u; g_thread_unref(g_thread_new("poll", poll_once, NULL)); return G_SOURCE_CONTINUE; }

/* Run a request off the main thread, then refresh; errors go to a dialog. */
typedef struct { char *f[6]; int n; char *title; } job;
static gboolean show_error(gpointer p) {
    char **m = p;
    GtkWidget *d = gtk_message_dialog_new(NULL, 0, GTK_MESSAGE_WARNING, GTK_BUTTONS_OK, "%s", m[0]);
    gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(d), "%s", m[1]);
    gtk_window_set_keep_above(GTK_WINDOW(d), TRUE);
    gtk_dialog_run(GTK_DIALOG(d)); gtk_widget_destroy(d);
    g_strfreev(m);
    return G_SOURCE_REMOVE;
}
static gpointer run_job(gpointer p) {
    job *j = p;
    reply *r = request((const char *const *)j->f, j->n, 10);
    if (r && r->n && !strncmp(r->line[0], "ERR\t", 4) && j->title) {
        char **m = g_new0(char *, 3); m[0] = g_strdup(j->title); m[1] = g_strdup(r->line[0] + 4);
        g_idle_add(show_error, m);
    }
    reply_free(r);
    for (int i = 0; i < j->n; i++) { memset(j->f[i], 0, strlen(j->f[i])); g_free(j->f[i]); }
    g_free(j->title); g_free(j);
    g_idle_add(apply_snapshot, fetch());
    return NULL;
}
static void send_req(const char *title, int n, ...) {
    job *j = g_new0(job, 1); va_list ap; va_start(ap, n);
    for (int i = 0; i < n && i < 6; i++) j->f[j->n++] = g_strdup(va_arg(ap, const char *));
    va_end(ap);
    j->title = title ? g_strdup(title) : NULL;
    g_thread_unref(g_thread_new("job", run_job, j));
}

static gboolean scan_done(gpointer p) {
    reply *r = p; scanning = 0;
    if (r) {
        nnets = 0;
        for (int i = 0; i < r->n && nnets < 64; i++) {
            char **f = g_strsplit(r->line[i], "\t", 5);
            if (g_strv_length(f) == 5 && !strcmp(f[0], "net")) {
                network *n = &nets[nnets++];
                n->signal = atoi(f[1]); n->ch = atoi(f[2]); n->secure = atoi(f[3]);
                g_strlcpy(n->ssid, f[4], sizeof n->ssid);
            }
            g_strfreev(f);
        }
        reply_free(r);
    }
    rebuild();
    return G_SOURCE_REMOVE;
}
static gpointer scan_thread(gpointer u) { (void)u; g_idle_add(scan_done, req1("SCAN", 20)); return NULL; }
static void rescan(void) {
    if (scanning || !cur || !cur->up) return;
    scanning = 1; rebuild();
    g_thread_unref(g_thread_new("scan", scan_thread, NULL));
}
static gboolean periodic_scan(gpointer u) { (void)u; if (cur && cur->up && !connected() && !ap_mode()) rescan(); return G_SOURCE_CONTINUE; }

static gboolean ifaces_done(gpointer p) {
    reply *r = p;
    if (r) {
        nifs = 0;
        for (int i = 0; i < r->n && nifs < 16; i++) {
            char **f = g_strsplit(r->line[i], "\t", -1);
            if (g_strv_length(f) >= 3 && !strcmp(f[0], "iface")) {
                g_strlcpy(ifs[nifs].name, f[1], 32); g_strlcpy(ifs[nifs].ip, f[2], 16); nifs++;
            }
            g_strfreev(f);
        }
        reply_free(r);
        rebuild();
    }
    return G_SOURCE_REMOVE;
}
static gpointer ifaces_thread(gpointer u) { (void)u; g_idle_add(ifaces_done, req1("IFACES", 3)); return NULL; }
static gboolean periodic_ifaces(gpointer u) {
    (void)u; if (cur && cur->up && ap_mode()) g_thread_unref(g_thread_new("ifaces", ifaces_thread, NULL));
    return G_SOURCE_CONTINUE;
}

/* ---------------- icon ---------------- */

static void update_icon(void) {
    const char *name, *desc;
    if (!cur || !cur->up) { name = "rt2570-off-symbolic"; desc = attached ? "USB Wi-Fi: off" : "USB Wi-Fi: adapter not connected"; }
    else if (ap_mode()) { name = "rt2570-ap-symbolic"; desc = "USB Wi-Fi: access point"; }
    else if (connected()) {
        int s = si("signal");
        name = s >= -60 ? "rt2570-signal-3-symbolic" : s >= -72 ? "rt2570-signal-2-symbolic" : "rt2570-signal-1-symbolic";
        desc = "USB Wi-Fi: connected";
    } else { name = "rt2570-idle-symbolic"; desc = "USB Wi-Fi: not connected"; }
    app_indicator_set_icon_full(ind, name, desc);
    char t[96];
    snprintf(t, sizeof t, "%s%s%s", desc, connected() ? " to " : "", connected() ? sv("ssid") : "");
    app_indicator_set_title(ind, t);
}

/* ---------------- dialogs ---------------- */

static GtkWidget *labeled(GtkGrid *g, int row, const char *label, GtkWidget *w) {
    GtkWidget *l = gtk_label_new(label);
    gtk_widget_set_halign(l, GTK_ALIGN_END);
    gtk_grid_attach(g, l, 0, row, 1, 1); gtk_grid_attach(g, w, 1, row, 1, 1);
    gtk_widget_set_hexpand(w, TRUE);
    return w;
}
static GtkWidget *dialog(const char *title, const char *ok, GtkWidget **grid, const char *text) {
    GtkWidget *d = gtk_dialog_new_with_buttons(title, NULL, GTK_DIALOG_MODAL, "_Cancel", GTK_RESPONSE_CANCEL, ok, GTK_RESPONSE_OK, NULL);
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_OK);
    gtk_window_set_keep_above(GTK_WINDOW(d), TRUE);
    gtk_window_set_icon_name(GTK_WINDOW(d), "network-wireless");
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    gtk_box_set_spacing(GTK_BOX(box), 10);
    if (text) {
        GtkWidget *l = gtk_label_new(text);
        gtk_label_set_line_wrap(GTK_LABEL(l), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(l), 50);
        gtk_label_set_xalign(GTK_LABEL(l), 0);
        gtk_box_pack_start(GTK_BOX(box), l, FALSE, FALSE, 0);
    }
    *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(*grid), 8); gtk_grid_set_column_spacing(GTK_GRID(*grid), 10);
    gtk_box_pack_start(GTK_BOX(box), *grid, TRUE, TRUE, 0);
    return d;
}
static GtkWidget *password_entry(void) {
    GtkWidget *e = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(e), FALSE);
    gtk_entry_set_input_purpose(GTK_ENTRY(e), GTK_INPUT_PURPOSE_PASSWORD);
    gtk_entry_set_activates_default(GTK_ENTRY(e), TRUE);
    return e;
}
static void wipe_entry(GtkWidget *e) {             /* overwrite before the widget goes */
    guint n = gtk_entry_get_text_length(GTK_ENTRY(e));
    char *x = g_strnfill(n, 'x'); gtk_entry_set_text(GTK_ENTRY(e), x); g_free(x);
    gtk_entry_set_text(GTK_ENTRY(e), "");
}

static void join(const char *ssid, int secure) {
    if (!secure) { send_req("Could not connect", 3, "CONNECT", ssid, ""); return; }
    GtkWidget *grid; char text[160];
    snprintf(text, sizeof text, "The Wi-Fi network \"%s\" needs a WPA2 password.", ssid);
    GtkWidget *d = dialog("Join Network", "_Join", &grid, text);
    GtkWidget *e = labeled(GTK_GRID(grid), 0, "Password:", password_entry());
    gtk_widget_show_all(d);
    while (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_OK) {
        const char *p = gtk_entry_get_text(GTK_ENTRY(e)); size_t l = strlen(p);
        if (l >= 8 && l <= 63) { send_req("Could not connect", 3, "CONNECT", ssid, p); break; }
    }
    wipe_entry(e); gtk_widget_destroy(d);
}

static void create_ap(void) {
    GtkWidget *grid;
    GtkWidget *d = dialog("Create Access Point", "C_reate", &grid,
        "The adapter becomes a Wi-Fi network that shares this computer's internet connection. "
        "It stops being connected to other networks while it runs.");
    char host[64] = "Linux"; gethostname(host, sizeof host - 8); strcat(host, " USB");
    GtkWidget *name = labeled(GTK_GRID(grid), 0, "Network name:", gtk_entry_new());
    gtk_entry_set_text(GTK_ENTRY(name), host); gtk_entry_set_max_length(GTK_ENTRY(name), 32);
    GtkWidget *pass = labeled(GTK_GRID(grid), 1, "Password:", password_entry());
    gtk_entry_set_placeholder_text(GTK_ENTRY(pass), "8 or more characters (blank = open)");
    GtkWidget *ch = labeled(GTK_GRID(grid), 2, "Channel:", gtk_spin_button_new_with_range(1, 13, 1));
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(ch), 6);
    gtk_widget_show_all(d);
    while (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_OK) {
        const char *n = gtk_entry_get_text(GTK_ENTRY(name)), *p = gtk_entry_get_text(GTK_ENTRY(pass));
        size_t pl = strlen(p);
        if (!*n || strchr(n, '\t') || strchr(p, '\t') || (pl && (pl < 8 || pl > 63))) continue;
        char c[4]; snprintf(c, sizeof c, "%d", gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(ch)));
        send_req("Could not create the access point", 4, "AP_START", n, p, c);
        break;
    }
    wipe_entry(pass); gtk_widget_destroy(d);
}

/* ---------------- driver on/off ---------------- */

static gboolean show_error(gpointer p);
/* pkexec exits 126 when the prompt is dismissed (say nothing) and 127 when not allowed. */
static void driver_exited(GPid pid, gint status, gpointer u) {
    (void)u;
    g_spawn_close_pid(pid);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127) {
        char **m = g_new0(char *, 3); m[0] = g_strdup("Could not start the driver");
        m[1] = g_strdup("Starting it needs an administrator's password, and no password prompt could be shown or it was refused.");
        show_error(m);
    }
}
/* Which driver runs the adapter when Linux has its own (rt2500usb): remembered per user in
 * ~/.config/rt2570-tray/ours, a flag file; starting with it set passes RT2570_USERSPACE=1. */
static char *pref_path(void) { return g_build_filename(g_get_user_config_dir(), "rt2570-tray", "ours", NULL); }
static int prefer_ours(void) { char *p = pref_path(); int r = !access(p, F_OK); g_free(p); return r; }
static void set_prefer_ours(int on) {
    char *p = pref_path();
    if (on) { char *d = g_path_get_dirname(p); g_mkdir_with_parents(d, 0700); g_free(d); g_file_set_contents(p, "", 0, NULL); }
    else unlink(p);
    g_free(p);
}
static int kernel_driver_present(void) { return !access("/sys/module/rt2500usb", F_OK); }

static void start_driver(void) {
    if (!adapter_attached()) {
        attached = 0; update_icon(); built_key[0] = 0; rebuild();
        char **m = g_new0(char *, 3);
        m[0] = g_strdup("The USB Wi-Fi adapter isn't connected"); m[1] = g_strdup("Plug in the Linksys WUSB54G, then turn USB Wi-Fi on.");
        show_error(m); return;
    }
    char exe[PATH_MAX + 16];
    snprintf(exe, sizeof exe, "%s/rt2570d", self_dir);
    if (access(exe, X_OK)) snprintf(exe, sizeof exe, "rt2570d");
    char *q = g_shell_quote(exe);
    char *cmd = g_strdup_printf("umask 077; %sexec %s >> /var/log/rt2570d.log 2>&1 < /dev/null",
                                prefer_ours() ? "RT2570_USERSPACE=1 " : "", q);
    char *argv[] = {"pkexec", "/bin/sh", "-c", cmd, NULL};
    GError *e = NULL; GPid pid;
    /* DO_NOT_REAP_CHILD: otherwise GLib double-forks, pkexec's parent is gone and it
     * refuses to run ("dead parents"). pkexec lives as long as the driver does. */
    if (!g_spawn_async(NULL, argv, NULL, G_SPAWN_SEARCH_PATH | G_SPAWN_DO_NOT_REAP_CHILD, NULL, NULL, &pid, &e)) {
        char **m = g_new0(char *, 3); m[0] = g_strdup("Could not start the driver"); m[1] = g_strdup(e->message);
        show_error(m); g_error_free(e);
    } else
        g_child_watch_add(pid, driver_exited, NULL);
    g_free(q); g_free(cmd);
}

/* Switching drivers: stop this one, wait for its socket to go, start the other. */
static gboolean restart_when_stopped(gpointer u) {
    int *tries = u;
    reply *r = request((const char *const[]){"STATUS"}, 1, 1);
    if (r) { reply_free(r); if (++*tries < 40) return G_SOURCE_CONTINUE; }
    g_free(tries); start_driver();
    return G_SOURCE_REMOVE;
}
static void on_switch_driver(GtkMenuItem *i, gpointer u) {
    (void)i; (void)u; if (building) return;
    set_prefer_ours(kernel_mode());
    send_req(NULL, 1, "QUIT");
    g_timeout_add(250, restart_when_stopped, g_new0(int, 1));
}

/* ---------------- menu ---------------- */

static void on_toggle_driver(GtkCheckMenuItem *i, gpointer u) {
    (void)u; if (building) return;
    if (gtk_check_menu_item_get_active(i)) start_driver(); else send_req(NULL, 1, "QUIT");
}
static void on_join(GtkMenuItem *i, gpointer u) {
    (void)u; network *n = g_object_get_data(G_OBJECT(i), "net");
    if (n) { network c = *n; join(c.ssid, c.secure); }
}
static void on_simple(GtkMenuItem *i, gpointer u) {     /* data: the request fields */
    (void)u; if (building) return;
    if (GTK_IS_CHECK_MENU_ITEM(i) && GTK_IS_RADIO_MENU_ITEM(i) && !gtk_check_menu_item_get_active(GTK_CHECK_MENU_ITEM(i))) return;
    const char *a = g_object_get_data(G_OBJECT(i), "a"), *b = g_object_get_data(G_OBJECT(i), "b"), *c = g_object_get_data(G_OBJECT(i), "c");
    if (c) send_req("Could not change that", 3, a, b, c); else if (b) send_req("Could not change that", 2, a, b); else send_req(NULL, 1, a);
}
static void on_option(GtkCheckMenuItem *i, gpointer u) {
    (void)u; if (building) return;
    send_req("Could not change that", 3, "OPT", (const char *)g_object_get_data(G_OBJECT(i), "b"),
             gtk_check_menu_item_get_active(i) ? "1" : "0");
}
static void on_search(GtkMenuItem *i, gpointer u) { (void)i; (void)u; rescan(); }
static void on_create_ap(GtkMenuItem *i, gpointer u) { (void)i; (void)u; create_ap(); }
static void on_quit(GtkMenuItem *i, gpointer u) { (void)i; (void)u; gtk_main_quit(); }
static void on_open_window(GtkMenuItem *i, gpointer u);

static GtkWidget *add(GtkWidget *menu, GtkWidget *item) { gtk_menu_shell_append(GTK_MENU_SHELL(menu), item); return item; }
static GtkWidget *label_item(GtkWidget *menu, const char *t) { GtkWidget *i = add(menu, gtk_menu_item_new_with_label(t)); gtk_widget_set_sensitive(i, FALSE); return i; }
static void sep(GtkWidget *menu) { add(menu, gtk_separator_menu_item_new()); }
static GtkWidget *action(GtkWidget *menu, const char *t, GCallback cb, const char *a, const char *b, const char *c) {
    GtkWidget *i = add(menu, gtk_menu_item_new_with_label(t));
    if (a) g_object_set_data_full(G_OBJECT(i), "a", g_strdup(a), g_free);
    if (b) g_object_set_data_full(G_OBJECT(i), "b", g_strdup(b), g_free);
    if (c) g_object_set_data_full(G_OBJECT(i), "c", g_strdup(c), g_free);
    g_signal_connect(i, "activate", cb, NULL);
    return i;
}
static GtkWidget *radio(GtkWidget *menu, GSList **grp, const char *t, int on, const char *a, const char *b, const char *c) {
    GtkWidget *i = add(menu, gtk_radio_menu_item_new_with_label(*grp, t));
    *grp = gtk_radio_menu_item_get_group(GTK_RADIO_MENU_ITEM(i));
    gtk_check_menu_item_set_active(GTK_CHECK_MENU_ITEM(i), on);
    if (a) g_object_set_data_full(G_OBJECT(i), "a", g_strdup(a), g_free);
    if (b) g_object_set_data_full(G_OBJECT(i), "b", g_strdup(b), g_free);
    if (c) g_object_set_data_full(G_OBJECT(i), "c", g_strdup(c), g_free);
    g_signal_connect(i, "toggled", G_CALLBACK(on_simple), NULL);
    return i;
}
static GtkWidget *submenu(GtkWidget *menu, const char *t) {
    GtkWidget *i = add(menu, gtk_menu_item_new_with_label(t)), *m = gtk_menu_new();
    gtk_menu_item_set_submenu(GTK_MENU_ITEM(i), m);
    return m;
}
static GtkWidget *parent_item(GtkWidget *sub) { return gtk_menu_get_attach_widget(GTK_MENU(sub)); }
static void admin_only(GtkWidget *i) { if (!is_admin()) gtk_widget_set_sensitive(i, FALSE); }
static const char *bars(int dbm) { return dbm >= -60 ? "▂▄▆" : dbm >= -72 ? "▂▄" : "▂"; }

static void key_add(GString *k, const char *s) { g_string_append(k, s); g_string_append_c(k, '|'); }

/* Everything the menu shows, so it is only rebuilt (which closes it in some panels) on change. */
static void menu_key(GString *k) {
    if (!cur || !cur->up) { key_add(k, attached ? "off" : "unplugged"); return; }
    static const char *keys[] = {"proto", "admin", "state", "ssid", "mode", "ip", "rate", "rate_mode", "opt_adaptive",
                                 "opt_shortpre", "opt_hwcrypt", "error", "ap_ssid", "ap_channel", "ap_clients", "uplink", "uplink_choice"};
    for (unsigned i = 0; i < G_N_ELEMENTS(keys); i++) key_add(k, sv(keys[i]));
    if (connected()) key_add(k, bars(si("signal")));
    for (int i = 0; i < cur->ncl; i++) g_string_append_printf(k, "%s,%s,%s,%s,%d,%d,%s;", cur->cl[i].mac, cur->cl[i].ip, cur->cl[i].name, cur->cl[i].kind, cur->cl[i].joined, cur->cl[i].limit, bars(cur->cl[i].signal));
    for (int i = 0; i < cur->nbl; i++) key_add(k, cur->blocked[i]);
    for (int i = 0; i < nifs; i++) key_add(k, ifs[i].name);
    g_string_append_printf(k, "%d|", scanning);
    for (int i = 0; i < nnets; i++) g_string_append_printf(k, "%s%d%s;", nets[i].ssid, nets[i].secure, bars(nets[i].signal));
}

static const char *rate_text(int u, char *b, size_t n) { if (u == 11) snprintf(b, n, "5.5 Mb/s"); else snprintf(b, n, "%d Mb/s", u / 2); return b; }

static void rebuild(void) {
    GString *k = g_string_new(NULL); menu_key(k);
    if (!strcmp(k->str, built_key)) { g_string_free(k, TRUE); return; }
    g_strlcpy(built_key, k->str, sizeof built_key); g_string_free(k, TRUE);

    building = 1;
    /* Refill the same menu: handing the indicator a new one closes it while it's open. */
    static GtkWidget *m;
    if (!m) { m = gtk_menu_new(); app_indicator_set_menu(ind, GTK_MENU(m)); }
    GList *old = gtk_container_get_children(GTK_CONTAINER(m));
    for (GList *l = old; l; l = l->next) gtk_widget_destroy(l->data);
    g_list_free(old);
    char t[256], r[16];
    int up = cur && cur->up;

    GtkWidget *open = action(m, "Open USB Wi-Fi…", G_CALLBACK(on_open_window), NULL, NULL, NULL);
    app_indicator_set_secondary_activate_target(ind, open);     /* middle click opens it too */
    sep(m);
    GtkWidget *onoff = add(m, gtk_check_menu_item_new_with_label("USB Wi-Fi"));
    gtk_check_menu_item_set_active(GTK_CHECK_MENU_ITEM(onoff), up);
    g_signal_connect(onoff, "toggled", G_CALLBACK(on_toggle_driver), NULL);
    if (!up) {
        gtk_widget_set_sensitive(onoff, attached);
        label_item(m, attached ? "Driver off: tick USB Wi-Fi to start it" : "The USB Wi-Fi adapter isn't connected");
        sep(m); action(m, "Quit", G_CALLBACK(on_quit), NULL, NULL, NULL);
        goto done;
    }
    if (si("proto") < APP_PROTO) label_item(m, "The driver is older than this app: turn USB Wi-Fi off and on");
    if (kernel_mode()) {
        label_item(m, "Run by the Linux kernel driver: speed options and the access point need the USB Wi-Fi driver");
        action(m, "Use the USB Wi-Fi Driver", G_CALLBACK(on_switch_driver), NULL, NULL, NULL);
    } else if (kernel_driver_present())
        action(m, "Use the Linux Kernel Driver", G_CALLBACK(on_switch_driver), NULL, NULL, NULL);

    if (ap_mode()) {
        snprintf(t, sizeof t, "Access point \"%s\" · channel %s", sv("ap_ssid"), sv("ap_channel")); label_item(m, t);
        snprintf(t, sizeof t, "%d device%s · %s%s", si("ap_clients"), si("ap_clients") == 1 ? "" : "s",
                 *sv("uplink") ? "sharing " : "no internet to share", sv("uplink")); label_item(m, t);
        sep(m);
        label_item(m, cur->ncl ? "Connected Devices" : "No devices yet");
        for (int i = 0; i < cur->ncl; i++) {
            client *c = &cur->cl[i];
            snprintf(t, sizeof t, "%s  %s%s", CLIENT_TITLE(c), c->joined ? bars(c->signal) : "joining…",
                     c->limit ? "  (limited)" : "");
            GtkWidget *sm = submenu(m, t);
            if (*c->kind || *c->name) {
                snprintf(t, sizeof t, "%s%s%s", c->kind, *c->kind && *c->name ? " · " : "", *c->name ? c->ip : "");
                if (*t) label_item(sm, t);
            }
            label_item(sm, c->mac);
            admin_only(action(sm, "Disconnect", G_CALLBACK(on_simple), "KICK", c->mac, NULL));
            admin_only(action(sm, "Block", G_CALLBACK(on_simple), "BLOCK", c->mac, "1"));
            label_item(sm, "Blocking goes by device address. To keep someone out for good, change the password.");
            sep(sm); label_item(sm, "Speed Limit");
            static const int lim[] = {0, 256, 1000, 2000, 5000, 10000};
            static const char *lt[] = {"No Limit", "256 kb/s", "1 Mb/s", "2 Mb/s", "5 Mb/s", "10 Mb/s"};
            GSList *g = NULL;
            for (int j = 0; j < 6; j++) { char v[8]; snprintf(v, sizeof v, "%d", lim[j]); admin_only(radio(sm, &g, lt[j], c->limit == lim[j], "LIMIT", c->mac, v)); }
        }
        if (cur->nbl) {
            GtkWidget *bm = submenu(m, "Blocked Devices");
            for (int i = 0; i < cur->nbl; i++) {
                snprintf(t, sizeof t, "Unblock %s", cur->blocked[i]);
                admin_only(action(bm, t, G_CALLBACK(on_simple), "BLOCK", cur->blocked[i], "0"));
            }
        }
        sep(m);
        GtkWidget *um = submenu(m, "Share Internet From"); GSList *g = NULL;
        admin_only(parent_item(um));
        snprintf(t, sizeof t, "Automatic%s%s%s", !*sv("uplink_choice") && *sv("uplink") ? " (" : "",
                 !*sv("uplink_choice") ? sv("uplink") : "", !*sv("uplink_choice") && *sv("uplink") ? ")" : "");
        admin_only(radio(um, &g, t, !*sv("uplink_choice"), "AP_UPLINK", "", NULL));
        for (int i = 0; i < nifs; i++) {
            snprintf(t, sizeof t, "%s  %s", ifs[i].name, ifs[i].ip);
            admin_only(radio(um, &g, t, !strcmp(sv("uplink_choice"), ifs[i].name), "AP_UPLINK", ifs[i].name, NULL));
        }
        admin_only(action(m, "Stop Access Point", G_CALLBACK(on_simple), "AP_STOP", NULL, NULL));
    } else {
        const char *state = sv("state");
        if (connected()) {
            snprintf(t, sizeof t, "Connected to %s  %s", sv("ssid"), bars(si("signal"))); label_item(m, t);
            if (si("rate")) { snprintf(t, sizeof t, "%s%s%s", rate_text(si("rate"), r, sizeof r), *sv("ip") ? " · " : "", sv("ip")); label_item(m, t); }
            else if (*sv("ip")) label_item(m, sv("ip"));
            action(m, "Disconnect", G_CALLBACK(on_simple), "DISCONNECT", NULL, NULL);
        } else if (!strcmp(state, "connecting")) {
            snprintf(t, sizeof t, "Connecting to %s…", sv("ssid")); label_item(m, t);
            action(m, "Cancel", G_CALLBACK(on_simple), "DISCONNECT", NULL, NULL);
        } else {
            label_item(m, *sv("error") ? sv("error") : "Not connected");
        }
        sep(m);
        label_item(m, scanning && !nnets ? "Searching…" : "Nearby Networks");
        for (int i = 0; i < nnets && i < 16; i++) {
            if (connected() && !strcmp(nets[i].ssid, sv("ssid"))) continue;
            snprintf(t, sizeof t, "%s  %s%s", nets[i].ssid, bars(nets[i].signal), nets[i].secure ? "  · secured" : "");
            GtkWidget *it = action(m, t, G_CALLBACK(on_join), NULL, NULL, NULL);
            g_object_set_data(G_OBJECT(it), "net", &nets[i]);
        }
        action(m, scanning ? "Searching…" : "Search Again", G_CALLBACK(on_search), NULL, NULL, NULL);
        if (!kernel_mode()) {
            sep(m);
            admin_only(action(m, "Create Access Point…", G_CALLBACK(on_create_ap), NULL, NULL, NULL));
            GtkWidget *rm = submenu(m, "Data Rate"); GSList *g = NULL;
            admin_only(parent_item(rm));
            static const int rates[] = {0, 2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108};
            int manual = !strcmp(sv("rate_mode"), "manual") ? si("rate") : 0;
            for (unsigned i = 0; i < G_N_ELEMENTS(rates); i++) {
                char v[8]; snprintf(v, sizeof v, "%d", rates[i]);
                admin_only(radio(rm, &g, rates[i] ? rate_text(rates[i], r, sizeof r) : "Automatic", manual == rates[i], "RATE", v, NULL));
            }
            GtkWidget *om = submenu(m, "Speed Options");
            admin_only(parent_item(om));
            static const char *ok[] = {"adaptive", "shortpre", "hwcrypt"};
            static const char *ot[] = {"Adjust Rate from Retries", "Short Preamble", "Hardware Encryption"};
            for (int i = 0; i < 3; i++) {
                GtkWidget *it = add(om, gtk_check_menu_item_new_with_label(ot[i]));
                char key[24]; snprintf(key, sizeof key, "opt_%s", ok[i]);
                gtk_check_menu_item_set_active(GTK_CHECK_MENU_ITEM(it), si(key) == 1);
                g_object_set_data_full(G_OBJECT(it), "b", g_strdup(ok[i]), g_free);
                g_signal_connect(it, "toggled", G_CALLBACK(on_option), NULL);
                admin_only(it);
            }
            sep(om); label_item(om, "Short Preamble and Hardware Encryption reconnect.");
        }
    }
    if (!is_admin() && !kernel_mode()) { sep(m); label_item(m, "Settings and access point need an administrator"); }
    sep(m);
    action(m, "Quit", G_CALLBACK(on_quit), NULL, NULL, NULL);
done:
    gtk_widget_show_all(m);
    window_refresh();
    building = 0;
}

/* ---------------- window ----------------
 * The tray menu is drawn by the desktop's panel, which closes it on every click and
 * doesn't resize it while open. This window is ours: it stays open, grows and shrinks
 * with the list, and updates live. Same data and requests as the menu. */

static GtkWidget *win, *win_box;

static GtkWidget *wlabel(GtkWidget *box, const char *text, int dim, int bold) {
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    if (strlen(text) > 44) { gtk_label_set_line_wrap(GTK_LABEL(l), TRUE); gtk_label_set_max_width_chars(GTK_LABEL(l), 44); }
    else gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);   /* names: shorten */
    if (dim) gtk_style_context_add_class(gtk_widget_get_style_context(l), "dim-label");
    if (bold) { PangoAttrList *a = pango_attr_list_new(); pango_attr_list_insert(a, pango_attr_weight_new(PANGO_WEIGHT_BOLD)); gtk_label_set_attributes(GTK_LABEL(l), a); pango_attr_list_unref(a); }
    gtk_box_pack_start(GTK_BOX(box), l, FALSE, FALSE, 0);
    return l;
}
static void wsep(GtkWidget *box) { gtk_box_pack_start(GTK_BOX(box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE, FALSE, 4); }
static GtkWidget *wbutton(GtkWidget *box, const char *text, GCallback cb, const char *a, const char *b, const char *c) {
    GtkWidget *bt = gtk_button_new_with_label(text);
    g_object_set_data_full(G_OBJECT(bt), "a", g_strdup(a), g_free);
    g_object_set_data_full(G_OBJECT(bt), "b", g_strdup(b), g_free);
    g_object_set_data_full(G_OBJECT(bt), "c", g_strdup(c), g_free);
    g_signal_connect(bt, "clicked", cb, NULL);
    gtk_box_pack_start(GTK_BOX(box), bt, FALSE, FALSE, 0);
    return bt;
}
static void on_wreq(GtkButton *bt, gpointer u) {
    (void)u;
    const char *a = g_object_get_data(G_OBJECT(bt), "a"), *b = g_object_get_data(G_OBJECT(bt), "b"), *c = g_object_get_data(G_OBJECT(bt), "c");
    if (c) send_req("Could not change that", 3, a, b, c); else if (b) send_req("Could not change that", 2, a, b); else send_req(NULL, 1, a);
}
static void on_wsearch(GtkButton *b, gpointer u) { (void)b; (void)u; rescan(); }
static void on_wcreate(GtkButton *b, gpointer u) { (void)b; (void)u; create_ap(); }
static void on_wswitch_driver(GtkButton *b, gpointer u) { (void)b; on_switch_driver(NULL, u); }
static gboolean on_wswitch(GtkSwitch *sw, gboolean on, gpointer u) {
    (void)sw; (void)u;
    if (building) return FALSE;
    if (on) start_driver(); else send_req(NULL, 1, "QUIT");
    return TRUE;                       /* the switch follows the driver, not the click */
}
static void on_wrow(GtkListBox *lb, GtkListBoxRow *row, gpointer u) {
    (void)lb; (void)u;
    network *n = g_object_get_data(G_OBJECT(row), "net");
    if (n) { network c = *n; join(c.ssid, c.secure); }
}

static GtkWidget *net_row(const char *name, const char *right, int dim_right) {
    GtkWidget *h = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_start(h, 6); gtk_widget_set_margin_end(h, 6);
    gtk_widget_set_margin_top(h, 5); gtk_widget_set_margin_bottom(h, 5);
    GtkWidget *l = gtk_label_new(name); gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);
    gtk_box_pack_start(GTK_BOX(h), l, TRUE, TRUE, 0);
    GtkWidget *r = gtk_label_new(right);
    if (dim_right) gtk_style_context_add_class(gtk_widget_get_style_context(r), "dim-label");
    gtk_box_pack_end(GTK_BOX(h), r, FALSE, FALSE, 0);
    return h;
}

static void window_refresh(void) {
    if (!win || !gtk_widget_get_visible(win)) return;
    int was = building; building = 1;
    GList *old = gtk_container_get_children(GTK_CONTAINER(win_box));
    for (GList *l = old; l; l = l->next) gtk_widget_destroy(l->data);
    g_list_free(old);
    GtkWidget *b = win_box;
    char t[256], r[16];
    int up = cur && cur->up;

    GtkWidget *hd = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    wlabel(hd, "USB Wi-Fi", 0, 1);
    GtkWidget *sw = gtk_switch_new();
    gtk_switch_set_active(GTK_SWITCH(sw), up);
    gtk_widget_set_sensitive(sw, up || attached);
    g_signal_connect(sw, "state-set", G_CALLBACK(on_wswitch), NULL);
    gtk_box_pack_end(GTK_BOX(hd), sw, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(b), hd, FALSE, FALSE, 0);

    if (!up) {
        wlabel(b, attached ? "Turn on to start the WUSB54G driver." : "The USB Wi-Fi adapter isn't connected.", 1, 0);
        goto done;
    }
    if (si("proto") < APP_PROTO) wlabel(b, "The driver is older than this app: turn it off and on.", 1, 0);

    if (ap_mode()) {
        snprintf(t, sizeof t, "Access point \"%s\" · channel %s", sv("ap_ssid"), sv("ap_channel")); wlabel(b, t, 0, 0);
        snprintf(t, sizeof t, "%s%s", *sv("uplink") ? "Sharing " : "No internet to share", sv("uplink")); wlabel(b, t, 1, 0);
        wsep(b);
        wlabel(b, "Connected Devices", 1, 1);
        if (!cur->ncl) wlabel(b, "No devices yet", 1, 0);
        for (int i = 0; i < cur->ncl; i++) {
            client *c = &cur->cl[i];
            GtkWidget *h = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
            snprintf(t, sizeof t, "%s  %s%s", CLIENT_TITLE(c), c->joined ? bars(c->signal) : "joining…", c->limit ? "  (limited)" : "");
            GtkWidget *l = wlabel(h, t, 0, 0); { char tip[96]; snprintf(tip, sizeof tip, "%s%s%s  %s", c->kind, *c->kind ? " · " : "", c->ip, c->mac); gtk_widget_set_tooltip_text(l, tip); }
            GtkWidget *bl = gtk_button_new_with_label("Block");
            g_object_set_data_full(G_OBJECT(bl), "a", g_strdup("BLOCK"), g_free); g_object_set_data_full(G_OBJECT(bl), "b", g_strdup(c->mac), g_free); g_object_set_data_full(G_OBJECT(bl), "c", g_strdup("1"), g_free);
            g_signal_connect(bl, "clicked", G_CALLBACK(on_wreq), NULL);
            GtkWidget *k = gtk_button_new_with_label("Disconnect");
            g_object_set_data_full(G_OBJECT(k), "a", g_strdup("KICK"), g_free); g_object_set_data_full(G_OBJECT(k), "b", g_strdup(c->mac), g_free);
            g_signal_connect(k, "clicked", G_CALLBACK(on_wreq), NULL);
            gtk_widget_set_sensitive(bl, is_admin()); gtk_widget_set_sensitive(k, is_admin());
            gtk_box_pack_end(GTK_BOX(h), bl, FALSE, FALSE, 0); gtk_box_pack_end(GTK_BOX(h), k, FALSE, FALSE, 0);
            gtk_box_pack_start(GTK_BOX(b), h, FALSE, FALSE, 0);
        }
        wlabel(b, "Blocking goes by device address. To keep someone out for good, change the access point's password.", 1, 0);
        wlabel(b, "Speed limits, blocked devices and the internet source are in the tray menu.", 1, 0);
        wsep(b);
        gtk_widget_set_sensitive(wbutton(b, "Stop Access Point", G_CALLBACK(on_wreq), "AP_STOP", NULL, NULL), is_admin());
        goto done;
    }

    if (kernel_mode()) wlabel(b, "Run by the Linux kernel driver: speed options and the access point need the USB Wi-Fi driver.", 1, 0);
    const char *state = sv("state");
    if (connected()) {
        snprintf(t, sizeof t, "Connected to %s", sv("ssid")); wlabel(b, t, 0, 0);
        snprintf(t, sizeof t, "%s%s%s", si("rate") ? rate_text(si("rate"), r, sizeof r) : "", si("rate") && *sv("ip") ? " · " : "", sv("ip"));
        if (*t) wlabel(b, t, 1, 0);
        wbutton(b, "Disconnect", G_CALLBACK(on_wreq), "DISCONNECT", NULL, NULL);
    } else if (!strcmp(state, "connecting")) {
        snprintf(t, sizeof t, "Connecting to %s…", sv("ssid")); wlabel(b, t, 0, 0);
        wbutton(b, "Cancel", G_CALLBACK(on_wreq), "DISCONNECT", NULL, NULL);
    } else {
        wlabel(b, "Not connected", 1, 0);
        if (*sv("error")) wlabel(b, sv("error"), 1, 0);
    }
    wsep(b);
    GtkWidget *nh = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    wlabel(nh, "Networks", 1, 1);
    GtkWidget *se = gtk_button_new_with_label(scanning ? "Searching…" : "Search Again");
    gtk_widget_set_sensitive(se, !scanning);
    g_signal_connect(se, "clicked", G_CALLBACK(on_wsearch), NULL);
    gtk_box_pack_end(GTK_BOX(nh), se, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(b), nh, FALSE, FALSE, 0);
    if (!nnets) wlabel(b, scanning ? "Searching…" : "No networks found", 1, 0);
    else {
        GtkWidget *lb = gtk_list_box_new();
        gtk_list_box_set_activate_on_single_click(GTK_LIST_BOX(lb), TRUE);
        g_signal_connect(lb, "row-activated", G_CALLBACK(on_wrow), NULL);
        for (int i = 0; i < nnets; i++) {
            int here = connected() && !strcmp(nets[i].ssid, sv("ssid"));
            snprintf(t, sizeof t, "%s%s%s", here ? "connected · " : "", nets[i].secure ? "secured  " : "", bars(nets[i].signal));
            GtkWidget *row = gtk_list_box_row_new();
            gtk_container_add(GTK_CONTAINER(row), net_row(nets[i].ssid, t, 1));
            g_object_set_data(G_OBJECT(row), "net", &nets[i]);
            gtk_list_box_insert(GTK_LIST_BOX(lb), row, -1);
        }
        gtk_box_pack_start(GTK_BOX(b), lb, FALSE, FALSE, 0);
    }
    if (!kernel_mode()) {
        wsep(b);
        gtk_widget_set_sensitive(wbutton(b, "Create Access Point…", G_CALLBACK(on_wcreate), NULL, NULL, NULL), is_admin());
    }

done:
    if (up && (kernel_mode() || kernel_driver_present())) {
        GtkWidget *d = wbutton(b, kernel_mode() ? "Use the USB Wi-Fi Driver" : "Use the Linux Kernel Driver", G_CALLBACK(on_wswitch_driver), NULL, NULL, NULL);
        gtk_button_set_relief(GTK_BUTTON(d), GTK_RELIEF_NONE);
    }
    gtk_widget_show_all(win_box);
    gtk_window_resize(GTK_WINDOW(win), 340, 1);       /* shrink to fit when the list gets shorter */
    building = was;
}

static void on_open_window(GtkMenuItem *i, gpointer u) {
    (void)i; (void)u;
    if (!win) {
        win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
        gtk_window_set_title(GTK_WINDOW(win), "USB Wi-Fi");
        gtk_window_set_icon_name(GTK_WINDOW(win), "network-wireless");
        gtk_window_set_resizable(GTK_WINDOW(win), FALSE);
        gtk_widget_set_size_request(win, 340, -1);
        g_signal_connect(win, "delete-event", G_CALLBACK(gtk_widget_hide_on_delete), NULL);
        win_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        gtk_container_set_border_width(GTK_CONTAINER(win_box), 14);
        gtk_container_add(GTK_CONTAINER(win), win_box);
    }
    gtk_widget_show(win);
    window_refresh();
    gtk_window_present(GTK_WINDOW(win));
    if (cur && cur->up && !ap_mode()) rescan();      /* fresh list, connected or not */
}

int main(int argc, char **argv) {
    gtk_init(&argc, &argv);
    char exe[PATH_MAX]; ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n > 0) { exe[n] = 0; char *s = strrchr(exe, '/'); if (s) *s = 0; g_strlcpy(self_dir, exe, sizeof self_dir); }

    /* Deprecated in favour of ayatana-appindicator-glib, which most distributions don't ship yet */
    G_GNUC_BEGIN_IGNORE_DEPRECATIONS
    ind = app_indicator_new("rt2570-usb-wifi", "rt2570-off-symbolic", APP_INDICATOR_CATEGORY_HARDWARE);
    G_GNUC_END_IGNORE_DEPRECATIONS
    /* icons: next to the binary (build tree) or installed */
    char icons[PATH_MAX + 32];
    snprintf(icons, sizeof icons, "%s/icons", self_dir);
    if (access(icons, R_OK)) snprintf(icons, sizeof icons, "%s/../share/rt2570/icons", self_dir);
    app_indicator_set_icon_theme_path(ind, icons);
    app_indicator_set_status(ind, APP_INDICATOR_STATUS_ACTIVE);

    cur = fetch(); attached = cur->up || adapter_attached(); update_icon(); rebuild();
    g_timeout_add_seconds(1, tick, NULL);
    g_timeout_add_seconds(30, periodic_scan, NULL);
    g_timeout_add_seconds(10, periodic_ifaces, NULL);
    if (cur->up && !connected()) rescan();
    if (cur->up && ap_mode()) periodic_ifaces(NULL);
    gtk_main();
    return 0;
}
