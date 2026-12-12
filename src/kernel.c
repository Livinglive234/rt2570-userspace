/* Linux: when the kernel's rt2500usb driver already runs the adapter, rt2570d does not
 * take the USB device away from it. It serves the same control port as a front end to
 * NetworkManager (nmcli) for that interface instead: STATUS, SCAN, CONNECT, DISCONNECT,
 * QUIT. Speed options, data rate and access point mode need the userspace driver (start
 * rt2570d with RT2570_USERSPACE=1 to unbind the kernel driver and use it).
 * Untested: written without Linux hardware. */
#include "kernel.h"
#ifdef __linux__
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <pthread.h>

void sendf(int fd, const char *fmt, ...);

static int read_line(const char *path, char *out, size_t n) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int ok = fgets(out, (int)n, f) != NULL;
    fclose(f);
    if (ok) out[strcspn(out, "\n")] = 0;
    return ok ? 0 : -1;
}

int kernel_iface(char *out, size_t n) {
    DIR *d = opendir("/sys/class/net");
    struct dirent *e;
    if (!d) return -1;
    while ((e = readdir(d))) {
        char p[512], drv[256], vid[16], pid[16];
        if (e->d_name[0] == '.') continue;
        snprintf(p, sizeof p, "/sys/class/net/%s/device/driver", e->d_name);
        ssize_t l = readlink(p, drv, sizeof drv - 1);
        if (l <= 0) continue;
        drv[l] = 0;
        if (!strstr(drv, "rt2500usb")) continue;
        snprintf(p, sizeof p, "/sys/class/net/%s/device/../idVendor", e->d_name);
        if (read_line(p, vid, sizeof vid)) continue;
        snprintf(p, sizeof p, "/sys/class/net/%s/device/../idProduct", e->d_name);
        if (read_line(p, pid, sizeof pid)) continue;
        if (strcmp(vid, "13b1") || strcmp(pid, "000d")) continue;
        snprintf(out, n, "%s", e->d_name);
        closedir(d);
        return 0;
    }
    closedir(d);
    return -1;
}

/* Run argv (no shell, so SSIDs are never interpreted); stdout into out. `input`, if
 * given, goes to its stdin: secrets travel that way, never on the command line, where
 * every user could read them with ps. */
static int run_in(char *const argv[], const char *input, char *out, size_t n) {
    int pfd[2], ifd[2] = {-1, -1};
    if (pipe(pfd)) return -1;
    if (input && pipe(ifd)) { close(pfd[0]); close(pfd[1]); return -1; }
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); if (input) { close(ifd[0]); close(ifd[1]); } return -1; }
    if (pid == 0) {
        dup2(pfd[1], 1); close(pfd[0]); close(pfd[1]);
        if (input) { dup2(ifd[0], 0); close(ifd[0]); close(ifd[1]); }
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    if (input) {
        close(ifd[0]);
        size_t l = strlen(input);
        if (write(ifd[1], input, l) != (ssize_t)l || write(ifd[1], "\n", 1) != 1) { /* nmcli will fail and say so */ }
        close(ifd[1]);
    }
    size_t got = 0; ssize_t r;
    while ((r = read(pfd[0], out + got, n - 1 - got)) > 0 && got + (size_t)r < n - 1) got += (size_t)r;
    if (r > 0) got += (size_t)r;
    out[got < n ? got : n - 1] = 0;
    close(pfd[0]);
    int st; waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static int run(char *const argv[], char *out, size_t n) { return run_in(argv, NULL, out, n); }

/* nmcli -t output: fields split on ':', with "\:" for a literal colon. */
static int split_fields(char *line, char **f, int max) {
    int n = 0; char *w = line;
    f[n++] = w;
    for (char *c = line; *c && n < max; c++) {
        if (*c == '\\' && c[1]) { *w++ = *++c; continue; }
        if (*c == ':') { *w++ = 0; f[n++] = w; continue; }
        *w++ = *c;
    }
    *w = 0;
    return n;
}

/* Connecting takes NetworkManager up to a minute or more: do it on a thread so the
 * control port keeps answering, and report the outcome through STATUS. */
static char k_ifn[32], k_error[128];
static pthread_mutex_t k_mu = PTHREAD_MUTEX_INITIALIZER;
static int k_connecting;
typedef struct { char ssid[33]; char pass[64]; } conn_req;

static void *connect_thread(void *arg) {
    conn_req *c = arg; char out[1024];
    char *with[] = {"nmcli", "--ask", "dev", "wifi", "connect", c->ssid, "ifname", k_ifn, NULL};
    char *open_[] = {"nmcli", "dev", "wifi", "connect", c->ssid, "ifname", k_ifn, NULL};
    int secure = c->pass[0] != 0;
    int r = run_in(secure ? with : open_, secure ? c->pass : NULL, out, sizeof out);
    pthread_mutex_lock(&k_mu);
    snprintf(k_error, sizeof k_error, "%s", r ? "could not connect: check the password" : "");
    k_connecting = 0;
    pthread_mutex_unlock(&k_mu);
    memset(c, 0, sizeof *c); free(c); memset(out, 0, sizeof out);
    return NULL;
}

static int pct_to_dbm(int pct) { return pct / 2 - 100; }

static void status(int fd, const char *ifn) {
    char out[4096], *f[8];
    char *a1[] = {"nmcli", "-t", "-f", "GENERAL.STATE,GENERAL.CONNECTION,IP4.ADDRESS", "dev", "show", (char *)ifn, NULL};
    int connected = 0; char ssid[64] = "", ip[64] = "";
    if (run(a1, out, sizeof out) == 0)
        for (char *l = strtok(out, "\n"); l; l = strtok(NULL, "\n")) {
            if (!strncmp(l, "GENERAL.STATE:", 14)) connected = atoi(l + 14) == 100;
            else if (!strncmp(l, "GENERAL.CONNECTION:", 19)) snprintf(ssid, sizeof ssid, "%s", l + 19);
            else if (!strncmp(l, "IP4.ADDRESS", 11) && !ip[0]) { char *v = strchr(l, ':'); if (v) { snprintf(ip, sizeof ip, "%s", v + 1); ip[strcspn(ip, "/")] = 0; } }
        }
    int signal = 0, ch = 0;
    char *a2[] = {"nmcli", "-t", "-f", "IN-USE,SIGNAL,CHAN,SSID", "dev", "wifi", "list", "ifname", (char *)ifn, "--rescan", "no", NULL};
    if (connected && run(a2, out, sizeof out) == 0)
        for (char *l = strtok(out, "\n"); l; l = strtok(NULL, "\n"))
            if (l[0] == '*' && split_fields(l, f, 8) >= 4) { signal = pct_to_dbm(atoi(f[1])); ch = atoi(f[2]); snprintf(ssid, sizeof ssid, "%s", f[3]); break; }
    pthread_mutex_lock(&k_mu);
    int busy = k_connecting; char err[128]; snprintf(err, sizeof err, "%s", k_error);
    pthread_mutex_unlock(&k_mu);
    sendf(fd, "proto\t3\nadmin\t0\nstate\t%s\nssid\t%s\nmode\tkernel\niface\t%s\nip\t%s\nerror\t%s\n",
          connected ? "connected" : busy ? "connecting" : "idle", connected || busy ? ssid : "", ifn, ip, err);
    if (connected) sendf(fd, "signal\t%d\nchannel\t%d\n", signal, ch);
    sendf(fd, "END\n");
}

static void scan(int fd, const char *ifn) {
    char out[16384], *f[8];
    char *a[] = {"nmcli", "-t", "-f", "SIGNAL,CHAN,SECURITY,SSID", "dev", "wifi", "list", "ifname", (char *)ifn, "--rescan", "yes", NULL};
    /* one line per access point; list each network once (nmcli sorts strongest first) */
    char seen[64][33]; int ns = 0;
    if (run(a, out, sizeof out) == 0)
        for (char *l = strtok(out, "\n"); l; l = strtok(NULL, "\n")) {
            if (split_fields(l, f, 8) < 4 || !f[3][0]) continue;
            int dup = 0;
            for (int i = 0; i < ns && !dup; i++) dup = !strcmp(seen[i], f[3]);
            if (dup) continue;
            if (ns < 64) snprintf(seen[ns++], 33, "%s", f[3]);
            sendf(fd, "net\t%d\t%d\t%d\t%s\n", pct_to_dbm(atoi(f[0])), atoi(f[1]), f[2][0] && strcmp(f[2], "--") != 0, f[3]);
        }
    sendf(fd, "END\n");
}

void kernel_mode_run(int ls, const char *ifn, volatile int *running) {
    snprintf(k_ifn, sizeof k_ifn, "%s", ifn);
    printf("The kernel rt2500usb driver runs the adapter (%s): serving the control socket through NetworkManager\n", ifn);
    while (*running) {
        int c = accept(ls, NULL, NULL);
        if (c < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; break; }
        struct timeval tv = {5, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        char req[256]; int n = 0;
        while (n < (int)sizeof req - 1 && read(c, req + n, 1) == 1 && req[n] != '\n') n++;
        req[n] = 0;
        if (n && req[n - 1] == '\r') req[--n] = 0;
        char *a1 = strchr(req, '\t'), *a2 = NULL;
        if (a1) { *a1++ = 0; a2 = strchr(a1, '\t'); if (a2) *a2++ = 0; }
        char out[1024];
        if (!strcmp(req, "STATUS")) status(c, ifn);
        else if (!strcmp(req, "SCAN")) scan(c, ifn);
        else if (!strcmp(req, "CONNECT") && a1 && *a1 && strlen(a1) <= 32 && (!a2 || strlen(a2) <= 63)) {
            conn_req *cr = calloc(1, sizeof *cr);
            pthread_t t;
            if (cr) {
                snprintf(cr->ssid, sizeof cr->ssid, "%s", a1); snprintf(cr->pass, sizeof cr->pass, "%s", a2 ? a2 : "");
                pthread_mutex_lock(&k_mu); k_connecting = 1; k_error[0] = 0; pthread_mutex_unlock(&k_mu);
                if (pthread_create(&t, NULL, connect_thread, cr) == 0) pthread_detach(t);
                else { pthread_mutex_lock(&k_mu); k_connecting = 0; pthread_mutex_unlock(&k_mu); memset(cr, 0, sizeof *cr); free(cr); cr = NULL; }
            }
            if (cr) sendf(c, "OK\nEND\n"); else sendf(c, "ERR\tout of memory\nEND\n");
        } else if (!strcmp(req, "DISCONNECT")) {
            char *a[] = {"nmcli", "dev", "disconnect", (char *)ifn, NULL};
            run(a, out, sizeof out);
            sendf(c, "OK\nEND\n");
        } else if (!strcmp(req, "QUIT")) { sendf(c, "OK\nEND\n"); *running = 0; }
        else sendf(c, "ERR\tnot available with the kernel driver\nEND\n");
        memset(req, 0, sizeof req);
        close(c);
    }
}
#else
int kernel_iface(char *out, size_t n) { (void)out; (void)n; return -1; }
void kernel_mode_run(int ls, const char *ifn, volatile int *running) { (void)ls; (void)ifn; (void)running; }
#endif
