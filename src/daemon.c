/* rt2570d [SSID] — run the WUSB54G and expose it to the OS as an Ethernet interface
 * (macOS feth100, Linux rt2570wlan0). Needs root.
 *
 * With an SSID it asks for the passphrase and connects, as before. Without one it
 * reconnects to the last network it joined (if any) and otherwise waits for a client
 * (the menu bar app, or nc -U) on the control socket, /var/run/rt2570d.sock (Linux: /run).
 *
 * Control protocol: one request per connection, a line of tab-separated fields;
 * the reply is lines of tab-separated fields ending with "END".
 *   STATUS                     -> key<TAB>value lines
 *   SCAN                       -> net<TAB>signal<TAB>channel<TAB>secure(0/1)<TAB>ssid lines
 *                                 (a fresh scan when not connected, else the last results)
 *   CONNECT<TAB>ssid<TAB>pass  -> OK (empty pass for an open network)
 *   DISCONNECT                 -> OK (also forgets the saved network)
 *   RATE<TAB>n                 -> OK  (TX rate in 500 kb/s units, 0 = automatic)
 *   TXPOWER<TAB>n              -> OK  (0..31, -1 = EEPROM value)
 *   R17<TAB>n                  -> OK  (receive gain, 0 = automatic)
 *   OPT<TAB>name<TAB>0|1       -> OK  (adaptive: rate from TX retries; shortpre: short
 *                                 preamble; hwcrypt: chip does CCMP). Saved; shortpre and
 *                                 hwcrypt reconnect to take effect.
 *   AP_START<TAB>ssid<TAB>pass<TAB>ch -> OK  (become an access point; empty pass = open;
 *                                 clients get 192.168.230.x and share the host's internet)
 *   AP_STOP                    -> OK  (back to station mode)
 *   CLIENTS                    -> client<TAB>mac<TAB>signal<TAB>ip<TAB>joined(0/1)<TAB>limit_kbps lines,
 *                                 then blocked<TAB>mac<TAB>limit_kbps lines
 *   KICK<TAB>mac               -> OK  (disconnect a device; it may rejoin)
 *   BLOCK<TAB>mac<TAB>0|1      -> OK  (block: disconnect and refuse it; saved)
 *   LIMIT<TAB>mac<TAB>kbps     -> OK  (speed limit each way, 0 = none; saved)
 *   IFACES                     -> iface<TAB>name<TAB>ipv4 lines (possible internet sources)
 *   AP_UPLINK<TAB>name         -> OK  (share this interface; empty = the default route; saved)
 *   QUIT                       -> OK, then the daemon disconnects and exits
 * On Linux, if the kernel's rt2500usb driver already runs the adapter, rt2570d leaves it
 * alone and answers STATUS/SCAN/CONNECT/DISCONNECT through NetworkManager (src/kernel.c);
 * RT2570_USERSPACE=1 makes it unbind the kernel driver and drive the chip itself.
 * Like the system's Wi-Fi, any local user may look, scan, join, disconnect and QUIT; the
 * other requests need an administrator (see needs_admin). */
#ifdef __linux__
#define _GNU_SOURCE                  /* struct ucred */
#endif
#include "rt2570.h"
#include "wlan.h"
#include "ap.h"
#include "dhcpd.h"
#include "kernel.h"
#include "netif.h"
#include "crypto.h"
#include "passphrase.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <pthread.h>
#include <unistd.h>
#include <errno.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <sys/un.h>
#include <grp.h>
#include <pwd.h>
#include <net/if.h>

#ifdef __APPLE__
#define CTL_SOCK "/var/run/rt2570d.sock"
#else
#define CTL_SOCK "/run/rt2570d.sock"
#endif
#define CTL_PROTO 3      /* bump when requests are added; the app asks for a restart if older */
#ifdef __APPLE__
#define STATE_DIR "/Library/Application Support/rt2570d"
#else
#define STATE_DIR "/var/lib/rt2570d"
#endif
#define SAVED_NET STATE_DIR "/network"
#define SAVED_OPT STATE_DIR "/options"
#define SAVED_AP  STATE_DIR "/ap"
#define SAVED_DEV STATE_DIR "/ap_devices"

static volatile int running = 1, link_up = 0;
static wlan_link L; static netif N; static rt2570 D;
static unsigned long tx_frames, rx_frames;

/* Requests from the control thread, carried out by the main loop (it owns the radio). */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static int want_up;                         /* user wants a connection */
static int req_connect, req_disconnect, req_scan, scan_gen;
static char new_ssid[33]; static uint8_t new_pmk[32]; static int new_have_pmk;
static int rate_override, txpower_req = -1, fixed_rate;
static wlan_bss nets[64]; static int nnets;
static char state[16] = "idle", last_error[128];
static int opt_adaptive, opt_shortpre, opt_hwcrypt, req_reconnect;
static int tx_retry_pct = -1;                 /* last second's retried+failed share of TX */
/* access point mode */
static ap_t A; static dhcpd DH;
static volatile int ap_mode;                  /* AP running (owns the radio) */
static volatile long last_uplink_check;       /* 0 = re-pick the shared interface now */
static int req_ap_start, req_ap_stop;
static char ap_ssid[33], uplink[32], uplink_choice[32]; static uint8_t ap_pmk[32]; static int ap_rsn, ap_ch = 6;

static void state_dir(void) {
    mkdir(STATE_DIR, 0700);
    chmod(STATE_DIR, 0700);                     /* tighten a directory left looser by someone */
}

static void save_options(void) {
    state_dir();
    FILE *f = fopen(SAVED_OPT, "w");
    if (f) { fprintf(f, "adaptive %d\nshortpre %d\nhwcrypt %d\n", opt_adaptive, opt_shortpre, opt_hwcrypt);
             if (uplink_choice[0]) fprintf(f, "uplink %s\n", uplink_choice);
             fclose(f); }
}
static void load_options(void) {
    FILE *f = fopen(SAVED_OPT, "r"); char k[32], val[32]; int v;
    if (!f) return;
    while (fscanf(f, "%31s %31s", k, val) == 2) {
        v = atoi(val);
        if (!strcmp(k, "uplink")) { snprintf(uplink_choice, sizeof uplink_choice, "%s", val); continue; }
        if (!strcmp(k, "adaptive")) opt_adaptive = v != 0;
        else if (!strcmp(k, "shortpre")) opt_shortpre = v != 0;
        else if (!strcmp(k, "hwcrypt")) opt_hwcrypt = v != 0;
    }
    fclose(f);
}

/* ---------- TX rate control from the chip's retry counters ----------
 * A port of the dynamic rate switching in Ralink's rt2570 driver (MlmeCheckForRoaming /
 * DRS in mlme.c): per rate, a "quality" score rises on high retry ratios and falls on
 * clean seconds; move down when the current rate is bad, up when both it and the next
 * rate look good, with a penalty against bouncing straight back up. */
static const int drs_rate[12] = {2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108};
static const int drs_down[12] = {0, 0, 1, 2, 3, 4, 3, 6, 7, 8, 9, 10};
static const int drs_up[12]   = {1, 2, 3, 6, 5, 6, 7, 8, 9, 10, 11, 11};
static const int per_up[12]   = {40, 40, 35, 20, 20, 20, 20, 16, 10, 16, 10, 6};
static const int per_down[12] = {50, 50, 45, 45, 35, 35, 35, 35, 25, 25, 25, 13};
#define DRS_WORST 4
#define DRS_PENALTY 8
static int drs_q[12], drs_penalty, drs_stable;

static int drs_index(int rate) { for (int i = 0; i < 12; i++) if (drs_rate[i] == rate) return i; return 3; }
static void drs_reset(void) { memset(drs_q, 0, sizeof drs_q); drs_penalty = drs_stable = 0; }

static int drs_step(int rate, const unsigned c[4]) {
    int cur = drs_index(rate), up = drs_up[cur], down = drs_down[cur];
    unsigned total = c[0] + c[1] + c[2] + c[3], retry_ok = c[1] + c[2], fail = c[3];
    unsigned real_ok = total > fail ? total - fail : 0;
    int upgrade = 0;
    if (total > 15) {
        unsigned err = (retry_ok + fail) * 100 / total;
        if ((int)err >= per_down[cur]) drs_q[cur] = DRS_WORST;
        else if ((int)err <= per_up[cur]) upgrade = 1;
    } else if (fail) {
        if (fail <= 1 && real_ok + retry_ok) { drs_q[cur] += 2; if (drs_q[cur] > DRS_WORST) drs_q[cur] = DRS_WORST; }
        else drs_q[cur] = DRS_WORST;
    } else if (real_ok > retry_ok) upgrade = 1;
    if (upgrade) {
        if (drs_q[cur]) drs_q[cur]--;
        if (drs_penalty) drs_penalty--;
        else if (drs_q[up]) drs_q[up]--;
    }
    int next = cur;
    if (drs_q[cur] >= DRS_WORST && down != cur) next = down;
    else if (drs_q[cur] <= 0 && drs_q[up] <= 0 && up != cur && !drs_penalty) next = up;
    if (next > cur) { drs_reset(); }
    else if (next < cur) {
        drs_penalty = drs_stable < 4 ? DRS_PENALTY : drs_stable < 8 ? 2 : 0;
        drs_stable = 0; drs_q[next] = 0;
    } else drs_stable++;
    return drs_rate[next];
}

static void set_state(const char *s) { pthread_mutex_lock(&mu); snprintf(state, sizeof state, "%s", s); pthread_mutex_unlock(&mu); }
static void set_error(const char *s) { pthread_mutex_lock(&mu); snprintf(last_error, sizeof last_error, "%s", s); pthread_mutex_unlock(&mu); }

static void on_signal(int s) {
    (void)s;
    if (!running) _exit(130);                   /* second Ctrl-C: leave immediately */
    running = 0;
}

static void *host_to_air(void *arg) {
    (void)arg; uint8_t f[2048];
    while (running) {
        int n = netif_read(&N, f, sizeof f);
        if (n < 0) break;
        if (n == 0) continue;
        if (ap_mode) { if (ap_send_eth(&A, f, n) == 0) tx_frames++; }
        else if (link_up && wlan_send_eth(&L, f, n) == 0) tx_frames++;
    }
    return NULL;
}

/* ---------- saved secrets (SSID + PMK) ----------
 * Stored the way wpa_supplicant and NetworkManager do: a file only root can read, in a
 * root-only directory. The PMK (derived from the password and SSID) is stored, never the
 * password itself. Files are created 0600 from the start (no window where they're
 * readable), written to a temporary name and renamed into place, and on load a file that
 * isn't root's or that others can read is refused. */
static void write_secret(const char *path, const char *head, const uint8_t *pmk) {
    char tmp[256], hex[65];
    state_dir();
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) { perror("rt2570d: save"); return; }
    for (int i = 0; pmk && i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", pmk[i]);
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); unlink(tmp); return; }
    fprintf(f, "%s%s\n", head, pmk ? hex : "");
    int ok = fflush(f) == 0 && fsync(fd) == 0;
    fclose(f);
    memset(hex, 0, sizeof hex);
    if (ok) rename(tmp, path); else unlink(tmp);
}

/* Opens a saved secret if it is root's and private; NULL otherwise. */
static FILE *open_secret(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 077)) {
        fprintf(stderr, "rt2570d: ignoring %s: it must be a root-owned file only root can read\n", path);
        close(fd); return NULL;
    }
    FILE *f = fdopen(fd, "r");
    if (!f) close(fd);
    return f;
}

static int parse_pmk(const char *line, uint8_t pmk[32]) {
    if (strspn(line, "0123456789abcdefABCDEF") < 64) return -1;
    for (int i = 0; i < 32; i++) { unsigned v; sscanf(line + 2 * i, "%2x", &v); pmk[i] = (uint8_t)v; }
    return 0;
}

static void save_network(void) {
    char head[64]; snprintf(head, sizeof head, "%s\n", L.ssid);
    write_secret(SAVED_NET, head, L.have_pmk ? L.pmk : NULL);
}
static int load_network(void) {
    FILE *f = open_secret(SAVED_NET); char line[128];
    if (!f) return -1;
    int ok = fgets(line, sizeof line, f) != NULL;
    if (ok) {
        line[strcspn(line, "\n")] = 0; snprintf(L.ssid, sizeof L.ssid, "%s", line);
        L.have_pmk = fgets(line, sizeof line, f) && parse_pmk(line, L.pmk) == 0;
    }
    memset(line, 0, sizeof line);
    fclose(f);
    return ok && L.ssid[0] ? 0 : -1;
}

static void save_ap(void) {
    char head[64]; snprintf(head, sizeof head, "%s\n%d\n", ap_ssid, ap_ch);
    write_secret(SAVED_AP, head, ap_rsn ? ap_pmk : NULL);
}
static int load_ap(void) {
    FILE *f = open_secret(SAVED_AP); char line[128];
    if (!f) return -1;
    int ok = fgets(line, sizeof line, f) != NULL;
    if (ok) {
        line[strcspn(line, "\n")] = 0; snprintf(ap_ssid, sizeof ap_ssid, "%s", line);
        if (fgets(line, sizeof line, f)) ap_ch = atoi(line);
        if (ap_ch < 1 || ap_ch > 13) ap_ch = 6;
        ap_rsn = fgets(line, sizeof line, f) && parse_pmk(line, ap_pmk) == 0;
    }
    memset(line, 0, sizeof line);
    fclose(f);
    return ok && ap_ssid[0] ? 0 : -1;
}

static void save_devices(void) {
    state_dir();
    FILE *f = fopen(SAVED_DEV, "w");
    if (!f) return;
    for (int i = 0; i < AP_MAX_POLICY; i++) if (A.pol[i].used) {
        const uint8_t *m = A.pol[i].mac;
        fprintf(f, MACF " %d %d\n", MACA(m), A.pol[i].blocked, A.pol[i].limit_kbps);
    }
    fclose(f);
}
static int parse_mac(const char *s, uint8_t m[6]) {
    unsigned v[6];
    if (!s || sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return -1;
    for (int i = 0; i < 6; i++) m[i] = (uint8_t)v[i];
    return 0;
}
static void load_devices(void) {
    FILE *f = fopen(SAVED_DEV, "r"); char mac[32]; int b, l; uint8_t m[6];
    if (!f) return;
    while (fscanf(f, "%31s %d %d", mac, &b, &l) == 3)
        if (!parse_mac(mac, m)) { if (b) ap_block(&A, m, 1); if (l > 0) ap_limit(&A, m, l); }
    fclose(f);
}
static int iface_ipv4(const char *name, char *out, size_t n) {
    struct ifaddrs *ia, *p; int found = 0;
    if (out && n) out[0] = 0;
    if (getifaddrs(&ia)) return 0;
    for (p = ia; p; p = p->ifa_next)
        if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET && !strcmp(p->ifa_name, name) && (p->ifa_flags & IFF_UP)) {
            if (out) inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, out, (socklen_t)n);
            found = 1; break;
        }
    freeifaddrs(ia);
    return found;
}
/* The interface to share: the user's choice while it has an address, else the default route. */
static void pick_uplink(char *out, int n) {
    if (uplink_choice[0] && iface_ipv4(uplink_choice, NULL, 0)) { snprintf(out, n, "%s", uplink_choice); return; }
    netif_current_uplink(&N, out, n);
}

/* ---------- control server ---------- */
void sendf(int fd, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void sendf(int fd, const char *fmt, ...) {
    char b[512]; va_list ap; va_start(ap, fmt); int n = vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    if (n > 0) (void)!write(fd, b, n < (int)sizeof b ? (size_t)n : sizeof b - 1);
}


/* ---------- who may do what: as with the system's own Wi-Fi ----------
 * Anyone logged in may look, scan, join, disconnect and turn the adapter off. Changing
 * how the adapter works (speed options, rate, power, gain) and everything about the
 * access point (it shares this computer's connection) needs an administrator: root,
 * or a member of "admin" (macOS) / "sudo" or "wheel" (Linux). */
static int peer_uid(int fd, uid_t *uid) {
#ifdef __linux__
    struct ucred cr; socklen_t l = sizeof cr;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &l)) return -1;
    *uid = cr.uid; return 0;
#else
    gid_t g; return getpeereid(fd, uid, &g);
#endif
}

static int is_admin(uid_t uid) {
    if (uid == 0) return 1;
    struct passwd *pw = getpwuid(uid);
    if (!pw) return 0;
    static const char *groups[] = {"admin", "sudo", "wheel"};
#ifdef __APPLE__
    int gl[64];
#else
    gid_t gl[64];
#endif
    int n = 64;
    if (getgrouplist(pw->pw_name, pw->pw_gid, gl, &n) < 0) n = 0;
    for (unsigned k = 0; k < sizeof groups / sizeof *groups; k++) {
        struct group *gr = getgrnam(groups[k]);
        if (!gr) continue;
        for (int i = 0; i < n; i++) if ((gid_t)gl[i] == gr->gr_gid) return 1;
    }
    return 0;
}

static int needs_admin(const char *req) {
    static const char *admin_only[] = {"OPT", "RATE", "TXPOWER", "R17", "AP_START", "AP_STOP",
                                       "AP_UPLINK", "KICK", "BLOCK", "LIMIT"};
    for (unsigned i = 0; i < sizeof admin_only / sizeof *admin_only; i++) if (!strcmp(req, admin_only[i])) return 1;
    return 0;
}

static void handle_client(int fd, int admin) {
    char req[256]; int n = 0;
    while (n < (int)sizeof req - 1) {
        ssize_t r = read(fd, req + n, 1);
        if (r <= 0 || req[n] == '\n') break;
        n++;
    }
    req[n] = 0;
    if (n && req[n-1] == '\r') req[--n] = 0;
    char *arg1 = strchr(req, '\t'), *arg2 = NULL;
    if (arg1) { *arg1++ = 0; arg2 = strchr(arg1, '\t'); if (arg2) *arg2++ = 0; }

    if (needs_admin(req) && !admin) { sendf(fd, "ERR\tan administrator is needed for this\nEND\n"); goto out; }
    if (!strcmp(req, "STATUS")) {
        char ip[64]; iface_ipv4(N.name, ip, sizeof ip);
        pthread_mutex_lock(&mu);
        sendf(fd, "proto\t%d\nadmin\t%d\nstate\t%s\nssid\t%s\nmode\t%s\n", CTL_PROTO, admin, state, want_up ? L.ssid : "", ap_mode ? "ap" : "station");
        if (ap_mode)
            sendf(fd, "ap_ssid\t%s\nap_channel\t%d\nap_secure\t%d\nap_clients\t%d\nuplink\t%s\n",
                  A.ssid, A.ch, A.rsn, ap_clients(&A), uplink);
        sendf(fd, "uplink_choice\t%s\n", uplink_choice);
        if (link_up)
            sendf(fd, "signal\t%d\nchannel\t%d\nrate\t%d\nrate_mode\t%s\nbssid\t%02x:%02x:%02x:%02x:%02x:%02x\nsecure\t%d\n",
                  L.rssi, L.ch, L.data_rate, rate_override ? "manual" : "auto",
                  L.bssid[0], L.bssid[1], L.bssid[2], L.bssid[3], L.bssid[4], L.bssid[5], L.rsn);
        sendf(fd, "iface\t%s\nip\t%s\nmac\t%02x:%02x:%02x:%02x:%02x:%02x\nrx_frames\t%lu\ntx_frames\t%lu\nr17\t0x%02x\ntxpower\t%d\nerror\t%s\n"
              "opt_adaptive\t%d\nopt_shortpre\t%d\nopt_hwcrypt\t%d\nshortpre_active\t%d\nhwcrypt_active\t%d\ntx_retry_pct\t%d\nEND\n",
              N.name, ip, D.mac[0], D.mac[1], D.mac[2], D.mac[3], D.mac[4], D.mac[5],
              rx_frames, tx_frames, D.r17, D.txpower, last_error,
              opt_adaptive, opt_shortpre, opt_hwcrypt, link_up && D.short_pre, link_up && D.hwcrypt, tx_retry_pct);
        pthread_mutex_unlock(&mu);
    } else if (!strcmp(req, "SCAN")) {
        pthread_mutex_lock(&mu);
        int g = scan_gen;
        if (!want_up && !ap_mode) req_scan = 1;
        pthread_mutex_unlock(&mu);
        for (int i = 0; i < 100 && !want_up && !ap_mode; i++) {             /* scan takes ~1.5 s */
            pthread_mutex_lock(&mu); int done = scan_gen != g; pthread_mutex_unlock(&mu);
            if (done) break;
            usleep(50000);
        }
        pthread_mutex_lock(&mu);
        for (int i = 0; i < nnets; i++)
            sendf(fd, "net\t%d\t%d\t%d\t%s\n", nets[i].rssi, nets[i].ch, nets[i].rsn, nets[i].ssid);
        pthread_mutex_unlock(&mu);
        sendf(fd, "END\n");
    } else if (!strcmp(req, "CONNECT") && arg1 && *arg1 && strlen(arg1) <= 32) {
        const char *pass = arg2 ? arg2 : "";
        size_t pl = strlen(pass);
        if (pl && (pl < 8 || pl > 63)) { sendf(fd, "ERR\tpassphrase must be 8-63 characters\nEND\n"); goto out; }
        uint8_t pmk[32];
        if (pl) pbkdf2_sha1(pass, (const uint8_t *)arg1, strlen(arg1), 4096, pmk, 32);
        pthread_mutex_lock(&mu);
        snprintf(new_ssid, sizeof new_ssid, "%s", arg1);
        memcpy(new_pmk, pmk, 32); new_have_pmk = pl > 0; req_connect = 1;
        pthread_mutex_unlock(&mu);
        memset(pmk, 0, sizeof pmk);
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "DISCONNECT")) {
        pthread_mutex_lock(&mu); req_disconnect = 1; pthread_mutex_unlock(&mu);
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "RATE") && arg1) {
        int r = atoi(arg1);
        static const int ok[] = {0,2,4,11,22,12,18,24,36,48,72,96,108};
        int valid = 0; for (unsigned i = 0; i < sizeof ok / sizeof *ok; i++) valid |= ok[i] == r;
        if (!valid) { sendf(fd, "ERR\tunknown rate\nEND\n"); goto out; }
        pthread_mutex_lock(&mu); rate_override = r; pthread_mutex_unlock(&mu);
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "TXPOWER") && arg1) {
        int p = atoi(arg1); if (p > 31 || p < -1) p = -1;
        pthread_mutex_lock(&mu); txpower_req = p; pthread_mutex_unlock(&mu);
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "R17") && arg1) {        /* receive gain: 0 = automatic */
        D.r17_fixed = (int)strtol(arg1, NULL, 0) & 0x7f;
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "OPT") && arg1 && arg2) {
        int v = atoi(arg2) != 0, *o = !strcmp(arg1, "adaptive") ? &opt_adaptive : !strcmp(arg1, "shortpre") ? &opt_shortpre :
                                      !strcmp(arg1, "hwcrypt") ? &opt_hwcrypt : NULL;
        if (!o) { sendf(fd, "ERR\tunknown option\nEND\n"); goto out; }
        pthread_mutex_lock(&mu);
        if (*o != v) { *o = v; if (o != &opt_adaptive) req_reconnect = 1; }
        pthread_mutex_unlock(&mu);
        save_options();
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "AP_START") && arg1 && *arg1 && strlen(arg1) <= 32) {
        char *pass = arg2 ? arg2 : (char *)"", *chs = strchr(pass, '\t');
        if (chs) *chs++ = 0;
        int ch = chs ? atoi(chs) : 6;
        size_t pl = strlen(pass);
        if (pl && (pl < 8 || pl > 63)) { sendf(fd, "ERR\tpassword must be 8-63 characters\nEND\n"); goto out; }
        if (ch < 1 || ch > 13) { sendf(fd, "ERR\tchannel must be 1-13\nEND\n"); goto out; }
        uint8_t pmk[32];
        if (pl) pbkdf2_sha1(pass, (const uint8_t *)arg1, strlen(arg1), 4096, pmk, 32);
        pthread_mutex_lock(&mu);
        snprintf(ap_ssid, sizeof ap_ssid, "%s", arg1); ap_ch = ch; ap_rsn = pl > 0;
        memcpy(ap_pmk, pmk, 32); req_ap_start = 1;
        pthread_mutex_unlock(&mu);
        memset(pmk, 0, sizeof pmk);
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "AP_STOP")) {
        pthread_mutex_lock(&mu); req_ap_stop = 1; pthread_mutex_unlock(&mu);
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "CLIENTS")) {
        pthread_mutex_lock(&mu);
        if (ap_mode)
            for (int i = 0; i < AP_MAX_STA; i++) if (A.sta[i].state >= 2) {
                char ip[20], name[40], kind[16]; dhcpd_ip_of(&DH, A.sta[i].mac, ip, sizeof ip);
                dhcpd_name_of(&DH, A.sta[i].mac, name, sizeof name, kind, sizeof kind);
                const uint8_t *m = A.sta[i].mac;
                ap_policy *pp = ap_policy_of(&A, m);
                sendf(fd, "client\t" MACF "\t%d\t%s\t%d\t%d\t%s\t%s\n", MACA(m),
                      A.sta[i].rssi, ip, A.sta[i].state == 3, pp ? pp->limit_kbps : 0, name, kind);
            }
        for (int i = 0; i < AP_MAX_POLICY; i++) if (A.pol[i].used && A.pol[i].blocked) {
            const uint8_t *m = A.pol[i].mac;
            sendf(fd, "blocked\t" MACF "\t%d\n", MACA(m), A.pol[i].limit_kbps);
        }
        pthread_mutex_unlock(&mu);
        sendf(fd, "END\n");
    } else if ((!strcmp(req, "KICK") || !strcmp(req, "BLOCK") || !strcmp(req, "LIMIT")) && arg1) {
        uint8_t m[6];
        if (parse_mac(arg1, m)) { sendf(fd, "ERR\tbad MAC address\nEND\n"); goto out; }
        if (!strcmp(req, "KICK")) ap_kick(&A, m);
        else if (!strcmp(req, "BLOCK")) { ap_block(&A, m, !arg2 || atoi(arg2) != 0); save_devices(); }
        else { int k = arg2 ? atoi(arg2) : 0; if (k < 0) k = 0; ap_limit(&A, m, k); save_devices(); }
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "IFACES")) {
        struct ifaddrs *ia, *p;
        if (!getifaddrs(&ia)) {
            for (p = ia; p; p = p->ifa_next) {
                if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || !(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) continue;
                if (!strcmp(p->ifa_name, N.name) || !strcmp(p->ifa_name, N.peer) || !strncmp(p->ifa_name, "bridge", 6)) continue;
                char ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, ip, sizeof ip);
                sendf(fd, "iface\t%s\t%s\n", p->ifa_name, ip);
            }
            freeifaddrs(ia);
        }
        sendf(fd, "END\n");
    } else if (!strcmp(req, "AP_UPLINK")) {
        const char *u = arg1 ? arg1 : "";
        if (strlen(u) >= sizeof uplink_choice || strspn(u, "abcdefghijklmnopqrstuvwxyz0123456789") != strlen(u)) {
            sendf(fd, "ERR\tbad interface name\nEND\n"); goto out;
        }
        pthread_mutex_lock(&mu); snprintf(uplink_choice, sizeof uplink_choice, "%s", u); pthread_mutex_unlock(&mu);
        save_options();
        last_uplink_check = 0;                          /* apply on the next loop */
        sendf(fd, "OK\nEND\n");
    } else if (!strcmp(req, "QUIT")) {
        sendf(fd, "OK\nEND\n"); running = 0;
    } else sendf(fd, "ERR\tunknown request\nEND\n");
out:
    memset(req, 0, sizeof req);
}

static void *control(void *arg) {
    int s = *(int *)arg;
    while (running) {
        int c = accept(s, NULL, NULL);
        if (c < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; break; }
        struct timeval tv = {5, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        uid_t uid;
        handle_client(c, peer_uid(c, &uid) == 0 && is_admin(uid));
        close(c);
    }
    return NULL;
}

/* A Unix socket, so we know which user is asking (TCP can't tell). Anyone may connect;
 * what they may do depends on who they are. */
static int control_listen(void) {
    struct sockaddr_un a; memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX; snprintf(a.sun_path, sizeof a.sun_path, "%s", CTL_SOCK);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;
    if (connect(s, (struct sockaddr *)&a, sizeof a) == 0) { close(s); return -1; }   /* another rt2570d answers */
    close(s);
    unlink(CTL_SOCK);
    s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;
    if (bind(s, (struct sockaddr *)&a, sizeof a) || chmod(CTL_SOCK, 0666) || listen(s, 8)) { close(s); return -1; }
    struct timeval tv = {0, 250000};            /* accept() wakes up to see shutdown */
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return s;
}

/* ---------- main loop ---------- */
static void go_down(int say_goodbye) {
    if (link_up && say_goodbye) wlan_leave(&L);
    link_up = 0; rt_set_led(&D, 0);
}

static void apply_controls(void) {
    pthread_mutex_lock(&mu);
    int ro = rate_override, tp = txpower_req;
    pthread_mutex_unlock(&mu);
    if (link_up) rt_tune_rx(&D, L.rssi);
    if (tp != D.txpower && link_up) {
        D.txpower = tp; rt_set_channel(&D, L.ch);
        if (tp >= 0) printf("TX power %d\n", tp); else printf("TX power: EEPROM value\n");
    }
    /* Data rate: picked from signal strength (the RT2570 reports no per-frame TX
     * status, so there is no retry feedback to adapt on). */
    unsigned c[4] = {0, 0, 0, 0};
    if (link_up) rt_tx_stats(&D, c);                 /* read every second: the chip clears on read */
    unsigned total = c[0] + c[1] + c[2] + c[3];
    tx_retry_pct = total ? (int)((c[1] + c[2] + c[3]) * 100 / total) : -1;
    int want;
    if (ro) want = ro;
    else if (fixed_rate) want = L.data_rate;
    else if (opt_adaptive && link_up) want = drs_step(L.data_rate, c);
    else want = L.rssi >= -65 ? RATE_54M : L.rssi >= -70 ? RATE_36M : L.rssi >= -75 ? RATE_24M :
                L.rssi >= -80 ? RATE_11M : L.rssi >= -85 ? RATE_5M5 : RATE_1M;
    if (want != L.data_rate) {
        L.data_rate = want;
        if (link_up) printf("Data rate %g Mb/s (%s, signal %d dBm, %d%% retried)\n", want / 2.0,
                            ro ? "manual" : opt_adaptive ? "adaptive" : "auto", L.rssi, tx_retry_pct);
    }
}

int main(int argc, char **argv) {
    if (geteuid() != 0) { fprintf(stderr, "rt2570d needs root (it creates a network interface): run with sudo\n"); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    umask(077);                                   /* everything we create is private */
    struct rlimit nocore = {0, 0};
    setrlimit(RLIMIT_CORE, &nocore);              /* keys must not end up in a core dump */
    struct stat lst;                              /* a log file left world-readable by older versions */
    if (fstat(1, &lst) == 0 && S_ISREG(lst.st_mode)) fchmod(1, 0600);
    memset(&L, 0, sizeof L);
    L.verbose = 1;
    L.data_rate = RATE_11M;
    if (getenv("RT2570_RATE")) { L.data_rate = atoi(getenv("RT2570_RATE")); fixed_rate = 1; }

    load_options();
    if (argc >= 2) {
        snprintf(L.ssid, sizeof L.ssid, "%s", argv[1]);
        char pass[128];
        if (read_passphrase("WPA2 passphrase (empty for an open network): ", pass, sizeof pass) == 0 && pass[0]) {
            size_t pl = strlen(pass);
            if (pl < 8 || pl > 63) { fprintf(stderr, "passphrase must be 8-63 characters\n"); return 2; }
            pbkdf2_sha1(pass, (const uint8_t *)L.ssid, strlen(L.ssid), 4096, L.pmk, 32);
            L.have_pmk = 1;
        }
        memset(pass, 0, sizeof pass);
        want_up = 1;
    } else if (load_ap() == 0) {
        printf("Starting saved access point \"%s\"\n", ap_ssid);
        req_ap_start = 1;
    } else if (load_network() == 0) {
        printf("Reconnecting to saved network \"%s\"\n", L.ssid);
        want_up = 1;
    } else printf("No network configured: waiting for the menu bar app (%s)\n", CTL_SOCK);

    signal(SIGPIPE, SIG_IGN); signal(SIGHUP, SIG_IGN);
    int ls = control_listen();
    if (ls < 0) { fprintf(stderr, "%s busy: is another rt2570d running?\n", CTL_SOCK); return 1; }

    char kif[32];
    if (!getenv("RT2570_USERSPACE") && kernel_iface(kif, sizeof kif) == 0) {
        /* Linux already drives the adapter: be a front end for it instead of taking it over */
        signal(SIGINT, on_signal); signal(SIGTERM, on_signal);
        kernel_mode_run(ls, kif, &running);
        close(ls); unlink(CTL_SOCK);
        return 0;
    }

    int r = rt_open(&D);
    if (r) { fprintf(stderr, "adapter not found or busy (%d)\n", r); return 1; }
    L.d = &D;
    if (rt_radio_on(&D)) { rt_close(&D); return 1; }
    if (!getenv("RT2570_SYNC") && rt_async_start(&D)) fprintf(stderr, "async USB unavailable, using synchronous I/O\n");

    signal(SIGINT, on_signal); signal(SIGTERM, on_signal);
    if (netif_open(&N, D.mac)) { fprintf(stderr, "could not create the network interface\n"); rt_radio_off(&D); rt_close(&D); return 1; }
    printf("Interface %s created (MAC %02x:%02x:%02x:%02x:%02x:%02x)\n", N.name,
           D.mac[0], D.mac[1], D.mac[2], D.mac[3], D.mac[4], D.mac[5]);

    pthread_t th, ct;
    pthread_create(&th, NULL, host_to_air, NULL);
    pthread_create(&ct, NULL, control, &ls);
    if (!req_ap_start) req_scan = 1;              /* scan once at start, even before rejoining: fills the list */
    A.d = &D; A.verbose = 1;
    load_devices();
    memcpy(DH.server_mac, D.mac, 6);

    int dhcp_started = 0, fails = 0; long last_stat = wlan_now_ms(), last_ctl = 0, retry_at = 0;
    uint8_t eth[2048];
    while (running) {
        pthread_mutex_lock(&mu);
        int rc = req_connect, rd = req_disconnect, rs = req_scan, rr = req_reconnect;
        int as = req_ap_start, ax = req_ap_stop;
        req_connect = req_disconnect = req_scan = req_reconnect = req_ap_start = req_ap_stop = 0;
        if (as) {
            snprintf(A.ssid, sizeof A.ssid, "%s", ap_ssid); A.ch = ap_ch; A.rsn = ap_rsn;
            memcpy(A.pmk, ap_pmk, 32);
        }
        L.opt_shortpre = opt_shortpre; L.opt_hwcrypt = opt_hwcrypt;
        if (rc) {
            snprintf(L.ssid, sizeof L.ssid, "%s", new_ssid);
            memcpy(L.pmk, new_pmk, 32); L.have_pmk = new_have_pmk; memset(new_pmk, 0, 32);
        }
        pthread_mutex_unlock(&mu);

        if (ap_mode && (ax || as || rc)) {             /* leave AP mode */
            ap_mode = 0; ap_stop(&A); netif_share_stop(&N); rt_set_led(&D, 0);
            dhcp_started = 0; uplink[0] = 0;
            if (ax) { unlink(SAVED_AP); set_state("idle"); req_scan = 1; printf("Access point stopped\n"); }
        }
        if (as) {                                      /* enter AP mode */
            if (link_up) { printf("Disconnected from \"%s\"\n", L.ssid); go_down(1); }
            want_up = 0; set_error("");
            ap_start(&A);
            dhcpd_load_dns(&DH);
            if (netif_share_start(&N)) set_error("could not set up internet sharing");
            uplink[0] = 0; last_uplink_check = 0;      /* the periodic check below picks and applies the source */
            ap_mode = 1; save_ap(); set_state("ap"); rt_set_led(&D, 1);
            continue;
        }
        if (ap_mode) {
            int len;
            r = ap_poll(&A, eth, &len, 200);
            if (r == 1) {
                uint8_t reply[600]; int rl = dhcpd_handle(&DH, eth, len, reply);
                if (rl > 0) ap_send_eth(&A, reply, rl);
                else { netif_write(&N, eth, len); rx_frames++; }
            } else if (r == -1) { fprintf(stderr, "USB error: adapter unplugged?\n"); set_error("adapter unplugged"); break; }
            if (!last_uplink_check || wlan_now_ms() - last_uplink_check > 5000) {   /* follow the chosen / host's internet connection */
                pthread_mutex_lock(&mu); A.rate_override = rate_override; pthread_mutex_unlock(&mu);
                char u[32]; pick_uplink(u, sizeof u);
                if (strcmp(u, uplink) || !last_uplink_check) {
                    printf("Sharing %s with access point clients\n", u[0] ? u : "nothing (no internet connection)");
                    snprintf(uplink, sizeof uplink, "%s", u); netif_share_uplink(&N, uplink);
                    dhcpd_load_dns(&DH);
                }
                last_uplink_check = wlan_now_ms();
            }
            if (wlan_now_ms() - last_stat > 30000) {
                printf("[ap] %d clients, %lu frames in, %lu out; lost: %lu dup, %lu mic, %lu replay, %lu over speed limits\n",
                       ap_clients(&A), rx_frames, tx_frames, A.rx_dup, A.rx_mic, A.rx_replay, A.rate_drops);
                last_stat = wlan_now_ms();
            }
            continue;
        }
        if (rd || rc) {
            if (link_up) printf("Disconnected from \"%s\"\n", L.ssid);
            go_down(1);
            want_up = rc; fails = 0; retry_at = 0; set_error("");
            if (rd) { unlink(SAVED_NET); set_state("idle"); }
            if (rc) unlink(SAVED_AP);
        }
        if (rr && link_up && !rd && !rc) { printf("Reconnecting to apply settings\n"); go_down(1); }
        if (rs && !link_up) {
            set_state("scanning");
            wlan_bss tmp[64]; int n = wlan_scan(&D, tmp, 64, 120);
            pthread_mutex_lock(&mu);
            if (n >= 0) { memcpy(nets, tmp, sizeof(wlan_bss) * n); nnets = n; }
            scan_gen++;
            pthread_mutex_unlock(&mu);
            set_state("idle");
            if (n < 0) { fprintf(stderr, "USB error: adapter unplugged?\n"); break; }
            continue;
        }
        if (!want_up) { usleep(100000); continue; }

        if (!link_up) {
            if (wlan_now_ms() < retry_at) { usleep(100000); continue; }
            set_state("connecting");
            printf("Connecting to \"%s\"...\n", L.ssid);
            if (wlan_join(&L)) {
                fails++;
                set_error(L.rsn && !L.have_pmk ? "network needs a passphrase" :
                          fails >= 3 && L.keys == 0 && L.rsn ? "could not connect: check the passphrase" :
                          "could not connect");
                retry_at = wlan_now_ms() + (fails < 5 ? 2000 : 10000);
                continue;
            }
            link_up = 1; fails = 0; set_error(""); set_state("connected");
            drs_reset();
            { unsigned c[4]; rt_tx_stats(&D, c); }       /* clear counts from the join */
            printf("Link up (signal %d dBm).\n", L.rssi);
            save_network();
            rt_set_led(&D, 1);
            if (!dhcp_started) { netif_dhcp(&N); dhcp_started = 1; }
        }
        int len;
        r = wlan_poll(&L, eth, &len, 200);
        if (r == 1) { netif_write(&N, eth, len); rx_frames++; }
        else if (r == -2) { go_down(0); set_state("connecting"); }
        else if (r == -1) { fprintf(stderr, "USB error: adapter unplugged?\n"); set_error("adapter unplugged"); break; }

        if (wlan_now_ms() - last_ctl > 1000) { last_ctl = wlan_now_ms(); apply_controls(); }
        if (link_up && wlan_now_ms() - last_stat > 10000) {
            char retry_str[16];
            if (tx_retry_pct < 0) snprintf(retry_str, sizeof retry_str, "n/a");
            else snprintf(retry_str, sizeof retry_str, "%d%%", tx_retry_pct);
            printf("[stats] signal %d dBm, rate %g Mb/s, TX retried %s, R17 0x%02x, %lu frames in, %lu frames out; lost: %lu ring, %lu crc, %lu dup, %lu mic, %lu replay\n", L.rssi, L.data_rate / 2.0, retry_str, D.r17, rx_frames, tx_frames,
                   rt_rx_dropped(&D), L.rx_crc, L.rx_dup, L.rx_mic, L.rx_replay);
            last_stat = wlan_now_ms();
        }
    }
    printf("\nShutting down...\n");
    running = 0;
    pthread_join(th, NULL);       /* reader wakes within 250 ms */
    pthread_join(ct, NULL);       /* accept wakes within 250 ms */
    close(ls); unlink(CTL_SOCK);
    if (ap_mode) { ap_stop(&A); netif_share_stop(&N); ap_mode = 0; }
    go_down(1);
    netif_close(&N);
    rt_radio_off(&D);
    rt_close(&D);
    memset(L.pmk, 0, sizeof L.pmk); memset(ap_pmk, 0, sizeof ap_pmk); memset(A.pmk, 0, sizeof A.pmk);
    return 0;
}
