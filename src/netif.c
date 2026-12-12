#include "netif.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/bpf.h>

static int sh(const char *cmd) {
    int r = system(cmd);
    if (r) fprintf(stderr, "netif: command failed (%d): %s\n", r, cmd);
    return r;
}

int netif_open(netif *n, const uint8_t mac[6]) {
    char cmd[256];
    memset(n, 0, sizeof *n); n->fd = -1;
    snprintf(n->name, sizeof n->name, "feth100");
    snprintf(n->peer, sizeof n->peer, "feth101");
    snprintf(cmd, sizeof cmd, "ifconfig %s destroy 2>/dev/null; ifconfig %s destroy 2>/dev/null", n->name, n->peer);
    system(cmd);
    snprintf(cmd, sizeof cmd, "ifconfig %s create && ifconfig %s create && ifconfig %s peer %s",
             n->name, n->peer, n->name, n->peer);
    if (sh(cmd)) return -1;
    snprintf(cmd, sizeof cmd, "ifconfig %s lladdr %02x:%02x:%02x:%02x:%02x:%02x mtu 1500 up && ifconfig %s mtu 1500 up",
             n->name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], n->peer);
    if (sh(cmd)) return -1;

    for (int i = 0; i < 256 && n->fd < 0; i++) {
        char dev[32]; snprintf(dev, sizeof dev, "/dev/bpf%d", i);
        n->fd = open(dev, O_RDWR);
    }
    if (n->fd < 0) { perror("netif: open /dev/bpf*"); return -1; }
    u_int blen = 65536; ioctl(n->fd, BIOCSBLEN, &blen);
    struct ifreq ifr; memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, n->peer, sizeof ifr.ifr_name - 1);
    if (ioctl(n->fd, BIOCSETIF, &ifr) < 0) { perror("netif: BIOCSETIF"); return -1; }
    u_int one = 1, zero = 0;
    ioctl(n->fd, BIOCIMMEDIATE, &one);
    ioctl(n->fd, BIOCSHDRCMPLT, &one);           /* we supply the source MAC */
    ioctl(n->fd, BIOCSSEESENT, &zero);           /* don't read back our own injections */
    struct timeval tv = { 0, 250000 };           /* reads return every 250 ms so shutdown never hangs */
    ioctl(n->fd, BIOCSRTIMEOUT, &tv);
    ioctl(n->fd, BIOCGBLEN, &blen);
    n->rbuf_len = (int)blen; n->rbuf = malloc(blen);
    return n->rbuf ? 0 : -1;
}

int netif_read(netif *n, uint8_t *buf, int max) {
    for (;;) {
        if (n->rpos < n->rend) {
            struct bpf_hdr *h = (struct bpf_hdr *)(n->rbuf + n->rpos);
            const uint8_t *p = n->rbuf + n->rpos + h->bh_hdrlen;
            int len = (int)h->bh_caplen;
            n->rpos += BPF_WORDALIGN(h->bh_hdrlen + h->bh_caplen);
            if (len > max) continue;
            memcpy(buf, p, len);
            return len;
        }
        ssize_t r = read(n->fd, n->rbuf, n->rbuf_len);
        if (r < 0) return -1;
        if (r == 0) return 0;                    /* timeout: let the caller check for shutdown */
        n->rpos = 0; n->rend = (int)r;
    }
}

int netif_write(netif *n, const uint8_t *buf, int len) {
    return write(n->fd, buf, len) == len ? 0 : -1;
}

void netif_dhcp(netif *n) {
    char cmd[128]; snprintf(cmd, sizeof cmd, "ipconfig set %s DHCP", n->name);
    sh(cmd);
}

/* ---- access point: host side ----
 * feth100 gets 192.168.230.1/24 (no router, so it never becomes the default route),
 * IP forwarding goes on, and pf NATs 192.168.230.0/24 out of the default-route
 * interface, in a com.apple anchor that the stock pf.conf already evaluates. */
static char pf_token[32]; static int fwd_was = -1;

static void uplink_name(char *out, int n) {
    out[0] = 0;
    FILE *p = popen("route -n get default 2>/dev/null | awk '/interface:/{print $2}'", "r");
    if (p) { if (fgets(out, n, p)) out[strcspn(out, "\n")] = 0; pclose(p); }
}

int netif_share_start(netif *n, char *uplink, int ulen) {
    char cmd[256];
    snprintf(cmd, sizeof cmd, "ipconfig set %s MANUAL 192.168.230.1 255.255.255.0", n->name);
    if (sh(cmd)) return -1;
    sleep(1);                                          /* let configd drop the old DHCP default route */
    uplink_name(uplink, ulen);
    if (!strcmp(uplink, n->name)) uplink[0] = 0;
    FILE *p = popen("sysctl -n net.inet.ip.forwarding", "r");
    if (p) { char v[8] = ""; if (fgets(v, sizeof v, p) && fwd_was < 0) fwd_was = atoi(v); pclose(p); }
    sh("sysctl -qw net.inet.ip.forwarding=1 >/dev/null");
    return netif_share_uplink(n, uplink);
}

int netif_share_uplink(netif *n, const char *uplink) {
    char cmd[700], def[32], gw[64] = "";
    if (!uplink[0]) { system("pfctl -a com.apple/250.rt2570 -F all 2>/dev/null"); return 0; }
    uplink_name(def, sizeof def);
    /* Not the default route: send the clients' traffic to that interface with pf route-to,
     * via its router (none for point-to-point links such as VPN tunnels). */
    char route[160] = "";
    if (strcmp(def, uplink)) {
        snprintf(cmd, sizeof cmd, "ipconfig getoption %s router 2>/dev/null", uplink);
        FILE *p = popen(cmd, "r");
        if (p) { if (fgets(gw, sizeof gw, p)) gw[strcspn(gw, "\n")] = 0; pclose(p); }
        for (char *c = gw; *c; c++) if (!((*c >= '0' && *c <= '9') || *c == '.')) { gw[0] = 0; break; }
        if (gw[0]) snprintf(route, sizeof route, "pass in quick on %s route-to (%s %s) inet from 192.168.230.0/24 to !192.168.230.0/24\n", n->name, uplink, gw);
        else snprintf(route, sizeof route, "pass in quick on %s route-to %s inet from 192.168.230.0/24 to !192.168.230.0/24\n", n->name, uplink);
    }
    snprintf(cmd, sizeof cmd, "printf 'nat on %s inet from 192.168.230.0/24 to any -> (%s)\n%s' | "
             "pfctl -a com.apple/250.rt2570 -f - 2>/dev/null", uplink, uplink, route);
    if (sh(cmd)) return -1;
    if (!pf_token[0]) {                                /* enable pf with a reference we release later */
        FILE *p = popen("pfctl -E 2>&1 | awk '/Token/{print $NF}'", "r");
        if (p) { if (fgets(pf_token, sizeof pf_token, p)) pf_token[strcspn(pf_token, "\n")] = 0; pclose(p); }
    }
    return 0;
}

void netif_current_uplink(netif *n, char *out, int len) {
    uplink_name(out, len);
    if (!strcmp(out, n->name)) out[0] = 0;
}

void netif_share_stop(netif *n) {
    char cmd[160];
    system("pfctl -a com.apple/250.rt2570 -F all 2>/dev/null");
    if (pf_token[0]) { snprintf(cmd, sizeof cmd, "pfctl -X %s 2>/dev/null", pf_token); system(cmd); pf_token[0] = 0; }
    if (fwd_was == 0) system("sysctl -qw net.inet.ip.forwarding=0 >/dev/null");
    fwd_was = -1;
    snprintf(cmd, sizeof cmd, "ipconfig set %s NONE", n->name);
    system(cmd);
}

void netif_close(netif *n) {
    char cmd[128];
    if (n->fd >= 0) close(n->fd);
    free(n->rbuf);
    snprintf(cmd, sizeof cmd, "ifconfig %s destroy 2>/dev/null; ifconfig %s destroy 2>/dev/null", n->name, n->peer);
    system(cmd);
}

#elif defined(__linux__)
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <sys/select.h>
#include <net/if_arp.h>

int netif_open(netif *n, const uint8_t mac[6]) {
    memset(n, 0, sizeof *n);
    n->fd = open("/dev/net/tun", O_RDWR);
    if (n->fd < 0) { perror("netif: /dev/net/tun"); return -1; }
    struct ifreq ifr; memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    strncpy(ifr.ifr_name, "rt2570wlan0", IFNAMSIZ - 1);
    if (ioctl(n->fd, TUNSETIFF, &ifr) < 0) { perror("netif: TUNSETIFF"); return -1; }
    strncpy(n->name, ifr.ifr_name, sizeof n->name - 1);
    char cmd[160];
    snprintf(cmd, sizeof cmd, "ip link set %s address %02x:%02x:%02x:%02x:%02x:%02x mtu 1500 up",
             n->name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return system(cmd) ? -1 : 0;
}
int netif_read(netif *n, uint8_t *buf, int max) {
    fd_set rs; FD_ZERO(&rs); FD_SET(n->fd, &rs);
    struct timeval tv = { 0, 250000 };
    if (select(n->fd + 1, &rs, NULL, NULL, &tv) <= 0) return 0;
    return (int)read(n->fd, buf, max);
}
int netif_write(netif *n, const uint8_t *buf, int len) { return write(n->fd, buf, len) == len ? 0 : -1; }
void netif_dhcp(netif *n) {
    char cmd[128];
    snprintf(cmd, sizeof cmd, "(command -v dhclient >/dev/null && dhclient -nw %s) || "
             "(command -v dhcpcd >/dev/null && dhcpcd -b %s) || "
             "echo 'start a DHCP client on %s'", n->name, n->name, n->name);
    system(cmd);
}
static char lin_uplink[32];
void netif_current_uplink(netif *n, char *out, int len) {
    out[0] = 0;
    FILE *p = popen("ip route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i==\"dev\"){print $(i+1); exit}}'", "r");
    if (p) { if (fgets(out, len, p)) out[strcspn(out, "\n")] = 0; pclose(p); }
    if (!strcmp(out, n->name)) out[0] = 0;
}
int netif_share_uplink(netif *n, const char *uplink) {
    (void)n; char cmd[256];
    if (!uplink[0]) system("ip rule del from 192.168.230.0/24 table 230 2>/dev/null; ip route flush table 230 2>/dev/null");
    if (lin_uplink[0]) { snprintf(cmd, sizeof cmd, "iptables -t nat -D POSTROUTING -s 192.168.230.0/24 -o %s -j MASQUERADE 2>/dev/null", lin_uplink); system(cmd); }
    snprintf(lin_uplink, sizeof lin_uplink, "%s", uplink);
    if (!uplink[0]) return 0;
    snprintf(cmd, sizeof cmd, "iptables -t nat -A POSTROUTING -s 192.168.230.0/24 -o %s -j MASQUERADE", uplink);
    if (system(cmd)) return -1;
    /* clients' traffic leaves through this interface even if it isn't the default route */
    system("ip rule del from 192.168.230.0/24 table 230 2>/dev/null; ip route flush table 230 2>/dev/null");
    snprintf(cmd, sizeof cmd, "gw=$(ip route show default dev %s | awk '{print $3; exit}'); "
             "ip route add default ${gw:+via $gw} dev %s table 230 && ip route add 192.168.230.0/24 dev %s table 230 && "
             "ip rule add from 192.168.230.0/24 table 230", uplink, uplink, n->name);
    system(cmd);
    return 0;
}
int netif_share_start(netif *n, char *uplink, int ulen) {
    char cmd[200];
    snprintf(cmd, sizeof cmd, "ip addr flush dev %s && ip addr add 192.168.230.1/24 dev %s", n->name, n->name);
    if (system(cmd)) return -1;
    system("sysctl -qw net.ipv4.ip_forward=1");
    netif_current_uplink(n, uplink, ulen);
    return netif_share_uplink(n, uplink);
}
void netif_share_stop(netif *n) {
    char cmd[128];
    netif_share_uplink(n, "");
    snprintf(cmd, sizeof cmd, "ip addr flush dev %s", n->name); system(cmd);
}
void netif_close(netif *n) { if (n->fd >= 0) close(n->fd); }

#else
int netif_open(netif *n, const uint8_t mac[6]) { (void)n; (void)mac;
    fprintf(stderr, "netif: no backend for this OS yet\n"); return -1; }
int netif_read(netif *n, uint8_t *buf, int max) { (void)n; (void)buf; (void)max; return -1; }
int netif_write(netif *n, const uint8_t *buf, int len) { (void)n; (void)buf; (void)len; return -1; }
void netif_dhcp(netif *n) { (void)n; }
void netif_close(netif *n) { (void)n; }
int netif_share_start(netif *n, char *u, int l) { (void)n; (void)l; u[0] = 0; return -1; }
int netif_share_uplink(netif *n, const char *u) { (void)n; (void)u; return -1; }
void netif_current_uplink(netif *n, char *u, int l) { (void)n; (void)l; u[0] = 0; }
void netif_share_stop(netif *n) { (void)n; }
#endif
