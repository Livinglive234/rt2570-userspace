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
void netif_close(netif *n) { if (n->fd >= 0) close(n->fd); }

#else
int netif_open(netif *n, const uint8_t mac[6]) { (void)n; (void)mac;
    fprintf(stderr, "netif: no backend for this OS yet\n"); return -1; }
int netif_read(netif *n, uint8_t *buf, int max) { (void)n; (void)buf; (void)max; return -1; }
int netif_write(netif *n, const uint8_t *buf, int len) { (void)n; (void)buf; (void)len; return -1; }
void netif_dhcp(netif *n) { (void)n; }
void netif_close(netif *n) { (void)n; }
#endif
