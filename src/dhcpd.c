#include <strings.h>
#include "dhcpd.h"
#include "wlan.h"
#include <stdio.h>
#include <string.h>

static const uint8_t NET[3] = {192, 168, 230};
#define LEASE_S 3600

static uint16_t csum(const uint8_t *p, int n, uint32_t sum) {
    for (int i = 0; i + 1 < n; i += 2) sum += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (n & 1) sum += (uint32_t)p[n - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

void dhcpd_load_dns(dhcpd *s) {
    s->ndns = 0;
    FILE *f = fopen("/etc/resolv.conf", "r"); char line[256];
    if (f) {
        while (s->ndns < 2 && fgets(line, sizeof line, f)) {
            unsigned a, b, c, d;
            if (sscanf(line, "nameserver %u.%u.%u.%u", &a, &b, &c, &d) == 4 && a < 256 && b < 256 && c < 256 && d < 256 && a != 127) {
                if (a == NET[0] && b == NET[1] && c == NET[2]) continue;
                s->dns[s->ndns][0] = (uint8_t)a; s->dns[s->ndns][1] = (uint8_t)b;
                s->dns[s->ndns][2] = (uint8_t)c; s->dns[s->ndns][3] = (uint8_t)d; s->ndns++;
            }
        }
        fclose(f);
    }
    if (!s->ndns) { memcpy(s->dns[0], "\x01\x01\x01\x01", 4); memcpy(s->dns[1], "\x08\x08\x08\x08", 4); s->ndns = 2; }
}

static dhcp_lease *lease_for(dhcpd *s, const uint8_t *mac, int create) {
    long now = wlan_now_ms() / 1000;
    dhcp_lease *free_l = NULL, *oldest = NULL;
    for (int i = 0; i < 50; i++) {
        dhcp_lease *l = &s->lease[i];
        if (l->ip4 && !memcmp(l->mac, mac, 6)) return l;
        if (!l->ip4 && !free_l) free_l = l;
        if (l->ip4 && l->expires < now && (!oldest || l->expires < oldest->expires)) oldest = l;
    }
    if (!create) return NULL;
    dhcp_lease *l = free_l ? free_l : oldest;
    if (!l) return NULL;
    memcpy(l->mac, mac, 6); l->ip4 = (uint8_t)(10 + (l - s->lease)); l->name[0] = l->kind[0] = 0;
    return l;
}

void dhcpd_ip_of(dhcpd *s, const uint8_t mac[6], char *out, int n) {
    dhcp_lease *l = lease_for(s, mac, 0);
    if (l) snprintf(out, n, "%u.%u.%u.%u", NET[0], NET[1], NET[2], l->ip4); else if (n) out[0] = 0;
}

static int has(const uint8_t *p, int n, const char *s) {
    int m = (int)strlen(s);
    for (int i = 0; i + m <= n; i++) if (!strncasecmp((const char *)p + i, s, m)) return 1;
    return 0;
}
/* A rough guess at the device from what DHCP clients send: their vendor class (option 60),
 * their host name, and Apple's distinctive parameter request list (1,121,3,6,15,108,114,119,252...). */
static void guess_kind(dhcp_lease *l, const uint8_t *vendor, int vn, const uint8_t *prl, int pn) {
    const uint8_t *nm = (const uint8_t *)l->name; int nn = (int)strlen(l->name);
    const char *k = "";
    if (has(nm, nn, "iphone")) k = "iPhone";
    else if (has(nm, nn, "ipad")) k = "iPad";
    else if (has(nm, nn, "macbook") || has(nm, nn, "imac") || has(nm, nn, "mac-mini") || has(nm, nn, "mac mini")) k = "Mac";
    else if (vn && has(vendor, vn, "android")) k = "Android";
    else if (has(nm, nn, "android") || has(nm, nn, "galaxy") || has(nm, nn, "pixel")) k = "Android";
    else if (vn && has(vendor, vn, "MSFT")) k = "Windows";
    else if (vn && (has(vendor, vn, "dhcpcd") || has(vendor, vn, "udhcp"))) k = "Linux";
    else if (!vn && pn >= 4 && prl[0] == 1 && prl[1] == 121 && prl[2] == 3 && prl[3] == 6) k = "Apple";
    if (*k || !*l->kind) snprintf(l->kind, sizeof l->kind, "%s", k);
}

int dhcpd_handle(dhcpd *s, const uint8_t *eth, int len, uint8_t *out) {
    /* Ethernet + IPv4 + UDP 68 -> 67 */
    if (len < 14 + 20 + 8 + 240 || eth[12] != 0x08 || eth[13] != 0x00) return 0;
    const uint8_t *ip = eth + 14; int ihl = (ip[0] & 0x0f) * 4;
    if ((ip[0] >> 4) != 4 || ip[9] != 17 || len < 14 + ihl + 8 + 240) return 0;
    const uint8_t *udp = ip + ihl;
    if ((udp[0] << 8 | udp[1]) != 68 || (udp[2] << 8 | udp[3]) != 67) return 0;
    const uint8_t *b = udp + 8; int blen = len - 14 - ihl - 8;
    if (b[0] != 1 || b[1] != 1 || b[2] != 6 || memcmp(b + 236, "\x63\x82\x53\x63", 4)) return 0;
    const uint8_t *chaddr = b + 28;

    int type = 0; const uint8_t *req_ip = NULL, *server_id = NULL, *host = NULL, *vendor = NULL, *prl = NULL;
    int host_n = 0, vendor_n = 0, prl_n = 0;
    for (int i = 240; i < blen; ) {
        uint8_t o = b[i];
        if (o == 255) break;
        if (o == 0) { i++; continue; }
        if (i + 2 > blen || i + 2 + b[i + 1] > blen) break;
        if (o == 53 && b[i + 1] == 1) type = b[i + 2];
        if (o == 50 && b[i + 1] == 4) req_ip = b + i + 2;
        if (o == 54 && b[i + 1] == 4) server_id = b + i + 2;
        if (o == 12) { host = b + i + 2; host_n = b[i + 1]; }
        if (o == 60) { vendor = b + i + 2; vendor_n = b[i + 1]; }
        if (o == 55) { prl = b + i + 2; prl_n = b[i + 1]; }
        i += 2 + b[i + 1];
    }
    const uint8_t me[4] = {NET[0], NET[1], NET[2], 1};
    if (type == 3 && server_id && memcmp(server_id, me, 4)) return 0;   /* chose another server */
    if (type == 7) {                                                    /* release */
        dhcp_lease *l = lease_for(s, chaddr, 0); if (l) l->expires = 0;
        return 0;
    }
    if (type != 1 && type != 3) return 0;
    dhcp_lease *l = lease_for(s, chaddr, 1);
    if (!l) return 0;
    if (host_n) {                                       /* printable ASCII only: it goes in menus */
        int k = 0;
        for (int j = 0; j < host_n && k < (int)sizeof l->name - 1; j++)
            if (host[j] >= 0x20 && host[j] < 0x7f) l->name[k++] = (char)host[j];
        l->name[k] = 0;
    }
    guess_kind(l, vendor, vendor_n, prl, prl_n);
    const uint8_t yi[4] = {NET[0], NET[1], NET[2], l->ip4};
    const uint8_t *ciaddr = b + 12;
    int nak = type == 3 && ((req_ip && memcmp(req_ip, yi, 4)) || (!req_ip && memcmp(ciaddr, "\0\0\0\0", 4) && memcmp(ciaddr, yi, 4)));
    if (!nak && type == 3) l->expires = wlan_now_ms() / 1000 + LEASE_S;
    else if (type == 1) l->expires = wlan_now_ms() / 1000 + 60;         /* held for the request */

    /* reply */
    uint8_t *o = out;
    memset(o, 0, 14 + 20 + 8 + 300);
    uint8_t *r = o + 14 + 20 + 8; int n = 0;
    r[0] = 2; r[1] = 1; r[2] = 6; memcpy(r + 4, b + 4, 4);              /* xid */
    memcpy(r + 10, b + 10, 2);                                          /* flags */
    if (!nak) memcpy(r + 16, yi, 4);
    memcpy(r + 20, me, 4);
    memcpy(r + 28, chaddr, 16);
    memcpy(r + 236, "\x63\x82\x53\x63", 4); n = 240;
    r[n++] = 53; r[n++] = 1; r[n++] = nak ? 6 : type == 1 ? 2 : 5;
    r[n++] = 54; r[n++] = 4; memcpy(r + n, me, 4); n += 4;
    if (!nak) {
        uint32_t t = LEASE_S;
        r[n++] = 51; r[n++] = 4; for (int i = 0; i < 4; i++) r[n++] = (uint8_t)(t >> (24 - 8 * i));
        r[n++] = 1; r[n++] = 4; r[n++] = 255; r[n++] = 255; r[n++] = 255; r[n++] = 0;
        r[n++] = 3; r[n++] = 4; memcpy(r + n, me, 4); n += 4;
        r[n++] = 6; r[n++] = (uint8_t)(4 * s->ndns);
        for (int i = 0; i < s->ndns; i++) { memcpy(r + n, s->dns[i], 4); n += 4; }
    }
    r[n++] = 255;
    if (n < 300) n = 300;

    uint8_t *u = o + 14 + 20;
    int bcast = nak || (b[10] & 0x80);
    u[0] = 0; u[1] = 67; u[2] = 0; u[3] = 68;
    u[4] = (uint8_t)((8 + n) >> 8); u[5] = (uint8_t)(8 + n);
    uint8_t *h = o + 14;
    h[0] = 0x45; h[2] = (uint8_t)((20 + 8 + n) >> 8); h[3] = (uint8_t)(20 + 8 + n);
    h[8] = 64; h[9] = 17;
    memcpy(h + 12, me, 4);
    if (bcast) memset(h + 16, 255, 4); else memcpy(h + 16, yi, 4);
    uint16_t c = csum(h, 20, 0); h[10] = c >> 8; h[11] = (uint8_t)c;
    /* UDP checksum over the pseudo header */
    uint8_t ph[12]; memcpy(ph, h + 12, 8); ph[8] = 0; ph[9] = 17; ph[10] = u[4]; ph[11] = u[5];
    uint32_t sum = 0; for (int i = 0; i < 12; i += 2) sum += (uint32_t)(ph[i] << 8 | ph[i + 1]);
    c = csum(u, 8 + n, sum); if (!c) c = 0xffff; u[6] = c >> 8; u[7] = (uint8_t)c;

    if (bcast) memset(o, 255, 6); else memcpy(o, chaddr, 6);
    memcpy(o + 6, s->server_mac, 6); o[12] = 0x08; o[13] = 0x00;
    return 14 + 20 + 8 + n;
}

void dhcpd_name_of(dhcpd *s, const uint8_t mac[6], char *name, int nn, char *kind, int kn) {
    dhcp_lease *l = lease_for(s, mac, 0);
    snprintf(name, nn, "%s", l ? l->name : "");
    snprintf(kind, kn, "%s", l ? l->kind : "");
}
