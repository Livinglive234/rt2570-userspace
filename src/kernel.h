/* Linux kernel-driver front end (see kernel.c). */
#pragma once
#include <stddef.h>

/* Name of the network interface the kernel rt2500usb driver made for a WUSB54G v4;
 * 0 if found, -1 if the kernel driver isn't running it (or this isn't Linux). */
int  kernel_iface(char *out, size_t n);
/* Serve the control port through NetworkManager until QUIT or *running goes 0. */
void kernel_mode_run(int listen_fd, const char *ifname, volatile int *running);
