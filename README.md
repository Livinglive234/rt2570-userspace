# rt2570-userspace

A userspace driver for the **Ralink RT2570** USB 802.11b/g chip, written in portable C on
top of libusb. It was developed for the **Linksys WUSB54G v4** (`13b1:000d`, RF2525E radio),
and aims at macOS, Linux and Windows (down to Windows 2000).

No kernel extension is needed. The driver talks to the chip over USB, runs the 802.11
station logic and WPA2-PSK itself, and hands Ethernet frames to the OS through a virtual
interface.

## Status

**macOS works. Linux and Windows are incomplete.**

| Platform | State |
|---|---|
| macOS | Working: station mode, WPA2, speed options, access point with sharing (access point not yet tested on hardware), menu bar app |
| Linux | **Incomplete.** Builds and runs (tested on Debian 13, arm64, in a VM). The kernel's `rt2500usb` driver normally loads for `13b1:000d`; then `rt2570d` leaves the adapter to it and is a front end to NetworkManager (status, scan, connect, disconnect: tested, including a failed join). With `RT2570_USERSPACE=1`, or without the kernel driver, it drives the chip itself through a TAP interface: scanning, joining a WPA2 network (DHCP, traffic) and access point beacons tested; access point clients not yet. Tray app (`rt2570-tray`): tested in XFCE, KDE Plasma (X11) and GNOME (Wayland). |
| Windows | **Incomplete.** Only the tray app (`windows/tray.c`, uncompiled). The driver itself isn't ported: it needs a libusb-win32 backend for Windows 2000, threading without condition variables, and TAP-Windows. |

| Feature | macOS | Linux | Windows |
|---|---|---|---|
| Chip/radio init, scanning | ✅ | ✅ | — |
| Open and WPA2-PSK (CCMP) association, group rekeys | ✅ | ✅ WPA2 join tested | — |
| OS network interface | ✅ `feth` pair + BPF | ✅ TAP | — |
| TX rates 1–54 Mb/s, adaptive rate, short preamble, hardware CCMP | ✅ | untested | — |
| Access point: WPA2, DHCP, NAT, device controls | ✅ a device joined and got internet | beacons only | — |
| Kernel-driver front end | n/a | ✅ | — |
| GUI | ✅ menu bar app | tray app, tested in XFCE, KDE, GNOME | tray app, uncompiled |

Measured on macOS: DHCP, DNS, ping and HTTP through the interface; downloads around
1.1 MB/s and uploads around 1.2 MB/s at 54 Mb/s close to the router.

Not done yet: everything marked incomplete above, WPA3/PMF, false-CCA-based receive-gain
tuning, a System Settings entry on macOS (needs a DriverKit network extension), running as
a system service.

## Build

Needs CMake and libusb-1.0 (`brew install libusb` / `apt install libusb-1.0-0-dev`).

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## Use

```sh
./build/rt2570-probe                 # chip, MAC, radio type
./build/rt2570-scan -a 200           # active scan, 200 ms per channel
sudo ./build/rt2570d "My Network"    # connect and create the network interface
```

`rt2570d` asks for the WPA2 passphrase (or reads `RT2570_PSK`), connects, creates the
interface (`feth100` on macOS, `rt2570wlan0` on Linux) with the adapter's MAC address, and
starts DHCP. It reconnects on its own after a deauth or beacon loss. Ctrl-C disconnects
cleanly and removes the interface.

On macOS the interface works for all traffic, but it is not the default route while your
built-in Wi-Fi is up, and it does not appear in System Settings. Bind programs to it, e.g.
`curl --interface feth100 …` or `ping -b feth100 …`.

## Menu bar / tray app

`cmake --build build` also builds `build/RT2570 Wi-Fi.app` on macOS: a menu bar app with
`rt2570d` inside. It starts the driver (asking for an administrator password), lists
networks, joins and disconnects, and shows signal, rate and IP. `windows/tray.c` is the
same for the Windows notification area (Windows 2000 and later; the Windows driver itself
is not written yet).

Speed Options (off by default, experimental):

- **Adjust Rate from Retries** picks the TX rate from the chip's retry counters, as
  Ralink's driver does, instead of from signal strength alone.
- **Short Preamble** for 2-11 Mb/s frames and ACKs, when the access point allows it.
- **Hardware Encryption** lets the chip do CCMP.

### Linux tray app

`rt2570-tray` (built when `libgtk-3-dev` and `libayatana-appindicator3-dev` are installed)
is the same menu for Linux desktops: networks and joining, Disconnect, Search Again, the
access point with its devices and internet source, Data Rate and Speed Options, and a
checkbox that starts the driver (through `pkexec`) or turns it off. It is an AppIndicator
(StatusNotifierItem), so it appears in KDE Plasma, XFCE, Cinnamon, MATE, LXQt and Budgie,
and in GNOME with the AppIndicator extension (enabled by default on Ubuntu and Fedora; on Debian
install `gnome-shell-extension-appindicator` and turn it on in Extensions).
**Open USB Wi-Fi…** (or a middle click on the icon) opens a window with the same
controls; unlike the panel's menu it stays open after Search Again and resizes as the list
changes. When the kernel driver runs the adapter, the menu says so, offers what works through
NetworkManager, and has **Use the USB Wi-Fi Driver** (and back again), remembered per user. Icons are SVG, so GTK's SVG loader (`librsvg2-common`) must be installed,
which every full desktop already has.

```sh
sudo cmake --install build      # rt2570d, rt2570-tray, icons, a .desktop entry
```

### Access point

**Create Access Point…** turns the adapter into a Wi-Fi network (WPA2 or open,
channel 1-13, up to 8 devices) that shares the Mac's other internet connection:

- Beacons, probe/auth/association and the WPA2 4-way handshake are done by `rt2570d`
  (`src/ap.c`), with CCMP in software. Dozing clients get their frames buffered and
  flagged in the beacon.
- A small DHCP server inside the driver (`src/dhcpd.c`) hands out 192.168.230.10-59,
  with the Mac (192.168.230.1) as gateway and the Mac's DNS servers.
- The Mac side: `feth100` gets 192.168.230.1, IP forwarding goes on, and pf NATs the
  clients out of whatever interface has the default route (re-checked every 5 seconds).
  Stopping the access point undoes all three. Linux uses `ip_forward` and iptables
  MASQUERADE.

Devices: each connected device in the menu has **Disconnect** (it may rejoin), **Block**
(disconnect and refuse it until unblocked under Blocked Devices) and a **Speed Limit**
(256 kb/s to 10 Mb/s each way, enforced in the driver by dropping frames over the
limit). Blocks and limits are saved by MAC address.

**Share Internet From** picks the source: Automatic follows the Mac's default route, or
choose an interface (Wi-Fi, Ethernet, a VPN tunnel...). A source that isn't the default
route gets the clients' traffic through pf `route-to` (Linux: a routing table for
192.168.230.0/24); if it goes away, sharing falls back to the default route.

The access point is remembered and comes back when the driver starts.

The app talks to `rt2570d` over a Unix socket, `/var/run/rt2570d.sock` (Linux:
`/run/rt2570d.sock`); you can too. As with the system's Wi-Fi, any logged-in user may
look, scan, join, disconnect and turn the adapter off; speed settings and everything about
the access point need an administrator (root, or a member of `admin` on macOS, `sudo` or
`wheel` on Linux), and the app greys those items out for other users.

```sh
printf 'RATE\t108\n' | nc -U /var/run/rt2570d.sock        # TX rate in 500 kb/s units; 0 = automatic
printf 'OPT\tadaptive\t1\n' | nc -U /var/run/rt2570d.sock  # see src/daemon.c for all requests
printf 'AP_START\tMyNet\tpassword\t6\n' | nc -U /var/run/rt2570d.sock
printf 'CLIENTS\n' | nc -U /var/run/rt2570d.sock
printf 'LIMIT\taa:bb:cc:dd:ee:ff\t1000\n' | nc -U /var/run/rt2570d.sock   # kb/s, 0 = none
printf 'AP_UPLINK\ten7\n' | nc -U /var/run/rt2570d.sock                  # empty = automatic
```

Other tools: `rt2570-join` (association/handshake/DHCP test), `tests/crypto_test.c`
(SHA-1, HMAC, PBKDF2, AES, key unwrap and CCM against published test vectors).

## Passwords and keys

- Passwords are never stored. `rt2570d` keeps the PMK derived from the password and network
  name (what wpa_supplicant and NetworkManager store too) in
  `/Library/Application Support/rt2570d` (Linux: `/var/lib/rt2570d`): a root-only directory,
  files created 0600 from the start and renamed into place. A saved file that isn't
  root-owned and private is refused.
- The driver runs with umask 077 and without core dumps, wipes keys when it exits, and its
  log is readable by root only. Passwords never appear in the log or on a command line
  (on Linux they go to NetworkManager over stdin). `RT2570_PSK` is removed from the
  environment once read.
- The control socket returns no passwords or keys. It knows which user is asking, so
  only administrators can change settings or run the access point (see above).

## Notes on the chip

Things that differ from Linux `rt2500usb` and matter:

- **Receive gain (BBP R17).** With the values Linux leaves in R17 (0x32–0x3d) this
  adapter sent no auto-ACKs at all: the AP retransmitted ~80% of frames (confirmed with an
  over-the-air capture; Linux shows the same retry rate). Ralink's own driver starts at
  0x48 and retunes R17 by signal strength; doing the same brings retries to ~0%.
- **SIFS (MAC_CSR11)** is written as 10 µs minus the 5 µs RX→TX switch time, as in
  Ralink's driver; Linux writes 10.
- **OFDM PLCP SERVICE** must be 0x04, as for CCK.

## Layout

```
src/rt2570.[ch]   hardware: USB, registers, BBP/RF, init, channels, TX/RX descriptors, async I/O
src/wlan.[ch]     802.11 station: scan, auth/assoc, WPA2 handshakes, CCMP data path
src/ap.[ch]       802.11 access point: beacons, clients, WPA2 authenticator, power save
src/dhcpd.[ch]    DHCP server for access point clients
src/crypto.[ch]   SHA-1, HMAC, PBKDF2, 802.11 PRF, AES-128, key wrap/unwrap, CCM
src/netif.[ch]    OS interface: macOS feth+BPF, Linux TAP; NAT for access point mode
linux/tray.c      Linux tray app (GTK 3 + Ayatana AppIndicator); linux/icons
src/kernel.[ch]   Linux: front end to NetworkManager when the kernel rt2500usb driver has the adapter
src/daemon.c      rt2570d
src/scan.c, src/join.c, src/main.c   test tools
vm/               scripts for capturing the Linux driver's USB traffic in a VM
```

## License

GPL-2.0. Register definitions and init sequences are ported from the Linux kernel's
`rt2x00/rt2500usb` driver; some values come from Ralink's GPL `rt2570` driver.
