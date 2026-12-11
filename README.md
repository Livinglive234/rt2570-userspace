# rt2570-userspace

A userspace driver for the **Ralink RT2570** USB 802.11b/g chip, written in portable C on
top of libusb. It was developed for the **Linksys WUSB54G v4** (`13b1:000d`, RF2525E radio),
and aims at macOS, Linux and Windows (down to Windows 2000).

No kernel extension is needed. The driver talks to the chip over USB, runs the 802.11
station logic and WPA2-PSK itself, and hands Ethernet frames to the OS through a virtual
interface.

## Status

| Feature | macOS | Linux | Windows |
|---|---|---|---|
| Chip/radio init, scanning (passive + active) | ✅ | untested | — |
| Open-system auth + association | ✅ | untested | — |
| WPA2-PSK (CCMP) 4-way + group-key handshakes, software CCMP | ✅ | untested | — |
| Hardware auto-ACK (see notes) | ✅ | untested | — |
| OS network interface | ✅ `feth` pair + BPF | TAP (written, untested) | planned (TAP-Windows / Wintun) |
| TX rates 1–54 Mb/s, signal-based rate choice | ✅ | untested | — |
| Async (queued) USB I/O | ✅ | untested | — |

Measured on macOS: DHCP, DNS, ping and HTTP through the interface; up to roughly 9 Mb/s
of local UDP transmit at 54 Mb/s, varying a lot with the radio environment.

Not done yet: Windows build (libusb-win32 backend for Windows 2000), WPA3/PMF, power
saving, false-CCA-based receive-gain tuning, a System Settings entry on macOS (needs a
DriverKit network extension), running as a system service.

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

Live tuning while `rt2570d` runs:

```sh
echo 108 > /tmp/rt2570d.rate      # TX rate in 500 kb/s units (108 = 54 Mb/s); 0 = automatic
echo 16  > /tmp/rt2570d.txpower   # TX power 0-31; -1 = EEPROM value
```

Other tools: `rt2570-join` (association/handshake/DHCP test), `tests/crypto_test.c`
(SHA-1, HMAC, PBKDF2, AES, key unwrap and CCM against published test vectors).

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
src/crypto.[ch]   SHA-1, HMAC, PBKDF2, 802.11 PRF, AES-128, key unwrap, CCM
src/netif.[ch]    OS interface: macOS feth+BPF, Linux TAP
src/daemon.c      rt2570d
src/scan.c, src/join.c, src/main.c   test tools
vm/               scripts for capturing the Linux driver's USB traffic in a VM
```

## License

GPL-2.0. Register definitions and init sequences are ported from the Linux kernel's
`rt2x00/rt2500usb` driver; some values come from Ralink's GPL `rt2570` driver.
