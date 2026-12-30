// RT2570 Wi-Fi — menu bar app for rt2570d.
// Talks to the daemon over its loopback control port (see src/daemon.c), and can start
// the bundled daemon with an administrator prompt.
import AppKit
import IOKit

let controlSocket = "/var/run/rt2570d.sock"

// MARK: - Control client

struct Network { let ssid: String; let signal: Int; let channel: Int; let secure: Bool }
/// A device on our access point (CLIENTS reply: client, mac, signal, ip, joined, limit_kbps,
/// name, kind; the last two come from its DHCP request and may be empty).
struct Client: Equatable {
    let mac: String, signal: Int, ip: String, joined: Bool, limitKbps: Int, name: String, kind: String
    /// What the menu calls it: its own name, else its address.
    var title: String { !name.isEmpty ? name : !ip.isEmpty ? ip : mac }
    init?(_ r: [String]) {
        guard r.count >= 5, r[0] == "client" else { return nil }
        mac = r[1]; signal = Int(r[2]) ?? 0; ip = r[3]; joined = r[4] == "1"; limitKbps = r.count > 5 ? Int(r[5]) ?? 0 : 0
        name = r.count > 6 ? r[6] : ""; kind = r.count > 7 ? r[7] : ""
    }
}
/// The newest control protocol this app knows (daemon.c CTL_PROTO).
let appProto = 3

enum Daemon {
    /// One request, one reply (lines of tab-separated fields, without the final END). nil = daemon not reachable.
    static func request(_ fields: [String], timeout: Int = 5) -> [[String]]? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        if fd < 0 { return nil }
        defer { close(fd) }
        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let path = Array(controlSocket.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for (i, c) in path.prefix(buf.count - 1).enumerated() { buf[i] = UInt8(bitPattern: c) }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        if ok != 0 { return nil }
        var line = Array((fields.joined(separator: "\t") + "\n").utf8)
        defer { for i in line.indices { line[i] = 0 } }          // the line may hold a passphrase
        if write(fd, line, line.count) != line.count { return nil }
        var data = [UInt8](); var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            data += buf[0..<n]
            if data.count >= 4 && data.suffix(4) == Array("END\n".utf8) { break }
        }
        let text = String(decoding: data, as: UTF8.self)
        var rows = [[String]]()
        for l in text.split(separator: "\n", omittingEmptySubsequences: true) {
            if l == "END" { break }
            rows.append(l.split(separator: "\t", omittingEmptySubsequences: false).map(String.init))
        }
        return rows
    }

    static func status() -> [String: String]? {
        guard let rows = request(["STATUS"], timeout: 2) else { return nil }
        var d = [String: String]()
        for r in rows where r.count >= 1 { d[r[0]] = r.count > 1 ? r[1...].joined(separator: "\t") : "" }
        return d
    }

    static func scan() -> [Network]? {
        guard let rows = request(["SCAN"], timeout: 8) else { return nil }
        return rows.compactMap { r in
            guard r.count >= 5, r[0] == "net", let s = Int(r[1]), let c = Int(r[2]) else { return nil }
            return Network(ssid: r[4...].joined(separator: "\t"), signal: s, channel: c, secure: r[3] == "1")
        }
    }
}

/// Whether a WUSB54G v4 (13b1:000d) is plugged into this Mac. Needs no privileges; an
/// adapter handed to a virtual machine doesn't count.
func adapterAttached() -> Bool {
    guard let match = IOServiceMatching("IOUSBHostDevice") as NSMutableDictionary? else { return false }
    match["idVendor"] = 0x13b1
    match["idProduct"] = 0x000d
    var it: io_iterator_t = 0
    guard IOServiceGetMatchingServices(kIOMainPortDefault, match, &it) == KERN_SUCCESS else { return false }
    defer { IOObjectRelease(it) }
    let dev = IOIteratorNext(it)
    if dev != 0 { IOObjectRelease(dev); return true }
    return false
}

func bars(_ dbm: Int) -> Int { dbm >= -60 ? 3 : dbm >= -72 ? 2 : 1 }

/// Wi-Fi glyph with 1-3 bars lit (macOS 13+ dims the unlit bars like the system menu).
func wifiGlyph(_ dbm: Int?, size: CGFloat = 13, weight: NSFont.Weight = .semibold) -> NSImage? {
    let cfg = NSImage.SymbolConfiguration(pointSize: size, weight: weight)
    guard let d = dbm else { return NSImage(systemSymbolName: "wifi.slash", accessibilityDescription: nil)?.withSymbolConfiguration(cfg) }
    if #available(macOS 13, *) {
        return NSImage(systemSymbolName: "wifi", variableValue: Double(bars(d)) / 3, accessibilityDescription: nil)?.withSymbolConfiguration(cfg)
    }
    return NSImage(systemSymbolName: "wifi", accessibilityDescription: nil)?.withSymbolConfiguration(cfg)
}

/// Menu bar icon: the Wi-Fi glyph plus a small upright USB stick to its right, so it
/// can't be mistaken for the system Wi-Fi menu. Template image, so it follows the menu bar.
func statusIcon(signal: Int?, running: Bool) -> NSImage {
    let glyph = running ? wifiGlyph(signal, size: 14, weight: .medium)
        : NSImage(systemSymbolName: "wifi.exclamationmark", accessibilityDescription: nil)?.withSymbolConfiguration(.init(pointSize: 14, weight: .medium))
    let gs = glyph?.size ?? NSSize(width: 18, height: 14)
    let size = NSSize(width: gs.width + 6, height: 18)
    let img = NSImage(size: size, flipped: false) { _ in
        glyph?.draw(in: NSRect(x: 0, y: (18 - gs.height) / 2, width: gs.width, height: gs.height))
        NSColor.black.setFill()
        let x = gs.width + 1.5
        NSBezierPath(roundedRect: NSRect(x: x, y: 2, width: 4, height: 6.5), xRadius: 1, yRadius: 1).fill()   // stick body
        NSBezierPath(rect: NSRect(x: x + 0.75, y: 8.5, width: 2.5, height: 2.5)).fill()                      // plug
        return true
    }
    img.isTemplate = true
    img.accessibilityDescription = "USB Wi-Fi"
    return img
}

func rateText(_ units: Int) -> String {
    units == 11 ? "5.5 Mb/s" : "\(units / 2) Mb/s"
}

// MARK: - Menu views styled after the system Wi-Fi menu

/// A network row: round icon (accent-filled when it's the current network), name,
/// optional detail line, lock on the right. Highlights on hover and runs `onClick`.
final class NetworkRow: NSView {
    let onClick: () -> Void
    let active: Bool
    var hover = false { didSet { if hover != oldValue { needsDisplay = true } } }
    private var icon: NSImageView!
    private var sub: NSTextField?
    func update(detail: String, signal: Int?) {
        if sub?.stringValue != detail { sub?.stringValue = detail }
        icon.image = glyph(signal)
    }
    private func glyph(_ signal: Int?) -> NSImage? {
        guard let s = symbol else { return wifiGlyph(signal) }
        return NSImage(systemSymbolName: s, accessibilityDescription: nil)?.withSymbolConfiguration(.init(pointSize: 13, weight: .semibold))
    }

    private var symbol: String?
    init(name: String, detail: String?, signal: Int?, active: Bool, secure: Bool, width: CGFloat,
         symbol: String? = nil, onClick: @escaping () -> Void) {
        self.symbol = symbol
        self.onClick = onClick; self.active = active
        super.init(frame: NSRect(x: 0, y: 0, width: width, height: detail == nil ? 36 : 44))
        let h = frame.height
        icon = NSImageView(frame: NSRect(x: 21, y: (h - 26) / 2 + 1, width: 26, height: 26))
        icon.image = glyph(signal); icon.imageScaling = .scaleNone
        icon.contentTintColor = active ? .white : .labelColor
        addSubview(icon)
        let title = NSTextField(labelWithString: name)
        title.font = .systemFont(ofSize: 13); title.lineBreakMode = .byTruncatingTail
        let ty: CGFloat = detail == nil ? (h - 17) / 2 : h / 2 - 1
        title.frame = NSRect(x: 57, y: ty, width: width - 57 - 36, height: 17)
        addSubview(title)
        if let d = detail {
            let sub = NSTextField(labelWithString: d)
            sub.font = .systemFont(ofSize: 11); sub.textColor = .secondaryLabelColor; sub.lineBreakMode = .byTruncatingTail
            sub.frame = NSRect(x: 57, y: h / 2 - 15, width: width - 57 - 36, height: 14)
            addSubview(sub); self.sub = sub
        }
        if secure {
            let lock = NSImageView(frame: NSRect(x: width - 34, y: (h - 16) / 2, width: 16, height: 16))
            lock.image = NSImage(systemSymbolName: "lock.fill", accessibilityDescription: "Secured")?
                .withSymbolConfiguration(.init(pointSize: 11, weight: .regular))
            lock.contentTintColor = .tertiaryLabelColor
            addSubview(lock)
        }
        addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self))
        setAccessibilityRole(.menuItem); setAccessibilityLabel(name)
    }
    required init?(coder: NSCoder) { fatalError() }

    override func draw(_ r: NSRect) {
        if hover || enclosingMenuItem?.isHighlighted == true {
            NSColor.labelColor.withAlphaComponent(0.1).setFill()
            NSBezierPath(roundedRect: bounds.insetBy(dx: 5, dy: 1), xRadius: 6, yRadius: 6).fill()
        }
        (active ? NSColor.controlAccentColor : NSColor.labelColor.withAlphaComponent(0.12)).setFill()
        NSBezierPath(ovalIn: NSRect(x: 18, y: (bounds.height - 32) / 2, width: 32, height: 32)).fill()
    }
    override func mouseEntered(with e: NSEvent) { hover = true }
    override func mouseExited(with e: NSEvent) { hover = false }
    override func mouseUp(with e: NSEvent) {
        runAfterMenuCloses(enclosingMenuItem?.menu, onClick)
    }
}

/// Top row: bold title with an on/off switch, like "Wi-Fi" in the system menu.
/// Here the switch starts and stops the adapter driver.
final class HeaderRow: NSView {
    let onToggle: (Bool) -> Void
    init(title: String, on: Bool, enabled: Bool = true, width: CGFloat, onToggle: @escaping (Bool) -> Void) {
        self.onToggle = onToggle
        super.init(frame: NSRect(x: 0, y: 0, width: width, height: 38))
        let t = NSTextField(labelWithString: title)
        t.font = .boldSystemFont(ofSize: 13)
        t.frame = NSRect(x: 18, y: 10, width: width - 90, height: 18)
        addSubview(t)
        let sw = NSSwitch()
        sw.state = on ? .on : .off
        sw.target = self; sw.action = #selector(flip(_:))
        sw.sizeToFit()
        sw.frame.origin = NSPoint(x: width - sw.frame.width - 14, y: (38 - sw.frame.height) / 2)
        sw.setAccessibilityLabel("Adapter driver")
        sw.isEnabled = enabled
        addSubview(sw)
    }
    required init?(coder: NSCoder) { fatalError() }
    @objc func flip(_ s: NSSwitch) {
        let on = s.state == .on
        runAfterMenuCloses(enclosingMenuItem?.menu) { self.onToggle(on) }
    }
}

/// A plain text item that runs its action without closing the menu (a normal NSMenuItem
/// always closes it). Drawn like a standard menu item, with the accent highlight on hover.
final class StayOpenRow: NSView {
    let action: () -> Void
    let label: NSTextField
    var hover = false { didSet { if hover != oldValue { needsDisplay = true; label.textColor = hover ? .white : .labelColor } } }
    init(title: String, width: CGFloat, action: @escaping () -> Void) {
        self.action = action
        label = NSTextField(labelWithString: title)
        super.init(frame: NSRect(x: 0, y: 0, width: width, height: 24))
        label.font = .menuFont(ofSize: 0)
        label.frame = NSRect(x: 14, y: 3, width: width - 28, height: 17)
        addSubview(label)
        addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self))
        setAccessibilityRole(.menuItem); setAccessibilityLabel(title)
    }
    required init?(coder: NSCoder) { fatalError() }
    override func draw(_ r: NSRect) {
        if hover {
            NSColor.controlAccentColor.setFill()
            NSBezierPath(roundedRect: bounds.insetBy(dx: 5, dy: 0), xRadius: 5, yRadius: 5).fill()
        }
    }
    override func mouseEntered(with e: NSEvent) { hover = true }
    override func mouseExited(with e: NSEvent) { hover = false }
    override func mouseUp(with e: NSEvent) { hover = false; DispatchQueue.main.async(execute: action) }
}

/// Actions that open a window or a password prompt must wait until the menu has really
/// closed: while it is still tracking it keeps the keyboard, and the prompt can't be typed in.
var pendingMenuAction: (() -> Void)?
func runAfterMenuCloses(_ menu: NSMenu?, _ action: @escaping () -> Void) {
    guard let m = menu else { DispatchQueue.main.async(execute: action); return }
    pendingMenuAction = action
    m.cancelTracking()
}

func viewItem(_ v: NSView) -> NSMenuItem { let i = NSMenuItem(); i.view = v; return i }
func sectionHeader(_ t: String) -> NSMenuItem {
    if #available(macOS 14, *) { return NSMenuItem.sectionHeader(title: t) }
    return note(t)
}
func note(_ t: String) -> NSMenuItem {
    let i = NSMenuItem(title: t, action: nil, keyEquivalent: ""); i.isEnabled = false; return i
}

let rates = [0, 2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108]

// MARK: - App

final class App: NSObject, NSApplicationDelegate, NSMenuDelegate, NSTableViewDataSource, NSTableViewDelegate {
    var item: NSStatusItem!
    var status: [String: String]?           // nil = daemon not running
    var networks: [Network] = []
    var clients: [Client] = []
    var blocked: [String] = []              // MACs
    var ifaces: [(name: String, ip: String)] = []
    var portNames: [String: String] = [:]   // en0 -> "Wi-Fi", from networksetup
    var apMode: Bool { status?["mode"] == "ap" }
    var attached = true                     // adapter plugged in (checked while the driver is off)
    /// Like the system Wi-Fi menu: settings and the access point need an administrator.
    var isAdmin: Bool { status?["admin"] == "1" }
    func adminOnly(_ i: NSMenuItem) {
        guard !isAdmin else { return }
        i.menu?.autoenablesItems = false        // otherwise AppKit re-enables items that have an action
        i.isEnabled = false; i.toolTip = "Needs an administrator account"
    }
    var scanning = false
    var window: NSWindow?
    var fields: [String: NSTextField] = [:]
    var table: NSTableView?
    var timer: Timer?
    let q = DispatchQueue(label: "rt2570.control")

    var connected: Bool { status?["state"] == "connected" }
    var currentSSID: String { status?["ssid"] ?? "" }

    func applicationDidFinishLaunching(_ n: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        loadPortNames()
        let menu = NSMenu(); menu.delegate = self; item.menu = menu
        refresh()
        // .common so it keeps firing while the menu is open (menu tracking blocks .default)
        let t = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.refresh() }
        RunLoop.main.add(t, forMode: .common); timer = t
    }

    // Poll the daemon off the main thread.
    func refresh(then: (() -> Void)? = nil) {
        q.async {
            let s = Daemon.status()
            let ap = s?["mode"] == "ap"
            let rows = ap ? (Daemon.request(["CLIENTS"], timeout: 2) ?? []) : []
            let c = rows.compactMap(Client.init)
            let b = rows.filter { $0.first == "blocked" && $0.count > 1 }.map { $0[1] }
            // interfaces rarely change: only while the menu is open
            let f = ap && self.menuOpen ? (Daemon.request(["IFACES"], timeout: 2) ?? []).filter { $0.first == "iface" && $0.count >= 3 }.map { (name: $0[1], ip: $0[2]) } : nil
            DispatchQueue.main.async {
                self.status = s; self.clients = c; self.blocked = b
                self.attached = s != nil || adapterAttached()
                if let f = f { self.ifaces = f }
                self.updateIcon(); self.updateWindow()
                if self.menuOpen, let m = self.item.menu {
                    if self.menuKey() != self.builtKey { self.rebuild(m) } else { self.updateCurrentRow() }
                }
                then?()
            }
        }
    }

    func rescan() {
        guard status != nil, !scanning else { return }
        scanning = true
        q.async {
            let n = Daemon.scan()
            DispatchQueue.main.async {
                self.scanning = false
                if let n = n { self.networks = n }
                self.table?.reloadData()
                if let m = self.item.menu, self.menuOpen, self.menuKey() != self.builtKey { self.rebuild(m) }
            }
        }
    }

    var iconKey = ""
    func updateIcon() {
        let sig = connected ? Int(status?["signal"] ?? "") : apMode ? -40 : nil
        let tip = apMode ? "USB Wi-Fi: access point \(status?["ap_ssid"] ?? "")"
            : status == nil ? (attached ? "USB Wi-Fi: driver off" : "USB Wi-Fi: adapter not connected")
            : connected ? "USB Wi-Fi: \(currentSSID)" : "USB Wi-Fi: \(status?["state"] ?? "")"
        let key = "\(status != nil)|\(connected)|\(sig.map { bars($0) } ?? -1)|\(tip)"
        if key == iconKey { return }                 // only touch the status item when it changes
        iconKey = key
        item.button?.image = statusIcon(signal: sig, running: status != nil)
        item.button?.appearsDisabled = !connected && !apMode
        item.button?.toolTip = tip
    }

    // MARK: Menu

    var menuOpen = false
    func menuWillOpen(_ m: NSMenu) { menuOpen = true; if !connected { rescan() } }
    func menuDidClose(_ m: NSMenu) {
        menuOpen = false
        if let a = pendingMenuAction { pendingMenuAction = nil; DispatchQueue.main.async(execute: a) }
    }
    func menuNeedsUpdate(_ m: NSMenu) { rebuild(m) }

    let menuWidth: CGFloat = 300
    var builtKey = ""
    weak var currentRow: NetworkRow?

    /// Everything that changes the menu's structure. Signal, rate and IP only update the
    /// current-network row in place: rebuilding under the pointer makes the menu flicker.
    func menuKey() -> String {
        guard let st = status else { return attached ? "off" : "unplugged" }
        let keys = ["proto", "admin", "state", "ssid", "secure", "rate_mode", "opt_adaptive", "opt_shortpre", "opt_hwcrypt", "error", "mode", "ap_ssid"]
        var k = keys.map { st[$0] ?? "" }.joined(separator: "|")
        k += "|" + clients.map { "\($0.mac),\($0.ip),\($0.name),\($0.kind),\($0.joined),\($0.limitKbps),\(bars($0.signal))" }.joined(separator: ";")
        k += "|" + blocked.joined(separator: ",") + "|" + ifaces.map { $0.name }.joined(separator: ",")
        k += "|" + (st["uplink"] ?? "") + "|" + (st["uplink_choice"] ?? "")
        if st["rate_mode"] == "manual" { k += "|" + (st["rate"] ?? "") }
        k += "|\(scanning)|" + networks.map { "\($0.ssid)\($0.secure)\(bars($0.signal))" }.joined(separator: ",")
        return k
    }

    func currentDetail(_ st: [String: String]) -> String {
        if connected {
            var d = rateText(Int(st["rate"] ?? "") ?? 0)
            if let ip = st["ip"], !ip.isEmpty { d += " · " + ip }
            return d
        }
        if let e = st["error"], !e.isEmpty { return e }
        return "Connecting…"
    }

    func updateCurrentRow() {
        guard let st = status, let row = currentRow else { return }
        row.update(detail: currentDetail(st), signal: connected ? Int(st["signal"] ?? "") : nil)
    }

    func rebuild(_ m: NSMenu) {
        builtKey = menuKey()
        currentRow = nil
        m.removeAllItems()
        m.minimumWidth = menuWidth
        m.autoenablesItems = true
        m.addItem(viewItem(HeaderRow(title: "USB Wi-Fi", on: status != nil, enabled: status != nil || attached, width: menuWidth) { [weak self] on in
            if on { self?.startDriver() } else { self?.stopDriver() }
        }))
        if let st = status, (Int(st["proto"] ?? "") ?? 1) < appProto {
            m.addItem(note("The driver is older than this app:"))
            m.addItem(note("turn USB Wi-Fi off and on to update it."))
            m.addItem(.separator())
        }
        guard let st = status else {
            m.addItem(note(attached ? "Turn on to start the WUSB54G driver." : "The USB Wi-Fi adapter isn't connected."))
            m.addItem(.separator())
            add(m, "Quit USB Wi-Fi", #selector(quit), key: "q")
            return
        }
        let state = st["state"] ?? ""
        if apMode {
            let n = Int(st["ap_clients"] ?? "") ?? 0
            var detail = n == 1 ? "1 device" : "\(n) devices"
            detail += " · channel \(st["ap_channel"] ?? "?")"
            if let u = st["uplink"] { detail += u.isEmpty ? " · no internet to share" : " · from \(portNames[u] ?? u)" }
            m.addItem(viewItem(NetworkRow(name: st["ap_ssid"] ?? "", detail: detail, signal: nil, active: true,
                                          secure: st["ap_secure"] == "1", width: menuWidth, symbol: "personalhotspot") { [weak self] in self?.showWindow() }))
            m.addItem(.separator())
            m.addItem(sectionHeader("Connected Devices"))
            if clients.isEmpty { m.addItem(note("No devices yet")) }
            for c in clients {
                let mac = c.mac, limit = c.limitKbps
                let i = NSMenuItem(title: c.title, action: nil, keyEquivalent: "")
                i.image = wifiGlyph(c.signal)
                let sm = NSMenu()
                let about = [c.kind, c.name.isEmpty ? "" : c.ip].filter { !$0.isEmpty }.joined(separator: " · ")
                if !about.isEmpty { sm.addItem(note(about)) }
                sm.addItem(note(mac))
                sm.addItem(note(c.joined ? "Signal \(c.signal) dBm" : "Joining…"))
                sm.addItem(.separator())
                addMac(sm, "Disconnect", #selector(kickDevice(_:)), mac)
                addMac(sm, "Block", #selector(blockDevice(_:)), mac)
                sm.addItem(note("Blocking goes by device address. To keep someone"))
                sm.addItem(note("out for good, change the access point's password."))
                sm.addItem(.separator())
                sm.addItem(sectionHeader("Speed Limit"))
                for (kbps, t) in [(0, "No Limit"), (256, "256 kb/s"), (1000, "1 Mb/s"), (2000, "2 Mb/s"), (5000, "5 Mb/s"), (10000, "10 Mb/s")] {
                    let li = NSMenuItem(title: t, action: #selector(limitDevice(_:)), keyEquivalent: "")
                    li.target = self; li.representedObject = [mac, String(kbps)]; li.state = kbps == limit ? .on : .off
                    sm.addItem(li)
                }
                i.submenu = sm
                if !isAdmin { for x in sm.items where x.action != nil { adminOnly(x) } }
                if limit > 0 { i.toolTip = "Limited to \(limit) kb/s" }
                m.addItem(i)
            }
            if !blocked.isEmpty {
                let bm = NSMenu()
                for mac in blocked { addMac(bm, "Unblock \(mac)", #selector(unblockDevice(_:)), mac) }
                let bi = NSMenuItem(title: "Blocked Devices", action: nil, keyEquivalent: ""); bi.submenu = bm; m.addItem(bi)
            }
            m.addItem(.separator())
            let um = NSMenu()
            let choice = st["uplink_choice"] ?? "", cur = st["uplink"] ?? ""
            let auto = NSMenuItem(title: "Automatic" + (choice.isEmpty && !cur.isEmpty ? " (\(portName(cur)))" : ""), action: #selector(setUplink(_:)), keyEquivalent: "")
            auto.target = self; auto.representedObject = ""; auto.state = choice.isEmpty ? .on : .off
            um.addItem(auto); um.addItem(.separator())
            for f in ifaces {
                let i = NSMenuItem(title: "\(portName(f.name))  \(f.ip)", action: #selector(setUplink(_:)), keyEquivalent: "")
                i.target = self; i.representedObject = f.name; i.state = choice == f.name ? .on : .off
                um.addItem(i)
            }
            if !choice.isEmpty && !ifaces.contains(where: { $0.name == choice }) {
                um.addItem(note("\(portName(choice)) is not connected: sharing \(cur.isEmpty ? "nothing" : portName(cur))"))
            }
            let ui = NSMenuItem(title: "Share Internet From", action: nil, keyEquivalent: ""); ui.submenu = um; m.addItem(ui)
            adminOnly(ui)
            m.addItem(.separator())
            add(m, "Stop Access Point", #selector(stopAP)); adminOnly(m.items.last!)
            m.addItem(.separator())
            add(m, "USB Wi-Fi Details…", #selector(showWindow))
            add(m, "Quit USB Wi-Fi", #selector(quit), key: "q")
            return
        }
        if state == "connected" || state == "connecting" {
            let detail = currentDetail(st)
            let row = NetworkRow(name: currentSSID, detail: detail, signal: connected ? Int(st["signal"] ?? "") : nil,
                                 active: true, secure: st["secure"] == "1", width: menuWidth) { [weak self] in self?.showWindow() }
            currentRow = row
            m.addItem(viewItem(row))
        }
        let others = networks.filter { !(state != "idle" && $0.ssid == currentSSID) }
        m.addItem(.separator())
        m.addItem(sectionHeader(scanning && others.isEmpty ? "Searching…" : "Nearby Networks"))
        for n in others.prefix(16) {
            m.addItem(viewItem(NetworkRow(name: n.ssid, detail: nil, signal: n.signal, active: false, secure: n.secure,
                                          width: menuWidth) { [weak self] in self?.join(n.ssid) }))
        }
        if others.isEmpty && !scanning { m.addItem(note(connected ? "Disconnect to search for networks" : "No networks found")) }
        if !connected { m.addItem(viewItem(StayOpenRow(title: "Search Again", width: menuWidth) { [weak self] in self?.rescan() })) }
        m.addItem(.separator())
        if state != "idle" {
            m.addItem(viewItem(StayOpenRow(title: "Disconnect from \(currentSSID)", width: menuWidth) { [weak self] in self?.disconnect() }))
        }
        add(m, "Create Access Point…", #selector(createAP)); adminOnly(m.items.last!)
        let rm = NSMenu()
        let cur = st["rate_mode"] == "manual" ? Int(st["rate"] ?? "") ?? 0 : 0
        for r in rates {
            let i = NSMenuItem(title: r == 0 ? "Automatic" : rateText(r), action: #selector(setRate(_:)), keyEquivalent: "")
            i.target = self; i.tag = r; i.state = r == cur ? .on : .off
            rm.addItem(i)
            if r == 0 { rm.addItem(.separator()) }
        }
        let ri = NSMenuItem(title: "Data Rate", action: nil, keyEquivalent: ""); ri.submenu = rm; m.addItem(ri)
        adminOnly(ri)
        let om = NSMenu()
        for (key, title) in [("adaptive", "Adjust Rate from Retries"), ("shortpre", "Short Preamble"), ("hwcrypt", "Hardware Encryption")] {
            let i = NSMenuItem(title: title, action: #selector(toggleOption(_:)), keyEquivalent: "")
            i.target = self; i.representedObject = key; i.state = st["opt_" + key] == "1" ? .on : .off
            om.addItem(i)
        }
        om.addItem(.separator())
        om.addItem(note("Short Preamble and Hardware Encryption reconnect."))
        let oi = NSMenuItem(title: "Speed Options", action: nil, keyEquivalent: ""); oi.submenu = om; m.addItem(oi)
        adminOnly(oi)
        m.addItem(.separator())
        add(m, "USB Wi-Fi Details…", #selector(showWindow))
        add(m, "Quit USB Wi-Fi", #selector(quit), key: "q")
    }

    func add(_ m: NSMenu, _ t: String, _ s: Selector, key: String = "") {
        let i = NSMenuItem(title: t, action: s, keyEquivalent: key); i.target = self; m.addItem(i)
    }

    // MARK: Actions

    @objc func scanAgain() { rescan() }

    @objc func pick(_ sender: NSMenuItem) {
        guard let ssid = sender.representedObject as? String else { return }
        join(ssid)
    }

    func join(_ ssid: String) {
        if ssid == currentSSID && connected { return }
        let secure = networks.first(where: { $0.ssid == ssid })?.secure ?? true
        var pass = ""
        if secure {
            guard let p = askPassphrase(ssid) else { return }
            pass = p
        }
        q.async {
            let r = Daemon.request(["CONNECT", ssid, pass])
            DispatchQueue.main.async {
                if let e = r?.first, e.first == "ERR" { self.alert("Could not connect", e.dropFirst().joined(separator: " ")) }
                self.refresh()
            }
        }
    }

    func askPassphrase(_ ssid: String) -> String? {
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = "The Wi-Fi network “\(ssid)” requires a WPA2 password."
        a.informativeText = "The adapter remembers this network until you choose Disconnect."
        a.addButton(withTitle: "Join"); a.addButton(withTitle: "Cancel")
        let f = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        f.placeholderString = "Password"
        a.accessoryView = f
        a.window.initialFirstResponder = f
        while true {
            guard a.runModal() == .alertFirstButtonReturn else { return nil }
            let p = f.stringValue
            if p.utf8.count >= 8 && p.utf8.count <= 63 { return p }
            a.informativeText = "The password must be 8 to 63 characters."
        }
    }

    @objc func createAP() {
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = "Create Access Point"
        a.informativeText = "The adapter becomes a Wi-Fi network that shares this Mac's internet connection. It stops being connected to other networks while it runs."
        a.addButton(withTitle: "Create"); a.addButton(withTitle: "Cancel")
        let name = NSTextField(string: UserDefaults.standard.string(forKey: "apName") ?? "\(Host.current().localizedName ?? "Mac") USB")
        let pass = NSSecureTextField(string: "")
        pass.placeholderString = "8 or more characters (blank = open)"
        let ch = NSPopUpButton()
        ch.addItems(withTitles: (1...13).map { "Channel \($0)" })
        let saved = UserDefaults.standard.integer(forKey: "apChannel")
        ch.selectItem(at: (saved >= 1 && saved <= 13 ? saved : 6) - 1)
        let grid = NSGridView(views: [[NSTextField(labelWithString: "Network name:"), name],
                                      [NSTextField(labelWithString: "Password:"), pass],
                                      [NSTextField(labelWithString: "Channel:"), ch]])
        grid.column(at: 0).xPlacement = .trailing
        grid.rowSpacing = 8
        grid.frame = NSRect(x: 0, y: 0, width: 320, height: 90)
        name.widthAnchor.constraint(equalToConstant: 210).isActive = true
        a.accessoryView = grid
        a.window.initialFirstResponder = name
        while true {
            guard a.runModal() == .alertFirstButtonReturn else { return }
            let n = name.stringValue, p = pass.stringValue
            if n.isEmpty || n.utf8.count > 32 { a.informativeText = "The network name must be 1 to 32 characters."; continue }
            if !p.isEmpty && (p.utf8.count < 8 || p.utf8.count > 63) { a.informativeText = "The password must be 8 to 63 characters, or blank for an open network."; continue }
            if n.contains("\t") || p.contains("\t") { continue }
            let c = ch.indexOfSelectedItem + 1
            UserDefaults.standard.set(n, forKey: "apName"); UserDefaults.standard.set(c, forKey: "apChannel")
            q.async {
                let r = Daemon.request(["AP_START", n, p, String(c)])
                DispatchQueue.main.async {
                    if let e = r?.first, e.first == "ERR" { self.alert("Could not create the access point", e.dropFirst().joined(separator: " ")) }
                    self.refresh()
                }
            }
            return
        }
    }

    func addMac(_ m: NSMenu, _ t: String, _ sel: Selector, _ mac: String) {
        let i = NSMenuItem(title: t, action: sel, keyEquivalent: ""); i.target = self; i.representedObject = mac; m.addItem(i)
    }
    func send(_ fields: [String]) { q.async { _ = Daemon.request(fields); DispatchQueue.main.async { self.refresh() } } }
    @objc func kickDevice(_ s: NSMenuItem) { if let mac = s.representedObject as? String { send(["KICK", mac]) } }
    @objc func blockDevice(_ s: NSMenuItem) { if let mac = s.representedObject as? String { send(["BLOCK", mac, "1"]) } }
    @objc func unblockDevice(_ s: NSMenuItem) { if let mac = s.representedObject as? String { send(["BLOCK", mac, "0"]) } }
    @objc func limitDevice(_ s: NSMenuItem) { if let v = s.representedObject as? [String], v.count == 2 { send(["LIMIT", v[0], v[1]]) } }
    @objc func setUplink(_ s: NSMenuItem) { send(["AP_UPLINK", s.representedObject as? String ?? ""]) }

    /// "Wi-Fi (en0)" style names from networksetup; VPN tunnels and unknowns keep the device name.
    func portName(_ dev: String) -> String {
        if let n = portNames[dev] { return "\(n) (\(dev))" }
        if dev.hasPrefix("utun") || dev.hasPrefix("ipsec") || dev.hasPrefix("ppp") { return "VPN (\(dev))" }
        return dev
    }
    func loadPortNames() {
        DispatchQueue.global().async {
            let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
            p.arguments = ["-listallhardwareports"]; let out = Pipe(); p.standardOutput = out
            guard (try? p.run()) != nil else { return }
            let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            p.waitUntilExit()
            var names = [String: String](), port: String?
            for line in text.split(separator: "\n") {
                if line.hasPrefix("Hardware Port: ") { port = String(line.dropFirst(15)) }
                else if line.hasPrefix("Device: "), let pt = port { names[String(line.dropFirst(8))] = pt }
            }
            DispatchQueue.main.async { self.portNames = names }
        }
    }

    @objc func stopAP() { q.async { _ = Daemon.request(["AP_STOP"]); DispatchQueue.main.async { self.refresh { self.rescan() } } } }

    @objc func disconnect() { q.async { _ = Daemon.request(["DISCONNECT"]); DispatchQueue.main.async { self.refresh { self.rescan() } } } }
    @objc func toggleOption(_ s: NSMenuItem) {
        guard let key = s.representedObject as? String else { return }
        let on = s.state == .on ? "0" : "1"
        q.async { _ = Daemon.request(["OPT", key, on]); DispatchQueue.main.async { self.refresh() } }
    }
    @objc func setRate(_ s: NSMenuItem) { let r = s.tag; q.async { _ = Daemon.request(["RATE", String(r)]); DispatchQueue.main.async { self.refresh() } } }

    @objc func startDriver() {
        guard adapterAttached() else {
            attached = false; updateIcon()
            alert("The USB Wi-Fi adapter isn't connected", "Plug in the Linksys WUSB54G, then turn USB Wi-Fi on.")
            return
        }
        guard let exe = Bundle.main.path(forAuxiliaryExecutable: "rt2570d") else {
            alert("Driver missing", "rt2570d is not inside the app bundle."); return
        }
        let esc = exe.replacingOccurrences(of: "'", with: "'\\''")
        // umask 077: the log (network names, device addresses) is readable by root only
        let cmd = "umask 077; '\(esc)' >> /var/log/rt2570d.log 2>&1 < /dev/null &"
        let script = "do shell script \"\(cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\" with administrator privileges with prompt \"RT2570 Wi-Fi wants to start the USB Wi-Fi driver.\""
        // osascript in the background, so the app keeps running while the password prompt is up
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script]
            let errPipe = Pipe(); p.standardError = errPipe; p.standardOutput = Pipe()
            do { try p.run() } catch {
                DispatchQueue.main.async { self.alert("Could not start the driver", "\(error)") }; return
            }
            p.waitUntilExit()
            let msg = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            DispatchQueue.main.async {
                if p.terminationStatus != 0 && !msg.contains("-128") {     // -128: the user cancelled
                    self.alert("Could not start the driver", msg.trimmingCharacters(in: .whitespacesAndNewlines))
                }
                self.refresh(); DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self.refresh { self.rescan() } }
            }
        }
    }

    @objc func stopDriver() { q.async { _ = Daemon.request(["QUIT"]); DispatchQueue.main.async { self.status = nil; self.networks = []; self.updateIcon(); self.updateWindow() } } }
    @objc func quit() { NSApp.terminate(nil) }

    func alert(_ t: String, _ m: String) {
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert(); a.messageText = t; a.informativeText = m; a.runModal()
    }

    // MARK: Status window

    let rows: [(String, String)] = [("state", "Status"), ("ssid", "Network"), ("signal", "Signal"), ("channel", "Channel"),
                                    ("rate", "Data rate"), ("ip", "IP address"), ("iface", "Interface"), ("mac", "MAC address"),
                                    ("bssid", "Access point"), ("frames", "Frames in / out"), ("tx_retry_pct", "Sends retried"),
                                    ("options", "Speed options"), ("r17", "Receive gain (R17)")]

    @objc func showWindow() {
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 420, height: 520),
                             styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
            w.title = "USB Wi-Fi"; w.isReleasedWhenClosed = false
            let grid = NSGridView()
            for (k, label) in rows {
                let l = NSTextField(labelWithString: label + ":"); l.alignment = .right; l.textColor = .secondaryLabelColor
                let v = NSTextField(labelWithString: "—"); v.isSelectable = true
                fields[k] = v; grid.addRow(with: [l, v])
            }
            grid.column(at: 0).xPlacement = .trailing
            grid.rowSpacing = 6; grid.columnSpacing = 10

            let t = NSTableView(); table = t
            for (id, title, w) in [("ssid", "Network", 200.0), ("signal", "Signal", 70.0), ("ch", "Ch", 40.0), ("sec", "Security", 70.0)] {
                let c = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id)); c.title = title; c.width = w; t.addTableColumn(c)
            }
            t.dataSource = self; t.delegate = self; t.doubleAction = #selector(joinSelected); t.target = self
            t.usesAlternatingRowBackgroundColors = true
            let sv = NSScrollView(); sv.documentView = t; sv.hasVerticalScroller = true; sv.borderType = .bezelBorder

            let joinB = NSButton(title: "Join", target: self, action: #selector(joinSelected))
            let scanB = NSButton(title: "Scan", target: self, action: #selector(scanAgain))
            let discB = NSButton(title: "Disconnect", target: self, action: #selector(disconnect))
            let buttons = NSStackView(views: [scanB, NSView(), discB, joinB]); buttons.orientation = .horizontal
            joinB.keyEquivalent = "\r"

            let stack = NSStackView(views: [grid, sv, buttons])
            stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 12
            stack.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)
            stack.translatesAutoresizingMaskIntoConstraints = false
            let content = NSView(); content.addSubview(stack); w.contentView = content
            NSLayoutConstraint.activate([
                stack.leadingAnchor.constraint(equalTo: content.leadingAnchor), stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
                stack.topAnchor.constraint(equalTo: content.topAnchor), stack.bottomAnchor.constraint(equalTo: content.bottomAnchor),
                sv.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -32),
                buttons.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -32),
                sv.heightAnchor.constraint(greaterThanOrEqualToConstant: 160)])
            w.center(); window = w
        }
        updateWindow()
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
        if !connected { rescan() }
    }

    @objc func joinSelected() {
        guard let t = table, t.selectedRow >= 0, t.selectedRow < networks.count else { return }
        join(networks[t.selectedRow].ssid)
    }

    func updateWindow() {
        guard window?.isVisible == true else { return }
        guard let st = status else {
            for (k, _) in rows { fields[k]?.stringValue = "—" }
            fields["state"]?.stringValue = "Driver not running"; return
        }
        for (k, _) in rows {
            var v = st[k] ?? ""
            switch k {
            case "state":
                v = ["connected": "Connected", "connecting": "Connecting…", "scanning": "Scanning…", "idle": "Not connected",
                     "ap": "Access point (\(st["ap_clients"] ?? "0") devices)"][v] ?? v
                if let e = st["error"], !e.isEmpty { v += " (\(e))" }
            case "ssid": if st["mode"] == "ap" { v = st["ap_ssid"] ?? "" }
            case "channel": if st["mode"] == "ap" { v = st["ap_channel"] ?? "" }
            case "signal": v = v.isEmpty ? "" : "\(v) dBm"
            case "rate": if let r = Int(v) { v = rateText(r) + (st["rate_mode"] == "manual" ? " (fixed)" : " (automatic)") }
            case "frames": v = "\(st["rx_frames"] ?? "0") / \(st["tx_frames"] ?? "0")"
            case "tx_retry_pct": v = (Int(v) ?? -1) < 0 ? "" : "\(v)% (last second)"
            case "options":
                var o = [String]()
                if st["opt_adaptive"] == "1" { o.append("adaptive rate") }
                if st["opt_shortpre"] == "1" { o.append(st["shortpre_active"] == "1" ? "short preamble" : "short preamble (AP doesn't allow)") }
                if st["opt_hwcrypt"] == "1" { o.append(st["hwcrypt_active"] == "1" ? "hardware encryption" : "hardware encryption (when connected)") }
                v = o.isEmpty ? "none" : o.joined(separator: ", ")
            default: break
            }
            fields[k]?.stringValue = v.isEmpty ? "—" : v
        }
    }

    func numberOfRows(in t: NSTableView) -> Int { networks.count }
    func tableView(_ t: NSTableView, viewFor c: NSTableColumn?, row: Int) -> NSView? {
        let n = networks[row]
        let s: String
        switch c?.identifier.rawValue {
        case "ssid": s = n.ssid
        case "signal": s = "\(n.signal) dBm"
        case "ch": s = "\(n.channel)"
        default: s = n.secure ? "WPA2" : "Open"
        }
        return NSTextField(labelWithString: s)
    }
}

let app = NSApplication.shared
let delegate = App()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
