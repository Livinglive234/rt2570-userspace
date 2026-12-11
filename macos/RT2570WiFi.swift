// RT2570 Wi-Fi — menu bar app for rt2570d.
// Talks to the daemon over its loopback control port (see src/daemon.c), and can start
// the bundled daemon with an administrator prompt.
import AppKit

let controlPort: UInt16 = 47570

// MARK: - Control client

struct Network { let ssid: String; let signal: Int; let channel: Int; let secure: Bool }

enum Daemon {
    /// One request, one reply (lines of tab-separated fields, without the final END). nil = daemon not reachable.
    static func request(_ fields: [String], timeout: Int = 5) -> [[String]]? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 { return nil }
        defer { close(fd) }
        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = controlPort.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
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

func bars(_ dbm: Int) -> Int { dbm >= -60 ? 3 : dbm >= -72 ? 2 : 1 }
func wifiSymbol(_ dbm: Int?) -> String {
    guard let d = dbm else { return "wifi.slash" }
    return ["wifi.slash", "wifi.low", "wifi.medium", "wifi"][bars(d)]   // "wifi" = full strength
}
func rateText(_ units: Int) -> String {
    units == 11 ? "5.5 Mb/s" : "\(units / 2) Mb/s"
}
let rates = [0, 2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108]

// MARK: - App

final class App: NSObject, NSApplicationDelegate, NSMenuDelegate, NSTableViewDataSource, NSTableViewDelegate {
    var item: NSStatusItem!
    var status: [String: String]?           // nil = daemon not running
    var networks: [Network] = []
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
            DispatchQueue.main.async {
                let changed = (s == nil) != (self.status == nil) || s?["state"] != self.status?["state"]
                    || s?["ssid"] != self.status?["ssid"] || s?["rate"] != self.status?["rate"] || s?["signal"] != self.status?["signal"]
                self.status = s
                self.updateIcon(); self.updateWindow()
                if changed, self.menuOpen, let m = self.item.menu { self.rebuild(m) }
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
                if let m = self.item.menu, self.menuOpen { self.rebuild(m) }
            }
        }
    }

    func updateIcon() {
        let sig = connected ? Int(status?["signal"] ?? "") : nil
        let name = status == nil ? "wifi.exclamationmark" : wifiSymbol(sig)
        let img = NSImage(systemSymbolName: name, accessibilityDescription: "RT2570 Wi-Fi")
            ?? NSImage(systemSymbolName: "wifi", accessibilityDescription: "RT2570 Wi-Fi")
        img?.isTemplate = true
        item.button?.image = img
        item.button?.appearsDisabled = !connected
        item.button?.toolTip = status == nil ? "RT2570 driver not running"
            : connected ? "RT2570: \(currentSSID)" : "RT2570: \(status?["state"] ?? "")"
    }

    // MARK: Menu

    var menuOpen = false
    func menuWillOpen(_ m: NSMenu) { menuOpen = true; if !connected { rescan() } }
    func menuDidClose(_ m: NSMenu) { menuOpen = false }
    func menuNeedsUpdate(_ m: NSMenu) { rebuild(m) }

    func rebuild(_ m: NSMenu) {
        m.removeAllItems()
        func header(_ t: String) { let i = NSMenuItem(title: t, action: nil, keyEquivalent: ""); i.isEnabled = false; m.addItem(i) }
        guard let st = status else {
            header("RT2570 Wi-Fi: driver not running")
            m.addItem(.separator())
            add(m, "Start Driver…", #selector(startDriver))
            m.addItem(.separator())
            add(m, "Quit", #selector(quit), key: "q")
            return
        }
        let state = st["state"] ?? ""
        if connected {
            header("Connected to \(currentSSID)")
            header("\(st["signal"] ?? "?") dBm · ch \(st["channel"] ?? "?") · \(rateText(Int(st["rate"] ?? "") ?? 0))\((st["ip"] ?? "").isEmpty ? "" : " · \(st["ip"]!)")")
        } else if state == "connecting" {
            header("Connecting to \(currentSSID)…")
            if let e = st["error"], !e.isEmpty { header(e) }
        } else {
            header("RT2570 Wi-Fi: not connected")
        }
        m.addItem(.separator())
        header(scanning && networks.isEmpty ? "Scanning…" : "Networks")
        var list = networks
        if connected && !list.contains(where: { $0.ssid == currentSSID }) {
            list.insert(Network(ssid: currentSSID, signal: Int(st["signal"] ?? "") ?? -70,
                                channel: Int(st["channel"] ?? "") ?? 0, secure: st["secure"] == "1"), at: 0)
        }
        for n in list.prefix(20) {
            let i = NSMenuItem(title: n.ssid, action: #selector(pick(_:)), keyEquivalent: "")
            i.target = self; i.representedObject = n.ssid
            i.state = (state != "idle" && n.ssid == currentSSID) ? .on : .off
            i.image = NSImage(systemSymbolName: wifiSymbol(n.signal), accessibilityDescription: nil)
            if n.secure { i.toolTip = "WPA2 · ch \(n.channel) · \(n.signal) dBm" }
            else { i.toolTip = "Open · ch \(n.channel) · \(n.signal) dBm" }
            if n.secure { i.title = n.ssid + "  🔒" }
            m.addItem(i)
        }
        if connected { header("Disconnect to scan for other networks") }
        else { add(m, "Scan Again", #selector(scanAgain)) }
        m.addItem(.separator())
        if state != "idle" { add(m, "Disconnect", #selector(disconnect)) }
        let rm = NSMenu()
        let cur = st["rate_mode"] == "manual" ? Int(st["rate"] ?? "") ?? 0 : 0
        for r in rates {
            let i = NSMenuItem(title: r == 0 ? "Automatic" : rateText(r), action: #selector(setRate(_:)), keyEquivalent: "")
            i.target = self; i.tag = r; i.state = r == cur ? .on : .off
            rm.addItem(i)
            if r == 0 { rm.addItem(.separator()) }
        }
        let ri = NSMenuItem(title: "Data Rate", action: nil, keyEquivalent: ""); ri.submenu = rm; m.addItem(ri)
        let om = NSMenu()
        for (key, title) in [("adaptive", "Adjust Rate from Retries"), ("shortpre", "Short Preamble"), ("hwcrypt", "Hardware Encryption")] {
            let i = NSMenuItem(title: title, action: #selector(toggleOption(_:)), keyEquivalent: "")
            i.target = self; i.representedObject = key; i.state = st["opt_" + key] == "1" ? .on : .off
            om.addItem(i)
        }
        om.addItem(.separator())
        let note = NSMenuItem(title: "Experimental. Short Preamble and Hardware Encryption reconnect.", action: nil, keyEquivalent: "")
        note.isEnabled = false; om.addItem(note)
        let oi = NSMenuItem(title: "Speed Options", action: nil, keyEquivalent: ""); oi.submenu = om; m.addItem(oi)
        add(m, "Status Window…", #selector(showWindow))
        m.addItem(.separator())
        add(m, "Stop Driver", #selector(stopDriver))
        add(m, "Quit", #selector(quit), key: "q")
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

    @objc func disconnect() { q.async { _ = Daemon.request(["DISCONNECT"]); DispatchQueue.main.async { self.refresh { self.rescan() } } } }
    @objc func toggleOption(_ s: NSMenuItem) {
        guard let key = s.representedObject as? String else { return }
        let on = s.state == .on ? "0" : "1"
        q.async { _ = Daemon.request(["OPT", key, on]); DispatchQueue.main.async { self.refresh() } }
    }
    @objc func setRate(_ s: NSMenuItem) { let r = s.tag; q.async { _ = Daemon.request(["RATE", String(r)]); DispatchQueue.main.async { self.refresh() } } }

    @objc func startDriver() {
        guard let exe = Bundle.main.path(forAuxiliaryExecutable: "rt2570d") else {
            alert("Driver missing", "rt2570d is not inside the app bundle."); return
        }
        let esc = exe.replacingOccurrences(of: "'", with: "'\\''")
        let cmd = "'\(esc)' >> /var/log/rt2570d.log 2>&1 < /dev/null &"
        let script = "do shell script \"\(cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\" with administrator privileges with prompt \"RT2570 Wi-Fi wants to start the adapter driver.\""
        var err: NSDictionary?
        NSAppleScript(source: script)?.executeAndReturnError(&err)
        if let e = err, (e[NSAppleScript.errorNumber] as? Int) != -128 {
            alert("Could not start the driver", e[NSAppleScript.errorMessage] as? String ?? "\(e)")
        }
        self.refresh(); DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self.refresh { self.rescan() } }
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
            w.title = "RT2570 Wi-Fi"; w.isReleasedWhenClosed = false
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
                v = ["connected": "Connected", "connecting": "Connecting…", "scanning": "Scanning…", "idle": "Not connected"][v] ?? v
                if let e = st["error"], !e.isEmpty { v += " (\(e))" }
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
