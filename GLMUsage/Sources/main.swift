// GLMUsage — macOS menu bar tracker for the GLM Coding Plan quota.
// Shows the 5-hour rolling window and the weekly window as remaining %
// (drains 100 -> 0), with threshold colors, reset times, and a settings window.
// The API key is resolved at runtime from ZCode's local config and never
// written anywhere by this app.

import AppKit
import CryptoKit
import ServiceManagement

// MARK: - Model

struct WindowUsage {
    let label: String          // "5h" or "W"
    var usedPct: Int
    var reset: Date?
}

struct WebSearchUsage {
    var used: Int
    var total: Int
    var reset: Date?
}

struct QuotaSnapshot {
    var level: String?
    var fiveHour: WindowUsage?
    var weekly: WindowUsage?
    var webSearch: WebSearchUsage?
    var fetchedAt: Date
}

enum FetchError: LocalizedError {
    case noKey
    case decryptFailed
    case http(Int)
    case api(String)
    case badResponse

    var errorDescription: String? {
        switch self {
        case .noKey: return "No ZCode API key found (looked in ~/.zcode/v2/credentials.json and ~/.zcode/cli/config.json)"
        case .decryptFailed: return "Could not decrypt the stored credential"
        case .http(let code): return "HTTP \(code) from api.z.ai"
        case .api(let msg): return "API said: \(msg)"
        case .badResponse: return "Unexpected response shape from api.z.ai"
        }
    }
}

// MARK: - Credentials (runtime read, memory only)

enum Credentials {
    static func resolveApiKey() throws -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser

        // Path 1 (handoff spec): ~/.zcode/v2/credentials.json, key ending ":api-key", enc:v1
        if let obj = jsonObject(at: home.appendingPathComponent(".zcode/v2/credentials.json")) {
            if let key = findApiKey(in: obj, depth: 0) {
                return key.hasPrefix("enc:v1:") ? try decrypt(key) : key
            }
        }

        // Path 2 (this machine): ~/.zcode/cli/config.json -> provider options.apiKey
        if let obj = jsonObject(at: home.appendingPathComponent(".zcode/cli/config.json")),
           let providers = obj["provider"] as? [String: Any] {
            for name in ["builtin:zai-coding-plan", "zai"] {
                if let p = providers[name] as? [String: Any],
                   let opts = p["options"] as? [String: Any],
                   let key = opts["apiKey"] as? String, !key.isEmpty {
                    return key.hasPrefix("enc:v1:") ? try decrypt(key) : key
                }
            }
        }
        throw FetchError.noKey
    }

    private static func jsonObject(at url: URL) -> [String: Any]? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    private static func findApiKey(in obj: [String: Any], depth: Int) -> String? {
        if depth > 2 { return nil }
        for (k, v) in obj.sorted(by: { $0.key < $1.key }) {
            if k.hasSuffix(":api-key"), let s = v as? String, !s.isEmpty { return s }
            if let sub = v as? [String: Any], let found = findApiKey(in: sub, depth: depth + 1) { return found }
        }
        return nil
    }

    static func decrypt(_ value: String) throws -> String {
        let envSecret = ProcessInfo.processInfo.environment["ZCODE_CREDENTIAL_SECRET"]?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let secret = envSecret.isEmpty
            ? "zcode-credential-fallback:\("darwin"):\(FileManager.default.homeDirectoryForCurrentUser.path):\(NSUserName())"
            : envSecret
        let key = SymmetricKey(data: SHA256.hash(data: Data(secret.utf8)))
        let parts = value.dropFirst("enc:v1:".count).split(separator: ".").map { Data(base64URLEncoded: String($0)) }
        guard parts.count == 3, let iv = parts[0], let tag = parts[1], let ct = parts[2] else {
            throw FetchError.decryptFailed
        }
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: ct, tag: tag)
        let plain = try AES.GCM.open(box, using: key)
        return String(decoding: plain, as: UTF8.self)
    }
}

extension Data {
    init?(base64URLEncoded s: String) {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        self.init(base64Encoded: t)
    }
}

// MARK: - API

enum QuotaAPI {
    static let endpoint = URL(string: "https://api.z.ai/api/monitor/usage/quota/limit")!

    static func fetch(key: String) async throws -> QuotaSnapshot {
        var req = URLRequest(url: endpoint)
        req.httpMethod = "GET"
        req.setValue("Bearer \(key)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.timeoutInterval = 15
        let (data, response): (Data, URLResponse)
        do { (data, response) = try await URLSession.shared.data(for: req) }
        catch { throw error }
        guard let http = response as? HTTPURLResponse else { throw FetchError.badResponse }
        guard http.statusCode == 200 else { throw FetchError.http(http.statusCode) }
        return try parse(data)
    }

    // Handles both TOKENS_LIMIT (percentage = % used, no usage/currentValue)
    // and CREDIT_LIMIT (usage = budget, currentValue = used) schema variants.
    static func parse(_ data: Data) throws -> QuotaSnapshot {
        guard let wrapper = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw FetchError.badResponse
        }
        let success = (wrapper["success"] as? Bool) ?? ((wrapper["code"] as? Int) == 200)
        guard success, let payload = wrapper["data"] as? [String: Any] else {
            throw FetchError.api((wrapper["msg"] as? String) ?? "not successful")
        }
        var snap = QuotaSnapshot(level: payload["level"] as? String, fetchedAt: Date())
        guard let limits = payload["limits"] as? [[String: Any]] else { throw FetchError.badResponse }
        for l in limits {
            let unit = (l["unit"] as? NSNumber)?.intValue ?? -1
            let number = (l["number"] as? NSNumber)?.intValue ?? -1
            let resetMs = (l["nextResetTime"] as? NSNumber)?.doubleValue
            let reset = resetMs.map { Date(timeIntervalSince1970: $0 / 1000) }
            if unit == 3 && number == 5 {
                if let used = usedPct(l) { snap.fiveHour = WindowUsage(label: "5h", usedPct: used, reset: reset) }
            } else if unit == 6 && number == 1 {
                if let used = usedPct(l) { snap.weekly = WindowUsage(label: "W", usedPct: used, reset: reset) }
            } else if unit == 5 {
                let used = (l["currentValue"] as? NSNumber)?.intValue ?? 0
                let total = (l["usage"] as? NSNumber)?.intValue ?? 0
                snap.webSearch = WebSearchUsage(used: used, total: total, reset: reset)
            }
        }
        guard snap.fiveHour != nil || snap.weekly != nil else { throw FetchError.badResponse }
        return snap
    }

    private static func usedPct(_ l: [String: Any]) -> Int? {
        if let p = (l["percentage"] as? NSNumber)?.doubleValue {
            return Int(p.rounded())
        }
        if let total = (l["usage"] as? NSNumber)?.doubleValue, total > 0,
           let used = (l["currentValue"] as? NSNumber)?.doubleValue {
            return Int((used / total * 100).rounded())
        }
        return nil
    }
}

// MARK: - Formatting

enum Fmt {
    // "4.9h" / "6.1d", "5.8h" under a day, "35m" under an hour.
    // wholeDays: weekly display rounds up to whole days ("5d").
    static func compactDuration(_ date: Date, wholeDays: Bool = false) -> String {
        let sec = date.timeIntervalSinceNow
        guard sec > 0 else { return "0m" }
        if sec >= 86_400 {
            return wholeDays ? String(format: "%.0fd", (sec / 86_400).rounded()) : String(format: "%.1fd", sec / 86_400)
        }
        if sec >= 3_600 {
            return String(format: "%.1fh", sec / 3_600)
        }
        return "\(Int((sec / 60).rounded()))m"
    }

    static func weekday(_ date: Date) -> String {
        let df = DateFormatter()
        df.dateFormat = "EEE"
        return df.string(from: date)
    }

    static func shortReset(_ date: Date) -> String {
        let df = DateFormatter()
        if date.timeIntervalSinceNow < 24 * 3600 {
            df.dateFormat = "HH:mm"
            df.locale = Locale(identifier: "en_US_POSIX")
        } else {
            df.dateFormat = "EEE"
        }
        return df.string(from: date)
    }

    static func fullReset(_ date: Date) -> String {
        let df = DateFormatter()
        df.dateFormat = "EEE d MMM HH:mm"
        df.locale = Locale(identifier: "en_US_POSIX")
        return df.string(from: date)
    }
}

// MARK: - Settings (UserDefaults, no secrets)

enum Settings {
    static let d = UserDefaults.standard

    static func registerDefaults() {
        d.register(defaults: [
            "mode": "remaining",
            "warnThreshold": 67,
            "critThreshold": 34,
            "refreshInterval": 60,
            "showResetTimes": true,
            "donutMode": false,
        ])
    }

    static var mode: String {
        get { d.string(forKey: "mode") ?? "remaining" }
        set { d.set(newValue, forKey: "mode") }
    }
    static var warnThreshold: Int {
        get { d.integer(forKey: "warnThreshold") }
        set { d.set(newValue, forKey: "warnThreshold") }
    }
    static var critThreshold: Int {
        get { d.integer(forKey: "critThreshold") }
        set { d.set(newValue, forKey: "critThreshold") }
    }
    static var refreshInterval: Int {
        get { max(60, d.integer(forKey: "refreshInterval")) }
        set { d.set(max(60, newValue), forKey: "refreshInterval") }
    }
    static var showResetTimes: Bool {
        get { d.bool(forKey: "showResetTimes") }
        set { d.set(newValue, forKey: "showResetTimes") }
    }
    static var donutMode: Bool {
        get { d.bool(forKey: "donutMode") }
        set { d.set(newValue, forKey: "donutMode") }
    }

    static func color(forRemaining pct: Int) -> NSColor {
        if pct <= critThreshold { return .systemRed }
        if pct <= warnThreshold { return .systemOrange }
        return .systemGreen
    }
}

// MARK: - Settings window

final class SettingsPanelController: NSObject {
    var onChange: (() -> Void)?
    private var window: NSWindow?
    private let modePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let warnSlider = NSSlider(value: 67, minValue: 20, maxValue: 95, target: nil, action: nil)
    private let critSlider = NSSlider(value: 34, minValue: 5, maxValue: 70, target: nil, action: nil)
    private let warnLabel = NSTextField(labelWithString: "")
    private let critLabel = NSTextField(labelWithString: "")
    private let refreshPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let resetCheck = NSButton(checkboxWithTitle: "Show reset times in the menu bar", target: nil, action: nil)
    private let donutCheck = NSButton(checkboxWithTitle: "Donut indicators (ring fill = remaining)", target: nil, action: nil)
    private let loginCheck = NSButton(checkboxWithTitle: "Launch at login", target: nil, action: nil)

    func show() {
        if let w = window {
            syncFromSettings()
            w.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        buildWindow()
        syncFromSettings()
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func buildWindow() {
        modePopup.addItems(withTitles: ["Remaining — drains 100% → 0%", "Used — fills 0% → 100%"])
        modePopup.target = self
        modePopup.action = #selector(apply(_:))

        for s in [warnSlider, critSlider] {
            s.isContinuous = true
            s.target = self
            s.action = #selector(apply(_:))
        }

        refreshPopup.addItems(withTitles: ["Refresh every 1 min", "Refresh every 2 min", "Refresh every 5 min", "Refresh every 10 min"])
        refreshPopup.target = self
        refreshPopup.action = #selector(apply(_:))

        for c in [resetCheck, donutCheck] {
            c.target = self
            c.action = #selector(apply(_:))
        }
        loginCheck.target = self
        loginCheck.action = #selector(toggleLogin(_:))

        func row(_ views: [NSView]) -> NSStackView {
            let s = NSStackView(views: views)
            s.orientation = .horizontal
            s.alignment = .centerY
            s.spacing = 8
            return s
        }
        let stack = NSStackView(views: [
            row([NSTextField(labelWithString: "Display"), modePopup]),
            row([NSTextField(labelWithString: "Warn at"), warnSlider, warnLabel]),
            row([NSTextField(labelWithString: "Critical at"), critSlider, critLabel]),
            refreshPopup,
            resetCheck,
            donutCheck,
            loginCheck,
            NSTextField(wrappingLabelWithString: "Key is read fresh from ZCode's config at every refresh.\nIt is never stored or logged by GLMUsage."),
        ])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)
        for v in stack.arrangedSubviews { v.translatesAutoresizingMaskIntoConstraints = false }
        warnSlider.widthAnchor.constraint(equalToConstant: 150).isActive = true
        critSlider.widthAnchor.constraint(equalToConstant: 150).isActive = true
        modePopup.widthAnchor.constraint(equalToConstant: 240).isActive = true

        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 300),
                         styleMask: [.titled, .closable], backing: .buffered, defer: false)
        w.title = "GLMUsage Settings"
        w.isReleasedWhenClosed = false
        w.contentView = stack
        window = w
    }

    private func syncFromSettings() {
        modePopup.selectItem(at: Settings.mode == "used" ? 1 : 0)
        warnSlider.integerValue = Settings.warnThreshold
        critSlider.integerValue = Settings.critThreshold
        let intervals = [60, 120, 300, 600]
        let idx = intervals.firstIndex(of: Settings.refreshInterval) ?? 0
        refreshPopup.selectItem(at: idx)
        resetCheck.state = Settings.showResetTimes ? .on : .off
        donutCheck.state = Settings.donutMode ? .on : .off
        if #available(macOS 13.0, *) {
            loginCheck.isEnabled = true
            loginCheck.state = SMAppService.mainApp.status == .enabled ? .on : .off
        } else {
            loginCheck.isEnabled = false
        }
        refreshSliderLabels()
    }

    private func refreshSliderLabels() {
        warnLabel.stringValue = "≤ \(warnSlider.integerValue)% left"
        critLabel.stringValue = "≤ \(critSlider.integerValue)% left"
    }

    @objc private func apply(_ sender: Any?) {
        var warn = warnSlider.integerValue
        var crit = critSlider.integerValue
        if warn <= crit { warn = crit + 1 }
        if crit >= warn { crit = warn - 1 }
        Settings.mode = modePopup.indexOfSelectedItem == 1 ? "used" : "remaining"
        Settings.warnThreshold = min(warn, 95)
        Settings.critThreshold = max(crit, 5)
        let intervals = [60, 120, 300, 600]
        Settings.refreshInterval = intervals[refreshPopup.indexOfSelectedItem]
        Settings.showResetTimes = resetCheck.state == .on
        Settings.donutMode = donutCheck.state == .on
        refreshSliderLabels()
        onChange?()
    }

    @objc private func toggleLogin(_ sender: Any?) {
        guard #available(macOS 13.0, *) else { return }
        let svc = SMAppService.mainApp
        do {
            if loginCheck.state == .on {
                if svc.status != .enabled { try svc.register() }
            } else {
                if svc.status == .enabled { try svc.unregister() }
            }
        } catch {
            loginCheck.state = svc.status == .enabled ? .on : .off
        }
    }
}

// MARK: - Menu bar app

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private let menu = NSMenu()
    private let settingsPanel = SettingsPanelController()
    private var snapshot: QuotaSnapshot?
    private var lastError: String?
    private var inFlight = false
    private var timer: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        Settings.registerDefaults()
        settingsPanel.onChange = { [weak self] in self?.settingsChanged() }

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        guard let button = statusItem.button else { return }
        button.toolTip = "GLM Coding Plan usage — click for details"

        menu.delegate = self
        statusItem.menu = menu          // any click opens the menu
        render()

        fetchAndRender()
        scheduleTimer()
    }

    private func scheduleTimer() {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: TimeInterval(Settings.refreshInterval), repeats: true) { [weak self] _ in
            self?.fetchAndRender()
        }
    }

    private func settingsChanged() {
        scheduleTimer()
        render()
    }

    private func fetchAndRender() {
        guard !inFlight else { return }
        inFlight = true
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.inFlight = false }
            do {
                let key = try Credentials.resolveApiKey()
                self.snapshot = try await QuotaAPI.fetch(key: key)
                self.lastError = nil
                self.debugLog("fetch ok level=\(self.snapshot?.level ?? "?")")
            } catch {
                self.lastError = error.localizedDescription
                self.debugLog("fetch failed: \(self.lastError ?? "?")")
            }
            self.render()
        }
    }

    @objc private func refreshNow(_ sender: Any?) {
        fetchAndRender()
    }

    @objc private func flipMode(_ sender: Any?) {
        Settings.mode = Settings.mode == "remaining" ? "used" : "remaining"
        render()
    }

    @objc private func openSettings(_ sender: Any?) {
        settingsPanel.show()
    }

    @objc private func quit(_ sender: Any?) {
        NSApp.terminate(nil)
    }

    // MARK: rendering

    private var isStale: Bool {
        guard let s = snapshot else { return true }
        return Date().timeIntervalSince(s.fetchedAt) > 15 * 60
    }

    private func segments(_ s: QuotaSnapshot) -> [(head: String, remaining: Int)] {
        var out: [(String, Int)] = []
        if let w = s.fiveHour { out.append((barHead(w), 100 - w.usedPct)) }
        if let w = s.weekly { out.append((barHead(w), 100 - w.usedPct)) }
        return out
    }

    private func segText(_ seg: (head: String, remaining: Int)) -> String {
        let shown = Settings.mode == "remaining" ? seg.remaining : 100 - seg.remaining
        return "\(seg.head) \(shown)%"
    }

    // Head shown instead of the plain label when time info is on:
    // 5h window counts down ("4.9h"), weekly shows days ("6.1d").
    private func barHead(_ w: WindowUsage) -> String {
        let head: String
        if !Settings.showResetTimes {
            head = w.label
        } else if w.label == "5h" {
            // Rolling window: count down to when quota starts returning.
            if let reset = w.reset, reset.timeIntervalSinceNow > 0 {
                head = Fmt.compactDuration(reset)
            } else {
                head = w.label
            }
        } else {
            head = w.reset.map { Fmt.compactDuration($0, wholeDays: true) } ?? w.label
        }
        return head
    }

    private func debugLog(_ message: String) {
        guard ProcessInfo.processInfo.environment["GLMUSAGE_DEBUG"] == "1" else { return }
        NSLog("%@", "GLMUSAGE \(message)")
    }

    private func render() {
        guard let button = statusItem.button else { return }
        defer { button.needsDisplay = true }

        guard let s = snapshot else {
            button.image = nil
            let text = lastError == nil ? "GLM…" : "GLM ⚠︎"
            button.attributedTitle = attributed(text, color: .secondaryLabelColor)
            button.toolTip = lastError ?? "Fetching GLM Coding Plan usage…"
            return
        }

        let segs = segments(s)
        if Settings.donutMode {
            button.attributedTitle = NSAttributedString()
            button.image = donutImage(segs: segs)
            debugLog("DONUT heads=\(segs.map { $0.head }.joined(separator: ",")) remaining=\(segs.map { String($0.remaining) }.joined(separator: ",")) mode=\(Settings.mode)")
        } else {
            button.image = nil
            let attr = NSMutableAttributedString()
            let color: NSColor = isStale ? .secondaryLabelColor : .labelColor
            for (i, seg) in segs.enumerated() {
                if i > 0 {
                    attr.append(attributed(" · ", color: .secondaryLabelColor))
                }
                attr.append(attributed(segText(seg), color: Settings.color(forRemaining: seg.remaining)))
            }
            if attr.length == 0 { attr.append(attributed("GLM –", color: color)) }
            button.attributedTitle = attr
            debugLog("BAR text='\(segs.map { segText($0) }.joined(separator: " · "))' colors=\(segs.map { colorName(Settings.color(forRemaining: $0.remaining)) }.joined(separator: ","))) mode=\(Settings.mode)")
        }
        button.toolTip = tooltip(s)
    }

    private func colorName(_ c: NSColor) -> String {
        c == .systemRed ? "red" : c == .systemOrange ? "orange" : c == .systemGreen ? "green" : "other"
    }

    private func attributed(_ text: String, color: NSColor) -> NSAttributedString {
        NSAttributedString(string: text, attributes: [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .medium),
            .foregroundColor: color,
        ])
    }

    private func tooltip(_ s: QuotaSnapshot) -> String {
        var lines: [String] = []
        if let w = s.fiveHour {
            lines.append("5h window: \(100 - w.usedPct)% left (\(w.usedPct)% used)" + (w.reset.map { " · resets " + Fmt.fullReset($0) } ?? ""))
        }
        if let w = s.weekly {
            lines.append("Weekly: \(100 - w.usedPct)% left (\(w.usedPct)% used)" + (w.reset.map { " · resets " + Fmt.fullReset($0) } ?? ""))
        }
        if let ws = s.webSearch {
            lines.append("Web search: \(ws.used)/\(ws.total) used" + (ws.reset.map { " · resets " + Fmt.fullReset($0) } ?? ""))
        }
        if let level = s.level { lines.append("Plan: \(level)") }
        if let err = lastError { lines.append("Last error: \(err)") }
        return lines.joined(separator: "\n")
    }

    // MARK: menu

    func menuWillOpen(_ menu: NSMenu) {
        rebuildMenu()
    }

    private func rebuildMenu() {
        menu.removeAllItems()
        let s = snapshot
        var header = "GLM Coding Plan"
        if let level = s?.level { header += " · \(level)" }
        let title = NSMenuItem(title: header, action: nil, keyEquivalent: "")
        title.isEnabled = false
        menu.addItem(title)

        if let s {
            func detail(_ name: String, _ w: WindowUsage) -> String {
                var t = "\(name): \(w.usedPct)% used · \(100 - w.usedPct)% left"
                if let r = w.reset { t += " · resets \(Fmt.fullReset(r))" }
                return t
            }
            if let w = s.fiveHour { let i = NSMenuItem(title: detail("5h window", w), action: nil, keyEquivalent: ""); i.isEnabled = false; menu.addItem(i) }
            if let w = s.weekly { let i = NSMenuItem(title: detail("Weekly", w), action: nil, keyEquivalent: ""); i.isEnabled = false; menu.addItem(i) }
            if let ws = s.webSearch {
                var t = "Web search: \(ws.used)/\(ws.total) used"
                if let r = ws.reset { t += " · resets \(Fmt.fullReset(r))" }
                let i = NSMenuItem(title: t, action: nil, keyEquivalent: ""); i.isEnabled = false; menu.addItem(i)
            }
            let updated = NSMenuItem(title: "Updated \(Fmt.shortReset(s.fetchedAt))", action: nil, keyEquivalent: "")
            updated.isEnabled = false
            menu.addItem(updated)
        } else {
            let i = NSMenuItem(title: lastError ?? "Loading…", action: nil, keyEquivalent: "")
            i.isEnabled = false
            menu.addItem(i)
        }

        menu.addItem(.separator())
        let flip = NSMenuItem(title: Settings.mode == "remaining" ? "Show used instead" : "Show remaining instead",
                              action: #selector(flipMode(_:)), keyEquivalent: "f")
        flip.target = self
        menu.addItem(flip)
        let refresh = NSMenuItem(title: "Refresh now", action: #selector(refreshNow(_:)), keyEquivalent: "r")
        refresh.target = self
        menu.addItem(refresh)
        let settings = NSMenuItem(title: "Settings…", action: #selector(openSettings(_:)), keyEquivalent: ",")
        settings.target = self
        menu.addItem(settings)
        if #available(macOS 13.0, *) {
            let login = NSMenuItem(title: "Launch at login", action: #selector(toggleLoginMenu(_:)), keyEquivalent: "")
            login.target = self
            login.state = SMAppService.mainApp.status == .enabled ? .on : .off
            menu.addItem(login)
        }
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit GLMUsage", action: #selector(quit(_:)), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)
    }

    @objc private func toggleLoginMenu(_ sender: NSMenuItem) {
        guard #available(macOS 13.0, *) else { return }
        let svc = SMAppService.mainApp
        do {
            if svc.status == .enabled { try svc.unregister() } else { try svc.register() }
            sender.state = svc.status == .enabled ? .on : .off
        } catch { /* keep previous state */ }
    }

    // MARK: donut image

    private func donutImage(segs: [(head: String, remaining: Int)]) -> NSImage {
        let d: CGFloat = 14
        let gap: CGFloat = 6
        let captionSpace: CGFloat = 10
        let captionFont = NSFont.systemFont(ofSize: 7.5)
        let captions = segs.map {
            NSAttributedString(string: $0.head, attributes: [.font: captionFont, .foregroundColor: NSColor.labelColor])
        }
        let cellWidths = captions.map { max(d + 2, $0.size().width.rounded(.up) + 2) }
        let width = cellWidths.reduce(0, +) + CGFloat(max(0, segs.count - 1)) * gap + 2
        let height = d + captionSpace + 1
        let img = NSImage(size: NSSize(width: width, height: height), flipped: false) { _ in
            var x: CGFloat = 1
            for (i, seg) in segs.enumerated() {
                let cw = cellWidths[i]
                let rect = NSRect(x: x + (cw - d) / 2, y: captionSpace, width: d, height: d)
                // Base ring in the health color (dim), so an empty meter never looks broken.
                let ring = NSBezierPath(ovalIn: rect.insetBy(dx: 1.25, dy: 1.25))
                ring.lineWidth = 2.5
                Settings.color(forRemaining: seg.remaining).withAlphaComponent(0.3).setStroke()
                ring.stroke()
                // Arc length follows the display mode; color always tracks % remaining.
                let frac = Settings.mode == "used"
                    ? Double(100 - seg.remaining) / 100
                    : Double(seg.remaining) / 100
                if frac > 0.995 {
                    // A full 360° appendArc collapses to zero length — stroke an oval instead.
                    let full = NSBezierPath(ovalIn: rect.insetBy(dx: 1.25, dy: 1.25))
                    full.lineWidth = 2.5
                    Settings.color(forRemaining: seg.remaining).setStroke()
                    full.stroke()
                } else if frac > 0.01 {
                    let arc = NSBezierPath()
                    let center = NSPoint(x: rect.midX, y: rect.midY)
                    let r = rect.width / 2 - 1.25
                    // Clockwise fill from 12 o'clock: decreasing angle in AppKit coords.
                    arc.appendArc(withCenter: center, radius: r, startAngle: 90,
                                  endAngle: 90 - 360 * frac, clockwise: true)
                    arc.lineWidth = 2.5
                    arc.lineCapStyle = .round
                    Settings.color(forRemaining: seg.remaining).setStroke()
                    arc.stroke()
                }
                let cs = captions[i].size()
                captions[i].draw(at: NSPoint(x: x + (cw - cs.width) / 2, y: captionSpace - cs.height + 1))
                x += cw + gap
            }
            return true
        }
        img.isTemplate = false
        return img
    }
}

// MARK: - CLI helpers (--dump for verification, prints usage only, never the key)

enum Cli {
    static func handle(args: [String]) -> Bool {
        guard let idx = args.firstIndex(of: "--fixture") ?? args.firstIndex(of: "--dump") else { return false }
        do {
            let snap: QuotaSnapshot
            if args[idx] == "--fixture" {
                guard idx + 1 < args.count, let data = FileManager.default.contents(atPath: args[idx + 1]) else {
                    fputs("fixture file missing\n", stderr); exit(2)
                }
                snap = try QuotaAPI.parse(data)
            } else {
                let key = try Credentials.resolveApiKey()
                var req = URLRequest(url: QuotaAPI.endpoint)
                req.setValue("Bearer \(key)", forHTTPHeaderField: "Authorization")
                req.setValue("application/json", forHTTPHeaderField: "Accept")
                req.timeoutInterval = 15
                let sem = DispatchSemaphore(value: 0)
                nonisolated(unsafe) var box: Result<Data, Error>?
                URLSession.shared.dataTask(with: req) { data, _, error in
                    if let data { box = .success(data) } else if let error { box = .failure(error) }
                    sem.signal()
                }.resume()
                sem.wait()
                switch box {
                case .success(let data): snap = try QuotaAPI.parse(data)
                case .failure(let e): throw e
                case nil: throw FetchError.badResponse
                }
            }
            var windows: [[String: Any]] = []
            for w in [snap.fiveHour, snap.weekly].compactMap({ $0 }) {
                var e: [String: Any] = ["name": w.label, "used": w.usedPct, "remaining": 100 - w.usedPct]
                if let r = w.reset { e["resets"] = Fmt.fullReset(r) }
                windows.append(e)
            }
            let out: [String: Any] = [
                "level": snap.level ?? NSNull(),
                "windows": windows,
                "webSearch": snap.webSearch.map { ["used": $0.used, "total": $0.total] } ?? NSNull(),
                "fetchedAt": ISO8601DateFormatter().string(from: snap.fetchedAt),
            ]
            let d = try JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys])
            print(String(decoding: d, as: UTF8.self))
        } catch {
            fputs("error: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
        exit(0)
    }
}

// MARK: - main

_ = Cli.handle(args: CommandLine.arguments)   // exits if --dump/--fixture
let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)      // no Dock icon
app.run()
