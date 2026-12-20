// GLMUsage — macOS menu bar tracker for the GLM Coding Plan quota.
// Shows the 5-hour rolling window and the weekly window as donut rings
// (ring fill follows remaining or used %), with reset countdown captions,
// threshold colors, and a settings window.
// The credential is resolved at runtime from ZCode's local stores — the
// OAuth access token the CLI itself authenticates with, or a static API
// key as fallback — and is never written anywhere by this app.

import AppKit
import CryptoKit
import Security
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
    case oauth(String)
    case http(Int)
    case api(String)
    case badResponse

    var errorDescription: String? {
        switch self {
        case .noKey: return "No ZCode API key found (looked in ~/.zcode/v2/credentials.json and ~/.zcode/cli/config.json)"
        case .decryptFailed: return "Could not decrypt the stored credential"
        case .oauth(let why): return "ZCode OAuth token unreadable: \(why)"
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

        // Path 0 (what ZCode itself authenticates with since Nov 2026): OAuth
        // access token in credentials.json, enc:v2:os: — AES-256-GCM under a
        // random key held in the login Keychain. Survives re-login and token
        // refresh: the CLI rewrites the token, the keychain key stays.
        var oauthNote: String?
        if let obj = jsonObject(at: home.appendingPathComponent(".zcode/v2/credentials.json")),
           let raw = obj["oauth:zai:access_token"] as? String, raw.hasPrefix("enc:v2:") {
            do {
                return try resolveOAuthToken(raw)
            } catch let e as FetchError {
                oauthNote = e.errorDescription
            } catch {
                oauthNote = String(describing: error)
            }
        }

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
        if let note = oauthNote { throw FetchError.oauth(note) }
        throw FetchError.noKey
    }

    // ZCode CLI OAuth token: `enc:v2:os:<key-id>:<iv>.<tag>.<ct>` with base64url
    // parts. The AES-256 key is the base64url text of the generic password with
    // service "ZCode Credential Encryption" in the user's login Keychain.
    // Only the os: source is supported; env:-sourced credentials fall through
    // to the static-key paths.
    private static func resolveOAuthToken(_ raw: String) throws -> String {
        func fail(_ why: String) throws -> Never { throw FetchError.oauth(why) }
        let head = raw.dropFirst("enc:v2:".count).split(separator: ":", maxSplits: 2)
        guard head.count == 3, head[0] == "os" else {
            try fail("unsupported credential source (enc:v2:\(head.first ?? "?"))")
        }
        let parts = head[2].split(separator: ".").map { Data(base64URLEncoded: String($0)) }
        guard parts.count == 3, let iv = parts[0], let tag = parts[1], let ct = parts[2] else {
            try fail("malformed enc:v2:os: payload")
        }
        guard let keyData = keychainSecret() else {
            try fail("login Keychain item \"ZCode Credential Encryption\" unreadable (denied or missing)")
        }
        let key = SymmetricKey(data: keyData)
        guard let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: ct, tag: tag),
              let plain = try? AES.GCM.open(box, using: key) else {
            try fail("token did not decrypt with the keychain key")
        }
        let token = String(decoding: plain, as: UTF8.self)
        if token.isEmpty { try fail("token decrypted empty") }
        return token
    }

    private static func keychainSecret() -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "ZCode Credential Encryption",
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else {
            return nil
        }
        let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return Data(base64URLEncoded: text)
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
            "paceWarn": 100,
            "paceCrit": 200,
            "refreshInterval": 60,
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
    // Weekly pace multipliers: green ends at paceWarn % of the expected pace,
    // red starts past paceCrit % (100% = exactly on pace).
    static var paceWarn: Int {
        get { d.integer(forKey: "paceWarn") }
        set { d.set(min(max(newValue, 50), 150), forKey: "paceWarn") }
    }
    static var paceCrit: Int {
        get { d.integer(forKey: "paceCrit") }
        set { d.set(min(max(newValue, 100), 300), forKey: "paceCrit") }
    }

    static func color(forRemaining pct: Int) -> NSColor {
        if pct <= critThreshold { return .systemRed }
        if pct <= warnThreshold { return .systemOrange }
        return .systemGreen
    }

    // Whole days (min 1, max 7) elapsed since the weekly window started,
    // counted from its reset time minus 7 days.
    static func elapsedWholeDays(weeklyReset: Date?, now: Date = Date()) -> Int? {
        guard let reset = weeklyReset else { return nil }
        let weekStart = reset.addingTimeInterval(-7 * 86_400)
        let days = now.timeIntervalSince(weekStart) / 86_400
        return min(7, max(1, Int(days.rounded(.up))))
    }

    static func pacePercent(usedPct: Int, weeklyReset: Date?) -> Int? {
        guard let days = elapsedWholeDays(weeklyReset: weeklyReset) else { return nil }
        let expected = Double(days) / 7 * 100
        return Int((Double(usedPct) / expected * 100).rounded())
    }

    static func paceColor(usedPct: Int, weeklyReset: Date?) -> NSColor {
        guard let pace = pacePercent(usedPct: usedPct, weeklyReset: weeklyReset) else {
            return color(forRemaining: 100 - usedPct)   // no reset info: old behavior
        }
        if pace > paceCrit { return .systemRed }
        if pace > paceWarn { return .systemOrange }
        return .systemGreen
    }
}

// MARK: - Dual-knob threshold slider
// One track, two knobs: the left knob marks where green ends,
// the right knob where yellow ends. Left is 100% remaining, right is 0%.

final class DualKnobSlider: NSView {
    var target: AnyObject?
    var action: Selector?
    var showsUsed = false { didSet { needsDisplay = true } }

    private var _warn = 67
    private var _crit = 34
    private var draggingWarn = true

    private let knobD: CGFloat = 16
    private let trackH: CGFloat = 8
    private let trackY: CGFloat = 10

    var warnValue: Int {                      // where green ends
        get { _warn }
        set { _warn = min(max(newValue, _crit + 1), 95); needsDisplay = true }
    }
    var critValue: Int {                      // where yellow ends
        get { _crit }
        set { _crit = min(max(newValue, 5), _warn - 1); needsDisplay = true }
    }

    override var intrinsicContentSize: NSSize { NSSize(width: 280, height: 36) }

    private var track: NSRect {
        NSRect(x: knobD / 2, y: trackY, width: bounds.width - knobD, height: trackH)
    }
    private func x(for value: Int) -> CGFloat {
        track.minX + track.width * CGFloat(100 - value) / 100
    }
    private func value(atX px: CGFloat) -> Int {
        100 - Int((px - track.minX) / track.width * 100 + 0.5)
    }

    override func draw(_ dirtyRect: NSRect) {
        let t = track
        NSGraphicsContext.current?.saveGraphicsState()
        NSBezierPath(roundedRect: t, xRadius: trackH / 2, yRadius: trackH / 2).addClip()
        // left→right: green warn…100, yellow crit…warn, red 0…crit
        NSColor.systemGreen.setFill()
        NSRect(x: t.minX, y: t.minY, width: x(for: _warn) - t.minX, height: trackH).fill()
        NSColor.systemOrange.setFill()
        NSRect(x: x(for: _warn), y: t.minY, width: x(for: _crit) - x(for: _warn), height: trackH).fill()
        NSColor.systemRed.setFill()
        NSRect(x: x(for: _crit), y: t.minY, width: t.maxX - x(for: _crit), height: trackH).fill()
        NSGraphicsContext.current?.restoreGraphicsState()

        for (value, active) in [(_warn, draggingWarn), (_crit, !draggingWarn)] {
            let cx = x(for: value)
            let knob = NSRect(x: cx - knobD / 2, y: trackY + trackH / 2 - knobD / 2,
                              width: knobD, height: knobD)
            NSColor.controlBackgroundColor.setFill()
            NSBezierPath(ovalIn: knob).fill()
            active ? NSColor.controlAccentColor.setStroke()
                   : NSColor.separatorColor.setStroke()
            let ring = NSBezierPath(ovalIn: knob)
            ring.lineWidth = active ? 2 : 1
            ring.stroke()
            // Boundaries are stored as % remaining; in used mode show the complement.
            let text = showsUsed ? "\(100 - value)% used" : "\(value)% left"
            let label = NSAttributedString(string: text, attributes: [
                .font: NSFont.systemFont(ofSize: 8.5),
                .foregroundColor: NSColor.secondaryLabelColor,
            ])
            label.draw(at: NSPoint(x: cx - label.size().width / 2, y: trackY + trackH + 4))
        }
    }

    override func mouseDown(with event: NSEvent) {
        let p = convert(event.locationInWindow, from: nil)
        guard abs(p.y - (trackY + trackH / 2)) < 16 else { return }
        draggingWarn = abs(p.x - x(for: _warn)) <= abs(p.x - x(for: _crit))
        moveTo(p.x)
    }

    override func mouseDragged(with event: NSEvent) {
        moveTo(convert(event.locationInWindow, from: nil).x)
    }

    private func moveTo(_ px: CGFloat) {
        let v = min(max(value(atX: px), 0), 100)
        if draggingWarn { warnValue = v } else { critValue = v }
        needsDisplay = true
        if let a = action { NSApp.sendAction(a, to: target, from: self) }
    }
}

// MARK: - Pace threshold slider
// Same two-knob track, for the weekly pace multipliers: the left knob is
// where green ends (100% = exactly on pace), the right where red starts.

final class PaceSlider: NSView {
    var target: AnyObject?
    var action: Selector?

    private var _warn = 100    // pace % where green ends
    private var _crit = 200    // pace % where red starts
    private var draggingWarn = true

    private let knobD: CGFloat = 16
    private let trackH: CGFloat = 8
    private let trackY: CGFloat = 10
    private let scaleMax = 300

    var warnValue: Int {
        get { _warn }
        set { _warn = min(max(newValue, 50), _crit - 1); needsDisplay = true }
    }
    var critValue: Int {
        get { _crit }
        set { _crit = min(max(newValue, _warn + 1), scaleMax); needsDisplay = true }
    }

    override var intrinsicContentSize: NSSize { NSSize(width: 280, height: 36) }

    private var track: NSRect {
        NSRect(x: knobD / 2, y: trackY, width: bounds.width - knobD, height: trackH)
    }
    private func x(for value: Int) -> CGFloat {
        track.minX + track.width * CGFloat(value) / CGFloat(scaleMax)
    }
    private func value(atX px: CGFloat) -> Int {
        Int((px - track.minX) / track.width * CGFloat(scaleMax) + 0.5)
    }

    override func draw(_ dirtyRect: NSRect) {
        let t = track
        NSGraphicsContext.current?.saveGraphicsState()
        NSBezierPath(roundedRect: t, xRadius: trackH / 2, yRadius: trackH / 2).addClip()
        NSColor.systemGreen.setFill()
        NSRect(x: t.minX, y: t.minY, width: x(for: _warn) - t.minX, height: trackH).fill()
        NSColor.systemOrange.setFill()
        NSRect(x: x(for: _warn), y: t.minY, width: x(for: _crit) - x(for: _warn), height: trackH).fill()
        NSColor.systemRed.setFill()
        NSRect(x: x(for: _crit), y: t.minY, width: t.maxX - x(for: _crit), height: trackH).fill()
        NSGraphicsContext.current?.restoreGraphicsState()

        for (value, active) in [(_warn, draggingWarn), (_crit, !draggingWarn)] {
            let cx = x(for: value)
            let knob = NSRect(x: cx - knobD / 2, y: trackY + trackH / 2 - knobD / 2,
                              width: knobD, height: knobD)
            NSColor.controlBackgroundColor.setFill()
            NSBezierPath(ovalIn: knob).fill()
            active ? NSColor.controlAccentColor.setStroke()
                   : NSColor.separatorColor.setStroke()
            let ring = NSBezierPath(ovalIn: knob)
            ring.lineWidth = active ? 2 : 1
            ring.stroke()
            let label = NSAttributedString(string: "\(value)%", attributes: [
                .font: NSFont.systemFont(ofSize: 8.5),
                .foregroundColor: NSColor.secondaryLabelColor,
            ])
            label.draw(at: NSPoint(x: cx - label.size().width / 2, y: trackY + trackH + 4))
        }
    }

    override func mouseDown(with event: NSEvent) {
        let p = convert(event.locationInWindow, from: nil)
        guard abs(p.y - (trackY + trackH / 2)) < 16 else { return }
        draggingWarn = abs(p.x - x(for: _warn)) <= abs(p.x - x(for: _crit))
        moveTo(p.x)
    }

    override func mouseDragged(with event: NSEvent) {
        moveTo(convert(event.locationInWindow, from: nil).x)
    }

    private func moveTo(_ px: CGFloat) {
        let v = min(max(value(atX: px), 0), scaleMax)
        if draggingWarn { warnValue = v } else { critValue = v }
        needsDisplay = true
        if let a = action { NSApp.sendAction(a, to: target, from: self) }
    }
}

// MARK: - Settings window

final class SettingsPanelController: NSObject {
    var onChange: (() -> Void)?
    private var window: NSWindow?
    private let modePopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let dualSlider = DualKnobSlider(frame: .zero)
    private let paceSlider = PaceSlider(frame: .zero)
    private let refreshPopup = NSPopUpButton(frame: .zero, pullsDown: false)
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

        dualSlider.warnValue = Settings.warnThreshold
        dualSlider.critValue = Settings.critThreshold
        dualSlider.target = self
        dualSlider.action = #selector(apply(_:))

        paceSlider.warnValue = Settings.paceWarn
        paceSlider.critValue = Settings.paceCrit
        paceSlider.target = self
        paceSlider.action = #selector(apply(_:))

        refreshPopup.addItems(withTitles: ["Refresh every 1 min", "Refresh every 2 min", "Refresh every 5 min", "Refresh every 10 min"])
        refreshPopup.target = self
        refreshPopup.action = #selector(apply(_:))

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
            row([NSTextField(labelWithString: "Colors"), dualSlider]),
            row([NSTextField(labelWithString: "Weekly pace"), paceSlider]),
            refreshPopup,
            loginCheck,
            NSTextField(wrappingLabelWithString: "Key is read fresh from ZCode's config at every refresh.\nIt is never stored or logged by GLMUsage."),
        ])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)
        for v in stack.arrangedSubviews { v.translatesAutoresizingMaskIntoConstraints = false }
        dualSlider.widthAnchor.constraint(equalToConstant: 280).isActive = true
        paceSlider.widthAnchor.constraint(equalToConstant: 280).isActive = true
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
        dualSlider.showsUsed = Settings.mode == "used"
        dualSlider.warnValue = Settings.warnThreshold
        dualSlider.critValue = Settings.critThreshold
        paceSlider.warnValue = Settings.paceWarn
        paceSlider.critValue = Settings.paceCrit
        let intervals = [60, 120, 300, 600]
        let idx = intervals.firstIndex(of: Settings.refreshInterval) ?? 0
        refreshPopup.selectItem(at: idx)
        if #available(macOS 13.0, *) {
            loginCheck.isEnabled = true
            loginCheck.state = SMAppService.mainApp.status == .enabled ? .on : .off
        } else {
            loginCheck.isEnabled = false
        }
    }

    @objc private func apply(_ sender: Any?) {
        Settings.mode = modePopup.indexOfSelectedItem == 1 ? "used" : "remaining"
        dualSlider.showsUsed = Settings.mode == "used"
        Settings.warnThreshold = dualSlider.warnValue
        Settings.critThreshold = dualSlider.critValue
        Settings.paceWarn = paceSlider.warnValue
        Settings.paceCrit = paceSlider.critValue
        let intervals = [60, 120, 300, 600]
        Settings.refreshInterval = intervals[refreshPopup.indexOfSelectedItem]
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

    private func segments(_ s: QuotaSnapshot) -> [(head: String, remaining: Int, color: NSColor)] {
        var out: [(String, Int, NSColor)] = []
        if let w = s.fiveHour {
            let rem = 100 - w.usedPct
            out.append((barHead(w), rem, Settings.color(forRemaining: rem)))
        }
        if let w = s.weekly {
            let rem = 100 - w.usedPct
            out.append((barHead(w), rem, Settings.paceColor(usedPct: w.usedPct, weeklyReset: w.reset)))
        }
        return out
    }

    // Head shown under each donut: time until the window resets.
    // 5h window counts down ("4.9h"), weekly shows days ("6.1d").
    private func barHead(_ w: WindowUsage) -> String {
        if w.label == "5h" {
            // Rolling window: count down to when quota starts returning.
            if let reset = w.reset, reset.timeIntervalSinceNow > 0 {
                return Fmt.compactDuration(reset)
            }
            return w.label
        }
        return w.reset.map { Fmt.compactDuration($0, wholeDays: true) } ?? w.label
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
        button.attributedTitle = NSAttributedString()
        button.image = donutImage(segs: segs)
        debugLog("DONUT heads=\(segs.map { $0.head }.joined(separator: ",")) remaining=\(segs.map { String($0.remaining) }.joined(separator: ",")) mode=\(Settings.mode)")
        button.toolTip = tooltip(s)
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
            var t = "Weekly: \(100 - w.usedPct)% left (\(w.usedPct)% used)"
            if let p = Settings.pacePercent(usedPct: w.usedPct, weeklyReset: w.reset) { t += " · pace \(p)%" }
            lines.append(t + (w.reset.map { " · resets " + Fmt.fullReset($0) } ?? ""))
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
            func detail(_ name: String, _ w: WindowUsage, pace: Int? = nil) -> String {
                var t = "\(name): \(w.usedPct)% used · \(100 - w.usedPct)% left"
                if let p = pace { t += " · pace \(p)%" }
                if let r = w.reset { t += " · resets \(Fmt.fullReset(r))" }
                return t
            }
            if let w = s.fiveHour { let i = NSMenuItem(title: detail("5h window", w), action: nil, keyEquivalent: ""); i.isEnabled = false; menu.addItem(i) }
            if let w = s.weekly {
                let pace = Settings.pacePercent(usedPct: w.usedPct, weeklyReset: w.reset)
                let i = NSMenuItem(title: detail("Weekly", w, pace: pace), action: nil, keyEquivalent: "")
                i.isEnabled = false
                menu.addItem(i)
            }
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

    private func donutImage(segs: [(head: String, remaining: Int, color: NSColor)]) -> NSImage {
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
                seg.color.withAlphaComponent(0.3).setStroke()
                ring.stroke()
                // Arc length follows the display mode; color always tracks % remaining.
                let frac = Settings.mode == "used"
                    ? Double(100 - seg.remaining) / 100
                    : Double(seg.remaining) / 100
                if frac > 0.995 {
                    // A full 360° appendArc collapses to zero length — stroke an oval instead.
                    let full = NSBezierPath(ovalIn: rect.insetBy(dx: 1.25, dy: 1.25))
                    full.lineWidth = 2.5
                    seg.color.setStroke()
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
                    seg.color.setStroke()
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
