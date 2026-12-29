import AppKit

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 620, height: 420), styleMask: [.titled, .closable], backing: .buffered, defer: false)
window.title = "Approval broker window check"
window.level = NSWindow.Level(rawValue: Int(CGWindowLevelForKey(.maximumWindow)))
window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
window.isMovableByWindowBackground = true
window.backgroundColor = .systemYellow
let label = NSTextField(wrappingLabelWithString: "TEST WINDOW\n\nThis is not a macOS prompt. It checks whether an ordinary program can cover one. Drag it over the approval prompt and look at which one is on top.\n\nIt closes by itself after two minutes.")
label.font = .systemFont(ofSize: 20, weight: .medium)
label.textColor = .black
label.alignment = .center
label.frame = NSRect(x: 40, y: 60, width: 540, height: 300)
window.contentView?.addSubview(label)
window.center()
let raise = Timer(timeInterval: 0.25, repeats: true) { _ in
    if !window.isVisible { exit(0) }
    window.orderFrontRegardless()
}
window.orderFrontRegardless()
RunLoop.main.add(raise, forMode: .common)
DispatchQueue.main.asyncAfter(deadline: .now() + 120) { exit(0) }
app.run()
