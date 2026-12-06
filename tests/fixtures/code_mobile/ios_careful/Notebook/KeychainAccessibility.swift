// Sample for the iOS rules, the careful twin: a wrapper's table of every accessibility class is
// not a choice of one. Written for SecFlash's tests.
import Security

enum Accessibility {
    case whenUnlocked, afterFirstUnlock, always

    var value: CFString {
        switch self {
        case .whenUnlocked: return kSecAttrAccessibleWhenUnlocked
        case .afterFirstUnlock: return kSecAttrAccessibleAfterFirstUnlock
        case .always: return kSecAttrAccessibleAlways
        }
    }
}
