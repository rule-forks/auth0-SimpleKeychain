import Foundation
import Keychain
import Keychain_Security
import Security

// What rule.codes' keychain says of an instance's items. Where it cannot say it, the original's own query goes to
// Apple's Security framework.
extension SimpleKeychain {
    /// The part of the keychain that holds the items, or nil where rule.codes' keychain cannot name it: with
    /// additional attributes, with a caller's context, and with an access group outside iCloud on macOS.
    var scope: Keychain.Scope? {
        guard attributes.isEmpty else {
            return nil
        }
        #if canImport(LocalAuthentication) && !os(tvOS)
            guard context == nil else {
                return nil
            }
        #endif
        #if os(macOS)
            if isSynchronizable {
                return .protected(group: accessGroup, synchronized: true)
            }
            return accessGroup == nil ? .standard : nil
        #else
            return .protected(group: accessGroup, synchronized: isSynchronizable)
        #endif
    }

    /// The accessibility that a new item gets. On macOS the original gives it only to an item in iCloud.
    var added: Keychain.Accessibility? {
        #if os(macOS)
            guard isSynchronizable else {
                return nil
            }
        #endif
        return accessibility.stored
    }

    func item(_ key: String, in scope: Keychain.Scope, accessibility: Keychain.Accessibility? = nil) -> Keychain.Item {
        Keychain.Item(service: service, account: key, scope: scope, accessibility: accessibility)
    }

    /// Writes through rule.codes' keychain, and says false where it cannot keep what the original keeps.
    ///
    /// An item that is there keeps its accessibility and its access control; only its data changes.
    func write(_ bytes: [UInt8], forKey key: String, in scope: Keychain.Scope) throws -> Bool {
        let item = self.item(key, in: scope)

        guard let flags = accessControlFlags else {
            if let added = self.added, try !stored({ try item.exists() }) {
                let new = self.item(key, in: scope, accessibility: added)
                try stored { try new.write(bytes) }
            } else {
                try stored { try item.write(bytes) }
            }
            return true
        }

        // An item with access control is in the data protection keychain, and rule.codes' keychain has none in iCloud.
        guard case .protected(_, false, _) = scope, let requirement = Keychain.Access.Requirement(exactly: flags) else {
            return false
        }
        let guarded = Keychain.Item.Guarded(
            service: service,
            account: key,
            group: accessGroup,
            access: Keychain.Access(requirement, accessibility: accessibility.stored)
        )
        if try stored({ try guarded.exists() }) {
            try stored { try item.write(bytes) }
        } else {
            try stored { try guarded.write(bytes) }
        }
        return true
    }

    /// Runs a call of rule.codes' keychain and throws its error as the original's.
    func stored<Value>(_ body: () throws -> Value) throws -> Value {
        do {
            return try body()
        } catch let error as Keychain.Error {
            throw SimpleKeychainError(code: SimpleKeychainError.Code(rawValue: error.status))
        }
    }

    func search(_ query: [String: Any], _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        if let retrieve = unsafe self.retrieve {
            return unsafe retrieve(query as CFDictionary, result)
        }
        return unsafe SecItemCopyMatching(query as CFDictionary, result)
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        if let remove = self.remove {
            return remove(query as CFDictionary)
        }
        return SecItemDelete(query as CFDictionary)
    }
}

extension Accessibility {
    /// The `kSecAttrAccessible` value, for a query of Apple's Security framework.
    var attribute: CFString {
        rawValue
    }

    /// The same accessibility in rule.codes' keychain.
    var stored: Keychain.Accessibility {
        switch self {
        case .whenUnlocked: .unlocked
        case .whenUnlockedThisDeviceOnly: .unlockedThisDevice
        case .afterFirstUnlock: .firstUnlock
        case .afterFirstUnlockThisDeviceOnly: .firstUnlockThisDevice
        case .whenPasscodeSetThisDeviceOnly: .passcodeThisDevice
        }
    }
}

extension Keychain.Access.Requirement {
    /// The requirement whose access control has exactly these flags, or nil where none has.
    init?(exactly flags: SecAccessControlCreateFlags) {
        var rest = flags
        var factors: Set<Keychain.Access.Factor> = []
        var known: [(SecAccessControlCreateFlags, Keychain.Access.Factor)] = [
            (.userPresence, .presence),
            (.devicePasscode, .passcode),
            (.biometryAny, .biometry(.enrolled)),
            (.biometryCurrentSet, .biometry(.current)),
        ]
        #if os(macOS) || os(iOS)
            known.append((.companion, .companion))
        #endif
        for (flag, factor) in known where rest.contains(flag) {
            factors.insert(factor)
            rest.remove(flag)
        }
        let password = rest.remove(.applicationPassword) != nil
        let any = rest.remove(.or) != nil
        let all = rest.remove(.and) != nil
        guard rest.isEmpty, password || !factors.isEmpty, factors.count < 2 ? !any && !all : any != all else {
            return nil
        }
        self.init(factors, combined: all ? .all : .any, applicationPassword: password)
    }
}

extension SimpleKeychainError.Code {
    /// The `OSStatus` that the code stands for.
    var status: OSStatus {
        rawValue
    }
}
