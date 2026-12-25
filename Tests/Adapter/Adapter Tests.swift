import Keychain
import Security
import Testing

@testable import SimpleKeychain

@Suite struct `Adapter Tests` {
    @Test func `access control flags that a requirement says exactly`() {
        #expect(Keychain.Access.Requirement(exactly: .userPresence) == .presence)
        #expect(Keychain.Access.Requirement(exactly: .devicePasscode) == .passcode)
        #expect(Keychain.Access.Requirement(exactly: .biometryCurrentSet) == .biometry(.current))
        #expect(Keychain.Access.Requirement(exactly: [.biometryAny, .or, .devicePasscode]) == .any([.biometry(.enrolled), .passcode]))
        #expect(Keychain.Access.Requirement(exactly: [.biometryAny, .and, .devicePasscode]) == .all([.biometry(.enrolled), .passcode]))
    }

    @Test func `access control flags of one factor and an application password`() {
        #expect(
            Keychain.Access.Requirement(exactly: [.userPresence, .applicationPassword])
                == Keychain.Access.Requirement([.presence], applicationPassword: true)
        )
        #expect(
            Keychain.Access.Requirement(exactly: [.biometryAny, .and, .applicationPassword])
                == Keychain.Access.Requirement([.biometry(.enrolled)], combined: .all, applicationPassword: true)
        )
    }

    @Test func `access control flags that no requirement says stay the original's query`() {
        let flags: [SecAccessControlCreateFlags] = [
            [],
            .privateKeyUsage,
            [.userPresence, .or],
            [.biometryAny, .or, .applicationPassword],
            [.userPresence, .and, .applicationPassword],
            [.biometryAny, .devicePasscode],
            [.biometryAny, .devicePasscode, .or, .and],
        ]
        for flags in flags {
            #expect(Keychain.Access.Requirement(exactly: flags) == nil)
        }
    }

    @Test func `the original's query holds what rule.codes' keychain cannot`() {
        #expect(SimpleKeychain(service: "invented", attributes: ["invented": "value"]).scope == nil)
        #expect(SimpleKeychain(service: "invented").scope != nil)
        #expect(SimpleKeychain(service: "invented", accessGroup: "invented.group").scope != nil)
    }
}
