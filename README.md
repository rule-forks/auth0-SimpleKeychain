# auth0-SimpleKeychain

A fork of [auth0/SimpleKeychain](https://github.com/auth0/SimpleKeychain) 1.4.0: its API over rule.codes' packages. Not affiliated with auth0.

The original is the work of auth0, under the MIT licence, and is available at the link above. Its code in this fork keeps that licence and its notice (`LICENSE-MIT`). rule.codes' own code is under the AGPL 3.0 only, so the package as a whole is under the AGPL 3.0 (`LICENSE`), or under the [commercial licence](https://rule.codes/licence), which is not on sale yet.

The API of Auth0's [SimpleKeychain](https://github.com/auth0/SimpleKeychain) 1.4.0, over rule.codes. The part under [What is kept from SimpleKeychain](#what-is-kept-from-simplekeychain) says where the original's own code still runs.

Code that is written against the original builds against this package when its manifest changes the lines below. The module is still `SimpleKeychain`. An item keeps the service, account, access group and accessibility that the original gives it.

```swift
// The original
.package(url: "https://github.com/auth0/SimpleKeychain", from: "1.4.0")
.product(name: "SimpleKeychain", package: "SimpleKeychain")

// This fork
.package(url: "https://github.com/rule-forks/auth0-SimpleKeychain", branch: "main")
.product(name: "SimpleKeychain", package: "auth0-SimpleKeychain")
```

The manifest also declares at least version 27 for each of Apple's platforms it builds for, because this package does:

```swift
platforms: [.macOS("27.0"), .iOS("27.0")]
```

SwiftPM names a package by the last part of its URL, so the `package:` name changes in every product the manifest takes from it. Name the branch `main`: there are no version tags until rule.codes' packages have theirs. It builds with Swift 6.4 for Apple's platforms 27, and like the original not for Linux. It is a Swift package only: the original's Xcode project, app, test hosts and generated documentation are left out.

## What is kept from SimpleKeychain

An item goes through rule.codes' [keychain](https://github.com/rule-codes/keychain) unless one of these holds. Then the original's own query goes to Apple's Security framework, as it did.

- `SimpleKeychain/SimpleKeychain.swift`: the original's queries, for an instance with additional `attributes`. They are raw keys of Apple's Security framework that the caller adds to every query, and rule.codes' keychain takes none. The original's tests use the same queries, with their own functions in place of Security's.
- `SimpleKeychain/SimpleKeychain.swift`: the original's add and update, for writing with `accessControlFlags` on macOS or in iCloud, or with flags that no requirement of rule.codes' keychain says exactly, such as `privateKeyUsage`. The caller states Security's own flags. On macOS the original's add with access control goes to the data protection keychain while its update and reads do not name it, which rule.codes' keychain does not copy. Reading such an item goes through rule.codes' keychain where neither case holds.

On macOS an item of the login keychain gets no access group, as with the original's queries: Security ignores it there.

## Tests

The original's tests are here unchanged. `Tests/Adapter` holds this fork's own, which touch no keychain.

No test reads or writes an item that asks for a password or a fingerprint.

No rule.codes package depends on this one.

## Notice

The names, the tests and the code that comes from the original are Auth0's, under the MIT licence in `LICENSE-MIT`.

## License

- rule.codes' own code: the AGPL 3.0 only (`LICENSE`), or the [commercial licence](https://rule.codes/licence), which is not on sale yet.
- The original's code: the MIT licence (`LICENSE-MIT`).
