# auth0-SimpleKeychain

Building this package gives a work under the AGPL 3.0 (`LICENSE`) or under rule.codes' commercial licence, sold at https://rule.codes.

A fork of `auth0/SimpleKeychain`. Not affiliated with `auth0`.

The API of Auth0's [SimpleKeychain](https://github.com/auth0/SimpleKeychain) 1.4.0, over rule.codes. It is not finished: the part under [What still goes to the original's code](#what-still-goes-to-the-originals-code) lists what rule.codes' keychain cannot yet say.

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

## What still goes to the original's code

An item goes through rule.codes' [keychain](https://github.com/rule-codes/keychain) unless one of these holds. Then the original's own query goes to Apple's Security framework, as before.

- fallback `attributes`: raw keys of Apple's Security framework that the caller adds to every query.
- fallback `context`: a caller's `LAContext`. rule.codes' keychain takes one only for an item that asks for its user.
- fallback `accessGroup`: an access group on macOS for an item that is not in iCloud.
- fallback `accessControlFlags`: writing an item with access control on macOS, in iCloud, or with flags that no requirement of rule.codes' keychain says exactly, such as `privateKeyUsage`, or `and` beside one factor and an application password. Reading it goes through rule.codes' keychain where nothing above holds.

## Tests

The original's tests are here unchanged. `Tests/Adapter` holds this fork's own, which touch no keychain.

No test reads or writes an item that asks for a password or a fingerprint.

No rule.codes package depends on this one.

## License

This package's own code is under AGPL 3.0 only, in `LICENSE`. rule.codes sells a commercial licence for it at https://rule.codes. The names, the tests and the code that comes from the original are Auth0's, under the MIT licence in `LICENSE-MIT`.
