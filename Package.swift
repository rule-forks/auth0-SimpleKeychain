// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "auth0-SimpleKeychain",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    products: [
        .library(name: "SimpleKeychain", targets: ["SimpleKeychain"])
    ],
    dependencies: [
        .package(url: "https://github.com/rule-codes/keychain", branch: "main")
    ],
    targets: [
        .target(
            name: "SimpleKeychain",
            dependencies: [
                .product(name: "Keychain", package: "keychain"),
                .product(name: "Keychain Security", package: "keychain"),
                .product(name: "Keychain Local Authentication", package: "keychain"),
            ],
            path: "SimpleKeychain",
            exclude: ["Info.plist"]
        ),
        .testTarget(
            name: "SimpleKeychainTests",
            dependencies: [
                .target(name: "SimpleKeychain")
            ],
            path: "SimpleKeychainTests",
            exclude: ["Info.plist"]
        ),
        .testTarget(
            name: "SimpleKeychain Adapter Tests",
            dependencies: [
                .target(name: "SimpleKeychain"),
                .product(name: "Keychain", package: "keychain"),
            ],
            path: "Tests/Adapter"
        ),
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro, .test].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
