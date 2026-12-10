// swift-tools-version: 6.3

import PackageDescription

let package = Package(
    name: "Auth",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "Authorization",
            targets: [
                "Authorization",
            ]
        ),
        .library(
            name: "AuthorizationCapability",
            targets: [
                "AuthorizationCapability",
            ]
        ),
        .library(
            name: "Authentication",
            targets: [
                "Authentication",
            ]
        ),
        .library(
            name: "AuthenticationPassword",
            targets: [
                "AuthenticationPassword",
            ]
        ),
        .library(
            name: "AuthenticationToken",
            targets: [
                "AuthenticationToken",
            ]
        ),
        .library(
            name: "AuthenticationServer",
            targets: [
                "AuthenticationServer",
            ]
        ),
        .library(
            name: "AuthenticationSession",
            targets: [
                "AuthenticationSession",
            ]
        ),
        .library(
            name: "AuthenticationFactor",
            targets: [
                "AuthenticationFactor",
            ]
        ),
    ],
    dependencies: [
        .package(
            url: "https://github.com/jedisct1/swift-sodium.git",
            exact: "0.11.0"
        ),
        .package(
            url: "https://github.com/apple/swift-crypto.git",
            "4.5.0" ..< "5.0.0"
        ),
        .package(
            url: "https://github.com/swift-webc/HTTP.git",
            branch: "master"
        ),
        .package(
            url: "https://github.com/swift-webc/Server.git",
            branch: "master"
        ),
        .package(
            url: "https://github.com/swift-lco/Primitives.git",
            branch: "master"
        ),
    ],
    targets: [
        .target(
            name: "Authorization",
            dependencies: [
                .product(
                    name: "Primitives",
                    package: "Primitives"
                ),
            ]
        ),
        .target(
            name: "AuthorizationCapability",
            dependencies: [
                .product(
                    name: "Sodium",
                    package: "swift-sodium"
                ),
            ]
        ),
        .target(
            name: "Authentication",
            dependencies: [
                "Authorization",
                .product(
                    name: "Crypto",
                    package: "swift-crypto"
                ),
                .product(
                    name: "Primitives",
                    package: "Primitives"
                ),
            ]
        ),
        .target(
            name: "AuthenticationPassword",
            dependencies: [
                "Authentication",
                .product(
                    name: "Crypto",
                    package: "swift-crypto"
                ),
                .product(
                    name: "Primitives",
                    package: "Primitives"
                ),
                .product(
                    name: "Sodium",
                    package: "swift-sodium"
                ),
            ]
        ),
        .target(
            name: "AuthenticationToken",
            dependencies: [
                "Authorization",
                "Authentication",
                .product(
                    name: "Crypto",
                    package: "swift-crypto"
                ),
                .product(
                    name: "Primitives",
                    package: "Primitives"
                ),
            ]
        ),
        .target(
            name: "AuthenticationServer",
            dependencies: [
                "Authorization",
                "Authentication",
                "AuthenticationToken",
                .product(
                    name: "HTTP",
                    package: "HTTP"
                ),
                .product(
                    name: "Server",
                    package: "Server"
                ),
            ]
        ),
        .target(
            name: "AuthenticationSession",
            dependencies: [
                "Authentication",
                .product(
                    name: "Crypto",
                    package: "swift-crypto"
                ),
                .product(
                    name: "Primitives",
                    package: "Primitives"
                ),
            ]
        ),
        .target(
            name: "AuthenticationFactor",
            dependencies: [
                "Authentication",
                .product(
                    name: "Crypto",
                    package: "swift-crypto"
                ),
                .product(
                    name: "Primitives",
                    package: "Primitives"
                ),
            ]
        ),
    ],
    swiftLanguageModes: [
        .v6,
    ]
)
