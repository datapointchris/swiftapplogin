// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "swiftapplogin",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [
        .library(name: "AppLogin", targets: ["AppLogin"])
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-openapi-runtime", from: "1.13.4"),
        .package(url: "https://github.com/apple/swift-http-types", from: "1.9.0"),
    ],
    targets: [
        .target(
            name: "AppLogin",
            dependencies: [
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
            ]
        ),
        .testTarget(
            name: "AppLoginTests",
            dependencies: [
                "AppLogin",
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "HTTPTypes", package: "swift-http-types"),
            ]
        ),
    ]
)
