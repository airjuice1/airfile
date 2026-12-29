// swift-tools-version: 6.0
import PackageDescription
import Foundation
let libraries = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent(".deps/lib").path
let package = Package(
    name: "AirFile",
    platforms: [.macOS("27.3")],
    products: [.executable(name: "AirFile", targets: ["AirFile"])],
    targets: [
        .target(name: "CAir", linkerSettings: [.unsafeFlags(["-L" + libraries, "-lssh2", "-lairfileppk", "-lcrypto", "-lz", "-lcurl"])]),
        .executableTarget(name: "AirFile", dependencies: ["CAir"], exclude: ["Localizable.xcstrings"])
    ]
)
