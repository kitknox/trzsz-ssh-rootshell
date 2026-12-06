// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "trzsz-ssh-rootshell",
    platforms: [
        .iOS("18.0"),
        .macCatalyst("18.0"),
        .macOS("15.0"),
        .visionOS("26.0"),
    ],
    products: [
        .library(name: "TrzszSSH", targets: ["TrzszSSH"]),
        .library(name: "VPNTunnel", targets: ["VPNTunnel"]),
        .library(name: "TsshKit", targets: ["TsshKit"]),
    ],
    targets: [
        .binaryTarget(
            name: "TrzszSSH",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.33/TrzszSSH.xcframework.zip",
            checksum: "4f8302aef9e367334827621637559dae4f69cfcbf453924ad2a763eb8c1c5a2d"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.33/VPNTunnel.xcframework.zip",
            checksum: "3c8bd5ef5ac04af8b35edb55cd8937f36a657c7895c0ee4d370b7113c1f9000e"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.33/TsshKit.xcframework.zip",
            checksum: "2dc8bb741f76460beb642669b1895154d87b3f9cf7008c6ac7deb4a4e66dde0a"
        ),
    ]
)
