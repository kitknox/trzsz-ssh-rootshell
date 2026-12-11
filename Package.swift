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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.34/TrzszSSH.xcframework.zip",
            checksum: "6723f6179b7ea908ac836360986c056e5961dff3c8027f9715ee0c257645d77a"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.34/VPNTunnel.xcframework.zip",
            checksum: "14baba113a33eb7d536464d8e6625f2efbe1be4d4e0cc2cab181cd7cdb6a5fcb"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.34/TsshKit.xcframework.zip",
            checksum: "d5ed37bd07b33b63b6b02d052b6aa65ce37ab09f1183733545906118513918ef"
        ),
    ]
)
