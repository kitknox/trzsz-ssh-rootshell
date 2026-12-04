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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.32/TrzszSSH.xcframework.zip",
            checksum: "ef26fd8013cd6526baccd7618cc5b6b02c9f341cd608a78bdd3ce718ddd22d79"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.32/VPNTunnel.xcframework.zip",
            checksum: "6db3ba48ee682aa852c28060b7d98ddd50bbf9122a1065a91a0e362140cc3b01"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.32/TsshKit.xcframework.zip",
            checksum: "4354c30c18b8a72f46e9f8ff662e36297dcc77eda338db96f9eeaff83c550aca"
        ),
    ]
)
