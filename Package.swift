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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.39/TrzszSSH.xcframework.zip",
            checksum: "29355b1dc2098f68c275da8c6971544fff88a304fd512359bf905c1d3ae4ec17"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.39/VPNTunnel.xcframework.zip",
            checksum: "3014efa4665fc976be9ec0bbe9cce1d1f60f9c4b32708571c90658a172783224"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.39/TsshKit.xcframework.zip",
            checksum: "b8aa7f8cd268a1e520f8519fdaf285c7c1e0449fceccb56726577fcae7d6c504"
        ),
    ]
)
