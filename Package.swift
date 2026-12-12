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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.35/TrzszSSH.xcframework.zip",
            checksum: "b563d4a93669dcc043d1c223318860d337a847729fc2f36f59e6e903e14284af"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.35/VPNTunnel.xcframework.zip",
            checksum: "b7ab27c1acfed7b339eea3fffc5b2fbb9acbf99de60be7f624695b5674e40551"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.35/TsshKit.xcframework.zip",
            checksum: "366d20f4a2a09f54347d401f3890454c1acfe7582151cfbbfb3d5034e260eff8"
        ),
    ]
)
