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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.36/TrzszSSH.xcframework.zip",
            checksum: "dc59672843a9f33218b7b566f40d1b806f20423d169e23234dfe3696eb09c8e9"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.36/VPNTunnel.xcframework.zip",
            checksum: "b1cd9d0c704ead2333f3629a6d71778c25c3ac2a87adf13537187495e238ae68"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.36/TsshKit.xcframework.zip",
            checksum: "95f5db117e8aa1df66df52456ffbfebafd67626dceb5cac5c8ecc6a65adab25c"
        ),
    ]
)
