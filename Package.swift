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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.38/TrzszSSH.xcframework.zip",
            checksum: "afc6d3865bcea83f6b517ac414290b8b5571877c980e4c60f16fc3a93b19f409"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.38/VPNTunnel.xcframework.zip",
            checksum: "eeccaf7dca720d7c742d816d0a0a55b346fc1fd151fcbeb961c18b53bc8537c6"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.38/TsshKit.xcframework.zip",
            checksum: "4a1a9c4311b085993d1831ccf2cdb83feb3883152cb6318402e1f34e0f182cbd"
        ),
    ]
)
