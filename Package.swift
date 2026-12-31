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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.41/TrzszSSH.xcframework.zip",
            checksum: "e2142b0ba6d47f8ee9389abbcb9fa87681da7a0970d75183cac93e3cb65a923e"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.41/VPNTunnel.xcframework.zip",
            checksum: "bbdba3c6545ccb1ed32edd21f602eb16c2461583d146c2e191e6b04916cab492"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.41/TsshKit.xcframework.zip",
            checksum: "a6265821f189fd9d43071c7fe72ce4b5d3e1b0e7725db84679d6d4a609d11d91"
        ),
    ]
)
