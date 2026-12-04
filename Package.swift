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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.31/TrzszSSH.xcframework.zip",
            checksum: "2a814dad2ebc4bb0ec4b6ee57ef3fad146bcccf1c71cf655d3b5b0e800bf82f5"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.31/VPNTunnel.xcframework.zip",
            checksum: "958c1dea9b9e916ce786e72131b88f00c3ae16972c2f59d4691b846c49857477"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.31/TsshKit.xcframework.zip",
            checksum: "88c918011afd251c9b92172f0ad86aebbf8962fa35a18a2730d5c3c595cf72e5"
        ),
    ]
)
