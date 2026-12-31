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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.40/TrzszSSH.xcframework.zip",
            checksum: "09fc0eabd4d73077b98a07231ff2cb437b838f18c032fe5df3555a942f65a7fa"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.40/VPNTunnel.xcframework.zip",
            checksum: "3fa18d5325ffb548bb3575c1aa946401cba2788c0186a60693ec5fe8337aaebc"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.40/TsshKit.xcframework.zip",
            checksum: "45b108e05327171250f33d33dc1fa8fc840738fec4bde68614f934843a9697eb"
        ),
    ]
)
