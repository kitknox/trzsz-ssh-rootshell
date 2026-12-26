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
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.37/TrzszSSH.xcframework.zip",
            checksum: "6ce87c7039a56e2a1d1fa37deacb99041012bb035109e0884b67d232658b67e1"
        ),
        .binaryTarget(
            name: "VPNTunnel",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.37/VPNTunnel.xcframework.zip",
            checksum: "457b71b9347e0d1da7fbe18e43e52716155af30bd00362b2545624aeeb1137b2"
        ),
        .binaryTarget(
            name: "TsshKit",
            url: "https://github.com/kitknox/trzsz-ssh-rootshell/releases/download/v0.2.37/TsshKit.xcframework.zip",
            checksum: "7a8ceb127c3a16db2f444e26ae326684ccb00fe61c4dfa6df10499ff9346ddb4"
        ),
    ]
)
