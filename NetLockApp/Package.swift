// swift-tools-version: 6.0
// [Decision: D-NET-01 | Pitfall: P-NET-02]
// [Decision: D-UI-01 | Pitfall: P-UI-01]

import PackageDescription

let package = Package(
    name: "NetLockApp",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "NetLockCore", targets: ["NetLockCore"]),
        .executable(name: "NetLockApp", targets: ["NetLockApp"]),
        .executable(name: "NetLockDaemon", targets: ["NetLockDaemon"]),
        .executable(name: "NetLockWatchdog", targets: ["NetLockWatchdog"]),
    ],
    targets: [
        .target(
            name: "NetLockCore",
            path: "Sources/NetLockCore",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("CoreLocation"),
                .linkedFramework("CoreWLAN"),
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
        .executableTarget(
            name: "NetLockApp",
            dependencies: ["NetLockCore"],
            path: "Sources/NetLockApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("UserNotifications"),
            ]
        ),
        .executableTarget(
            name: "NetLockDaemon",
            dependencies: ["NetLockCore"],
            path: "Sources/NetLockDaemon",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("CoreWLAN"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
        .executableTarget(
            name: "NetLockWatchdog",
            dependencies: ["NetLockCore"],
            path: "Sources/NetLockWatchdog",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("UserNotifications"),
            ]
        ),
        .executableTarget(
            name: "NetLockCoreTests",
            dependencies: ["NetLockCore"],
            path: "Tests/NetLockCoreTests"
        ),
    ]
)
