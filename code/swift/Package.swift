// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "countryinfo",
    targets: [
        .executableTarget(name: "countryinfo", path: ".", sources: ["countryinfo.swift"])
    ]
)
