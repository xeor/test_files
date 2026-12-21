{
  description = "greet: build file example";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = forAll (pkgs: { default = pkgs.callPackage ./default.nix { }; });
      devShells = forAll (pkgs: { default = pkgs.mkShell { packages = [ pkgs.cmake pkgs.ninja pkgs.meson pkgs.just ]; }; });
    };
}
