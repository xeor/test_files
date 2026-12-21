# nix-build (needs <nixpkgs>)
{ pkgs ? import <nixpkgs> { } }:
pkgs.stdenv.mkDerivation {
  pname = "greet";
  version = "1.0.0";
  src = ./.;
  nativeBuildInputs = [ pkgs.cmake pkgs.ninja ];
  cmakeFlags = [ "-DBUILD_TESTING=OFF" ];
  meta.mainProgram = "greet";
}
