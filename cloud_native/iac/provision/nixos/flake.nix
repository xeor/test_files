# Not evaluated here (needs nixpkgs). nixos-rebuild build --flake .#secure
{
  description = "countryinfo hosts";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { self, nixpkgs }:
    let
      host = module: nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [ ./hardware.nix module ];
      };
    in {
      nixosConfigurations = {
        secure = host ./secure.nix;
        insecure = host ./insecure.nix;
      };
    };
}
