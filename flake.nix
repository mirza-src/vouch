{
  description = "vouch - human-in-the-loop capability approval broker and MCP server";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      eachSystem = nixpkgs.lib.genAttrs systems;
    in
    {
      overlays.default = final: _prev:
        let
          built = final.callPackage ./nix/package.nix { };
        in
        {
          inherit (built) vouch hermes-plugin;
        };

      packages = eachSystem (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          built = pkgs.callPackage ./nix/package.nix { };
        in
        {
          default = built.vouch;
          inherit (built) vouch hermes-plugin;
        }
      );

      nixosModules.default = import ./nix/nixos-module.nix;
      darwinModules.default = import ./nix/darwin-module.nix;

      devShells = eachSystem (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              go
              gopls
              gotools
            ];
          };
        }
      );
    };
}
