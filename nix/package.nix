{ lib
, buildGoModule
, stdenvNoCC
}:

let
  version = "0.1.0";

  vouch = buildGoModule {
    pname = "vouch";
    inherit version;

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../go.mod
        ../go.sum
        ../cmd
        ../internal
      ];
    };

    vendorHash = "sha256-2K4ALmqK2SYH6FljlQpZmdjMRx5S0LoPzgXg7dJhBxM=";

    subPackages = [
      "cmd/vouchd"
      "cmd/vouch-mcp"
      "cmd/vouch-sudo"
      "cmd/vouch"
    ];

    ldflags = [
      "-s"
      "-w"
    ];

    meta = with lib; {
      description = "Human-in-the-loop capability approval broker and MCP server";
      homepage = "https://github.com/mirza-src/vouch";
      license = licenses.mit;
      mainProgram = "vouch";
      platforms = platforms.unix;
    };
  };

  hermesPluginSrc = ../hermes-plugin;

  hermes-plugin = stdenvNoCC.mkDerivation {
    pname = "vouch-hermes-plugin";
    inherit version;

    src =
      if builtins.pathExists hermesPluginSrc then
        hermesPluginSrc
      else
        builtins.toFile "empty-hermes-plugin" "";

    dontUnpack = !(builtins.pathExists hermesPluginSrc);

    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      if [ -d "$src" ]; then
        cp -r "$src"/. "$out/"
        chmod -R u+w "$out"
        rm -rf "$out/__pycache__" "$out/tests"
      fi
      runHook postInstall
    '';

    meta = with lib; {
      description = "Hermes plugin for vouch";
      platforms = platforms.all;
    };
  };
in
{
  inherit vouch hermes-plugin;
}
