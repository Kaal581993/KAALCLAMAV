{
  description = "KAALCLAMAV — Cross-platform C17 antivirus, kernel monitor & agentic threat suite";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in {
        packages.default = pkgs.stdenv.mkDerivation {
          pname = "kaalclamav";
          version = "0.2.0";
          src = ./.;
          nativeBuildInputs = with pkgs; [ cmake ninja pkg-config clang qt6.wrapQtAppsHook ];
          buildInputs = with pkgs; [
            clamav openssl curl systemd libinput udev libbpf elfutils yara qt6.qtbase
          ];
          meta = with pkgs.lib; {
            description = "Cross-platform C17 antivirus, kernel monitor, and SSD TBW-aware threat suite";
            homepage = "https://github.com/Kaal581993/KAALCLAMAV";
            license = licenses.gpl2Plus;
            platforms = platforms.linux;
          };
        };
      });
}
