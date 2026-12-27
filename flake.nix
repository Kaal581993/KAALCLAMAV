{
  description = "KAALCLAMAV - Lightweight C17 behavioral EDR, ransomware guard, kernel monitor, and SSD TBW-aware scanner";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.stdenv.mkDerivation {
            pname = "kaalclamav";
            version = "0.2.1";
            src = self;

            nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
            buildInputs = [
              pkgs.openssl
              pkgs.curl
              pkgs.yara
            ] ++ pkgs.lib.optionals pkgs.stdenv.isLinux [
              pkgs.systemd
              pkgs.libbpf
              pkgs.elfutils
            ];

            cmakeFlags = [
              "-DENABLE_CLAMAV=OFF"
              "-DKAAL_ENABLE_UI=OFF"
            ];

            meta = with pkgs.lib; {
              description = "Lightweight C17 behavioral antivirus, ransomware canary guard, and SSD TBW-aware security suite";
              homepage = "https://kaal581993.github.io/KAALCLAMAV/";
              license = licenses.gpl2Plus;
              platforms = platforms.unix;
              mainProgram = "kaalclamav";
            };
          };
        });
    };
}
