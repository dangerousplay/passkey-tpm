{
  description = "Pure-Nix FHS development & full rootless test environment for passkey-tpm";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/dd3cfcafd3168dacca0c76edcb40f60247041ade";
    nixpkgs-unstable.url = "github:NixOS/nixpkgs/c555305170f8bdcc9d420912c04cdf3d6d61d08c";
    rust-overlay = {
      url = "github:oxalica/rust-overlay/5b87ee0513c29127a01ad06e9cb362ea5ce91e78";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    verifpal = {
      url = "github:symbolicsoft/verifpal/d64865c3bcc72921b7a1d982ab53dc7e3449397e";
      inputs.nixpkgs.follows = "nixpkgs-unstable";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-unstable,
      rust-overlay,
      verifpal,
    }:
    let
      supportedSystems = [ "x86_64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
          unstablePkgs = import nixpkgs-unstable { inherit system; };

          rustToolchains = pkgs.callPackage ./nix/rust-toolchains.nix { };

          verus = pkgs.callPackage ./nix/verus.nix {
            cvc5 = unstablePkgs.cvc5;
            rustToolchain = rustToolchains.stableToolchain;
          };

          kani = pkgs.callPackage ./nix/kani.nix {
            rustToolchain = rustToolchains.kaniToolchain;
          };

          verifpalPkg = verifpal.packages.${system}.default;

          cargoFuzz = pkgs.symlinkJoin {
            name = "cargo-fuzz-wrapped-${pkgs.cargo-fuzz.version}";
            paths = [ pkgs.cargo-fuzz ];
            nativeBuildInputs = [ pkgs.makeWrapper ];
            postBuild = ''
              wrapProgram "$out/bin/cargo-fuzz" \
                --prefix PATH : "${rustToolchains.dispatcher}/bin"
            '';
          };

          vmE2e = import ./nix/vm-e2e.nix {
            inherit nixpkgs system;
            rustDispatcher = rustToolchains.dispatcher;
          };

          e2ePython = pkgs.python3.withPackages (ps: [
            ps.fido2
            ps.pytest
            ps.pytest-testinfra
            ps.pytest-html
            ps.pytest-timeout
          ]);

          seedTools = pkgs.writeShellApplication {
            name = "passkey-tpm-seed-tools";
            runtimeInputs = [
              pkgs.coreutils
              pkgs.gnused
            ];
            text = ''
              set -euo pipefail
              if [[ ! -d tools || ! -f Cargo.toml ]]; then
                exit 0
              fi
              pin_ver() {
                sed -n 's/^version = "\(.*\)"/\1/p' "tools/$1.toml"
              }

              tools_root="''${CARGO_TARGET_DIR:-target}/tools"
              mkdir -p "$tools_root"

              # Verus
              v_ver="$(pin_ver verus)"
              mkdir -p "$tools_root/verus-$v_ver/verus-x86-linux"
              ln -sfn "${verus}/bin/verus" "$tools_root/verus-$v_ver/verus-x86-linux/verus"
              ln -sfn "${verus}/bin/cargo-verus" "$tools_root/verus-$v_ver/verus-x86-linux/cargo-verus"
              ln -sfn "${verus}/bin/verusdoc" "$tools_root/verus-$v_ver/verus-x86-linux/verusdoc"
              ln -sfn "${verus}/bin/rust_verify" "$tools_root/verus-$v_ver/verus-x86-linux/rust_verify"

              # Kani
              k_ver="$(pin_ver kani)"
              mkdir -p "$tools_root/kani-$k_ver/bin"
              ln -sfn "${kani}/bin/cargo-kani" "$tools_root/kani-$k_ver/bin/cargo-kani"
              ln -sfn "${kani}/bin/kani" "$tools_root/kani-$k_ver/bin/kani"

              # cargo-fuzz
              f_ver="$(pin_ver fuzz)"
              mkdir -p "$tools_root/cargo-fuzz-$f_ver/bin"
              ln -sfn "${cargoFuzz}/bin/cargo-fuzz" "$tools_root/cargo-fuzz-$f_ver/bin/cargo-fuzz"

              # cargo-deny
              d_ver="$(pin_ver deny)"
              mkdir -p "$tools_root/cargo-deny-$d_ver/bin"
              ln -sfn "${pkgs.cargo-deny}/bin/cargo-deny" "$tools_root/cargo-deny-$d_ver/bin/cargo-deny"

              # git-cliff & goreleaser
              gc_ver="$(pin_ver git-cliff)"
              mkdir -p "$tools_root/git-cliff-$gc_ver"
              ln -sfn "${pkgs.git-cliff}/bin/git-cliff" "$tools_root/git-cliff-$gc_ver/git-cliff"

              gr_ver="$(pin_ver goreleaser)"
              mkdir -p "$tools_root/goreleaser-$gr_ver"
              ln -sfn "${pkgs.goreleaser}/bin/goreleaser" "$tools_root/goreleaser-$gr_ver/goreleaser"
            '';
          };

          testAll = pkgs.writeShellApplication {
            name = "passkey-tpm-test-all";
            text = ''
              set -euo pipefail
              fuzz_time="''${FUZZ_TIME:-5}"
              while [[ $# -gt 0 ]]; do
                case "$1" in
                  --fuzz-time) fuzz_time="$2"; shift 2 ;;
                  *) echo "unknown arg: $1 (supported: --fuzz-time SECONDS)" >&2; exit 2 ;;
                esac
              done

              passkey-tpm-seed-tools
              echo "== [1/3] cargo xtask ci (fmt, version, clippy, deny, test+swtpm+dbus, verus, portability)"
              cargo xtask ci
              echo "== [2/3] cargo xtask kani & cargo xtask fuzz --time $fuzz_time"
              cargo xtask kani
              cargo xtask fuzz --time "$fuzz_time"
              echo "== [3/4] verifpal symbolic AAA verification (verifpal/*.vp)"
              check_vp() {
                local vp="$1" expected="$2" out rc_raw rc
                out="$(verifpal verify --sessions 2 "$vp" || true)"
                if printf '%s\n' "$out" | grep -q "search truncated"; then
                  echo "ERROR: search truncated in $vp" >&2
                  exit 1
                fi
                rc_raw="$(verifpal verify --result-code --sessions 2 "$vp" || true)"
                rc="$(printf '%s\n' "$rc_raw" | tail -n 1 | tr -d '\r')"
                if [[ "$rc" != "$expected" ]]; then
                  echo "ERROR: $vp result-code '$rc' != expected '$expected'" >&2
                  exit 1
                fi
                echo "  OK $vp -> $rc (trunc=0)"
              }
              check_vp verifpal/01-tpm-nvgate-owner-hijack.vp a1a0
              check_vp verifpal/02-ctap-ecdh-token-mitm.vp c1c1c0c0
              check_vp verifpal/03-tpm-bus-downgrade.vp c1c0
              check_vp verifpal/04-rp-policyref-domain-separation.vp c0c0a0
              echo "== [4/4] passkey-tpm-vm-e2e (rootless NixOS QEMU + swtpm + virtual-fprintd + multi-seat e2e)"
              passkey-tpm-vm-e2e
            '';
          };

          fhs = pkgs.buildFHSEnv {
            name = "passkey-tpm-fhs";
            targetPkgs =
              p:
              [
                rustToolchains.dispatcher
                verus
                kani
                verifpalPkg
                vmE2e.vmRunner
                seedTools
                testAll
                e2ePython

                cargoFuzz
                p.cargo-deny
                p.git-cliff
                p.goreleaser

                # Native C/system libraries & headers (.so + .pc in /usr/lib)
                p.tpm2-tss
                p.tpm2-tss.dev
                p.openssl
                p.openssl.dev
                p.zlib
                p.zlib.dev
                p.glib
                p.stdenv.cc.cc
                p.glibc
                p.glibc.dev

                # Compilers, linkers & LLVM sanitizer tools (for cargo-fuzz ASan)
                p.pkg-config
                p.gcc
                p.clang
                p.lld
                p.llvmPackages.bintools
                p.patchelf

                # Runtime daemons & CLI test harnesses
                p.swtpm
                p.tpm2-tools
                p.dbus
                p.libfido2
                p.acl
                p.kbd
                p.util-linux
                p.procps
                p.iproute2
                p.git
                p.curl
                p.unzip
                p.gnutar
                p.gzip
                p.jq
                p.ripgrep
                p.bashInteractive
                p.coreutils
              ];

            profile = ''
              export PKG_CONFIG_PATH="/usr/lib/pkgconfig:/usr/share/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
              export LD_LIBRARY_PATH="/usr/lib:/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
              export E2E_PYTHON="/usr/bin/python3"
              passkey-tpm-seed-tools 2>/dev/null || true
            '';

            runScript = "bash";
          };
        in
        {
          inherit verus kani fhs;
          verifpal = verifpalPkg;
          vm-e2e = vmE2e.vmRunner;
          vm-system = vmE2e.vmSystem.config.system.build.vm;
          default = fhs;
        }
      );

      devShells = forAllSystems (system: {
        default = self.packages.${system}.fhs.env;
        fhs = self.packages.${system}.fhs.env;
      });
    };
}
