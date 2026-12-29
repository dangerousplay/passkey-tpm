{
  stdenvNoCC,
  runtimeShell,
  rust-bin,
}:
let
  stableToolchain = rust-bin.stable."1.98.1".default.override {
    extensions = [
      "rustfmt"
      "clippy"
      "rust-src"
      "rustc-dev"
      "llvm-tools-preview"
      "rust-analyzer"
    ];
    targets = [ "x86_64-unknown-freebsd" ];
  };

  fuzzToolchain = rust-bin.nightly."2026-08-18".default.override {
    extensions = [
      "rust-src"
      "rustc-dev"
      "llvm-tools-preview"
    ];
  };

  kaniToolchain = rust-bin.nightly."2026-08-21".default.override {
    extensions = [
      "rust-src"
      "rustc-dev"
      "llvm-tools-preview"
    ];
  };

  dispatcher = stdenvNoCC.mkDerivation {
    pname = "passkey-tpm-rust-dispatch";
    version = "1.98.1";
    dontUnpack = true;

    installPhase = ''
      mkdir -p "$out/bin"

      for tool in cargo rustc rustdoc; do
        cat > "$out/bin/$tool" <<'EOF'
      #!@SHELL@
      set -euo pipefail
      tc="''${RUSTUP_TOOLCHAIN:-}"
      if [[ "''${1:-}" == +* ]]; then
        tc="''${1#+}"
        shift
      fi
      case "$tc" in
        nightly-2026-08-18*|nightly)
          selected="@FUZZ_TC@"
          ;;
        nightly-2026-08-21*)
          selected="@KANI_TC@"
          ;;
        ""|1.98.1*|stable*)
          selected="@STABLE_TC@"
          ;;
        *)
          echo "passkey-tpm nix rust dispatcher: unsupported toolchain '$tc' (declare it in nix/rust-toolchains.nix)" >&2
          exit 1
          ;;
      esac
      if [[ "@TOOL@" == "cargo" ]]; then
        export RUSTC="$selected/bin/rustc"
        export RUSTDOC="$selected/bin/rustdoc"
      fi
      exec "$selected/bin/@TOOL@" "$@"
      EOF
        sed -i 's/^      //' "$out/bin/$tool"
        substituteInPlace "$out/bin/$tool" \
          --replace-fail "@SHELL@" "${runtimeShell}" \
          --replace-fail "@STABLE_TC@" "${stableToolchain}" \
          --replace-fail "@FUZZ_TC@" "${fuzzToolchain}" \
          --replace-fail "@KANI_TC@" "${kaniToolchain}" \
          --replace-fail "@TOOL@" "$tool"
        chmod +x "$out/bin/$tool"
      done

      for extra in rustfmt cargo-fmt clippy-driver cargo-clippy rust-analyzer; do
        if [ -x "${stableToolchain}/bin/$extra" ]; then
          ln -s "${stableToolchain}/bin/$extra" "$out/bin/$extra"
        fi
      done

      cat > "$out/bin/rustup" <<'EOF'
      #!@SHELL@
      set -euo pipefail
      resolve_tc() {
        case "''${1:-1.98.1}" in
          nightly-2026-08-18*|nightly) echo "@FUZZ_TC@" ;;
          nightly-2026-08-21*) echo "@KANI_TC@" ;;
          1.98.1*|stable*|"") echo "@STABLE_TC@" ;;
          *) echo "unsupported nix toolchain: $1" >&2; exit 1 ;;
        esac
      }
      case "''${1:-}" in
        toolchain)
          printf '%s\n' \
            "1.98.1-x86_64-unknown-linux-gnu (default)" \
            "nightly-2026-08-18-x86_64-unknown-linux-gnu" \
            "nightly-2026-08-21-x86_64-unknown-linux-gnu"
          ;;
        which)
          shift
          tc="1.98.1"
          if [[ "''${1:-}" == "--toolchain" ]]; then tc="$2"; shift 2; fi
          dir="$(resolve_tc "$tc")"
          echo "$dir/bin/$1"
          ;;
        run)
          shift
          tc="$1"; shift
          if [[ "''${1:-}" == "--" ]]; then shift; fi
          dir="$(resolve_tc "$tc")"
          export PATH="$dir/bin:$PATH"
          exec "$@"
          ;;
        show)
          echo "1.98.1-x86_64-unknown-linux-gnu (default)"
          ;;
        *)
          echo "offline nix rustup shim: refusing mutable subcommand '$*'" >&2
          exit 1
          ;;
      esac
      EOF
      sed -i 's/^      //' "$out/bin/rustup"
      substituteInPlace "$out/bin/rustup" \
        --replace-fail "@SHELL@" "${runtimeShell}" \
        --replace-fail "@STABLE_TC@" "${stableToolchain}" \
        --replace-fail "@FUZZ_TC@" "${fuzzToolchain}" \
        --replace-fail "@KANI_TC@" "${kaniToolchain}"
      chmod +x "$out/bin/rustup"
    '';
  };
in
{
  inherit
    stableToolchain
    fuzzToolchain
    kaniToolchain
    dispatcher
    ;
}
