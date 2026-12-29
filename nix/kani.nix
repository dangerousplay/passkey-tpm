{
  lib,
  stdenv,
  fetchurl,
  autoPatchelfHook,
  runtimeShell,
  zlib,
  rustToolchain,
}:
stdenv.mkDerivation (finalAttrs: {
  pname = "kani";
  version = "0.68.0";

  src = fetchurl {
    url = "https://github.com/model-checking/kani/releases/download/kani-${finalAttrs.version}/kani-${finalAttrs.version}-x86_64-unknown-linux-gnu.tar.gz";
    hash = "sha256-MuK0hNc+3gu/ZKLPCHnEJZQiSX2K7E7mfUSN6a54Q9M=";
  };

  nativeBuildInputs = [
    autoPatchelfHook
  ];

  buildInputs = [
    stdenv.cc.cc.lib
    zlib
    rustToolchain
  ];

  appendRunpaths = [
    "${rustToolchain}/lib"
    "${rustToolchain}/lib/rustlib/${stdenv.hostPlatform.config}/lib"
  ];

  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;

  installPhase = ''
    runHook preInstall

    mkdir -p "$out/libexec/kani" "$out/bin"
    cp -a . "$out/libexec/kani/"
    ln -sf "${rustToolchain}" "$out/libexec/kani/toolchain"

    for prog in kani cargo-kani; do
      printf '%s\n' \
        "#!${runtimeShell}" \
        "if [ \"$prog\" = \"cargo-kani\" ] && [ \"\''${1:-}\" = \"setup\" ]; then exit 0; fi" \
        "export PATH=\"$out/libexec/kani/bin:${
          lib.makeBinPath [
            rustToolchain
            stdenv.cc
          ]
        }:\$PATH\"" \
        "exec -a $prog \"$out/libexec/kani/bin/kani-driver\" \"\$@\"" \
        > "$out/bin/$prog"
      chmod +x "$out/bin/$prog"
    done

    runHook postInstall
  '';

  meta = {
    description = "Bit-precise bounded model checker for Rust (pinned for passkey-tpm)";
    homepage = "https://github.com/model-checking/kani";
    license = with lib.licenses; [
      asl20
      mit
    ];
    mainProgram = "kani";
    platforms = [ "x86_64-linux" ];
  };
})
