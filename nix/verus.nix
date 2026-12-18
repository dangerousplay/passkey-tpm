{
  lib,
  stdenv,
  fetchurl,
  unzip,
  autoPatchelfHook,
  makeWrapper,
  zlib,
  openssl,
  cvc5,
  rustToolchain,
}:
stdenv.mkDerivation (finalAttrs: {
  pname = "verus";
  version = "0.2026.09.27.3cf1832";

  src = fetchurl {
    url = "https://github.com/verus-lang/verus/releases/download/release/${finalAttrs.version}/verus-${finalAttrs.version}-x86-linux.zip";
    hash = "sha256-Q4FAMeEN8EMiHYPH+oQuPr1mLLewCQ/B6016hnMiaXg=";
  };

  sourceRoot = "verus-x86-linux";

  nativeBuildInputs = [
    unzip
    autoPatchelfHook
    makeWrapper
  ];

  buildInputs = [
    stdenv.cc.cc.lib
    zlib
    openssl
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

    mkdir -p "$out/libexec/verus" "$out/bin"
    cp -a . "$out/libexec/verus/"

    ln -sf "${cvc5}/bin/cvc5" "$out/libexec/verus/cvc5"

    for prog in verus cargo-verus verusdoc rust_verify; do
      makeWrapper "$out/libexec/verus/$prog" "$out/bin/$prog" \
        --set-default VERUS_USE_RUSTUP 0 \
        --set-default VERUS_Z3_PATH "$out/libexec/verus/z3" \
        --set-default VERUS_CVC5_PATH "${cvc5}/bin/cvc5" \
        --set-default CARGO "${rustToolchain}/bin/cargo" \
        --set-default RUSTC "${rustToolchain}/bin/rustc" \
        --prefix PATH : "${lib.makeBinPath [ rustToolchain cvc5 ]}" \
        --suffix PATH : "${lib.makeBinPath [ stdenv.cc ]}"
    done

    runHook postInstall
  '';

  meta = {
    description = "Deductive verifier for Rust (pinned for passkey-tpm)";
    homepage = "https://github.com/verus-lang/verus";
    license = lib.licenses.mit;
    mainProgram = "verus";
    platforms = [ "x86_64-linux" ];
  };
})
