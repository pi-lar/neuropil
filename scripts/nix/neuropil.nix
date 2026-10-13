# SPDX-FileCopyrightText: 2016-2022 by pi-lar GmbH
# SPDX-License-Identifier: MIT
# Run like this:
#   nix-build /path/to/this/directory
# ... build products will be in ./result
{
  lib,
  stdenv,
  nix-update-script,

  # build-time
  fixDarwinDylibNames,
  git,
  python3,
  scons,

  # run-time
  criterion,
  libsodium,
  msgpack-cmp,
  ncurses,
  parson,
  sqlite,
  qcbor,

  withDebug ? true,
  withSystemMsgpackCmp ? true,
  withSystemQcbor ? true,

  source ? ../../.,
  version ? "dev",
}:

stdenv.mkDerivation (finalAttrs: {
  pname = "neuropil";
  version = version;
  __structuredAttrs = true;
  strictDeps = true;

  src =
    let
      allowedFiles = [
        "SConstruct"
        "bindings"
        "examples"
        "ext_tools"
        "framework"
        "include"
        "scripts"
        "src"
        "test"
      ];
    in
    lib.cleanSourceWith {
      src = source;
      name = "neuropil-dev";
      filter =
        path: type:
        let
          relPath = lib.removePrefix (toString source + "/") (toString path);
          topLevelFile = lib.head (lib.splitString "/" relPath);
        in
        lib.elem topLevelFile allowedFiles;
    };

  patches = lib.optionals withSystemQcbor [
    ./patches/disable-vendord-qcbor.patch
    ./patches/remove-duplicate-QCBOR_Int64ToUInt16.patch
  ];

  postPatch = ''
    # Replace non-breaking spaces with standard spaces across all C files,
    # else the build fails
    find . \
      -name '*.c' \
      -exec sed -i 's#\xc2\xa0# #g' {} +
  '';

  nativeBuildInputs = [
    git
    scons
    finalAttrs.passthru.customPython
  ]
  ++ lib.optional stdenv.hostPlatform.isDarwin fixDarwinDylibNames;

  buildInputs = [
    criterion
    libsodium
    ncurses
    parson
    sqlite
  ]
  ++ lib.optional withSystemMsgpackCmp msgpack-cmp
  ++ lib.optional withSystemQcbor qcbor;

  env.NIX_CFLAGS_COMPILE = toString [
    "-Wno-implicit-function-declaration"
    "-Wno-incompatible-pointer-types"
    "-Wno-unused-variable"
  ];

  buildPhase = ''
    runHook preBuild

    mkdir build
    scons -C build -f ../SConstruct

    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall

    mkdir -p $out/{include,lib,bin}
    cp -r include/neuropil* $out/include
    cp -r build/neuropil/lib/* $out/lib
    cp -r build/neuropil/bin/* $out/bin

    runHook postInstall
  '';

  dontStrip = withDebug;

  passthru.updateScript = nix-update-script { };
  passthru.customPython = python3.withPackages (p: [
    p.requests
  ]);

  meta = {
    description = "Secure & distributed M2M cybersecurity mesh";
    # https://pi-lar.gitlab.io/neuropil/intro.html#introduction
    longDescription = ''
      Neuropil is a small c-library which by default adds two layers of
      encryption to communication channels.

      It allows you to address identities (a device, an application, a service
      or a person) worldwide without compromise for privacy or security
      requirements.

      The project embraces modern concepts like named-data networks,
      self-sovereign identities, zero trust architectures and attributes based
      access control to increase the cybersecurity level of its users beyond
      the current state-of-technology.

      In effect its users will benefit from the new way of secure, scalable and
      souvereign data integration to easily comply with legal, organizational,
      operational and compliance regulations and requirements.
    '';
    homepage = "https://gitlab.com/pi-lar/neuropil";
    platforms = lib.platforms.all;
    license = with lib.licenses; [
      osl3
      # src/ext_tools
      bsd2
      gpl2Plus
      x11
    ];
  };
})
