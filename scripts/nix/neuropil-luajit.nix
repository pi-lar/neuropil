# SPDX-FileCopyrightText: 2016-2022 by pi-lar GmbH
# SPDX-License-Identifier: MIT
# Run like this:
#   nix-build /path/to/this/directory
# ... build products will be in ./result
{
  lib,
  luajitPackages,
  replaceVars,

  clang,
  luajit,
  neuropil,
}:
luajitPackages.buildLuaPackage {
  pname = "neuropil-luajit";
  version = neuropil.version;

  src = neuropil.src + "/bindings/luajit";

  patches = [
    # Gnerate using:
    # $ git diff --relative=bindings/luajit \
    # bindings/luajit/build.sh >          \
    # scripts/nix/patches/build.sh.patch
    #
    (replaceVars ./patches/build.sh.patch {
      inherit neuropil;
    })
  ];

  buildInputs = [
    clang
    luajit
    neuropil
  ];

  buildPhase = "sh ./build.sh";

  installPhase = ''
    runHook preInstall

    install -Dt "$out/share/lua/${luajit.luaversion}" \
            neuropil.lua
    install -Dt "$out/share/lua/${luajit.luaversion}" \
            build/neuropil_ffi.lua

    runHook postInstall
  '';
}
