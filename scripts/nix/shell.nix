# SPDX-FileCopyrightText: 2016-2022 by pi-lar GmbH
# SPDX-License-Identifier: MIT
{
  default ? import ./. { },
  pkgs ? default.pkgs,
  version ? "dev",
  withLuajit ? true,
  withPython ? true,
}:
with pkgs;
let
  pythonEnv = python3.withPackages (
    ps: with ps; [
      neuropil_python
    ]
  );
in
mkShell {
  pname = "neuropil-shell";

  packages = [
    clang
    gitMinimal
    neuropil
  ]
  ++ lib.optionals withLuajit [
    neuropil_luajit
    luajit
  ]
  ++ lib.optionals withPython [
    pythonEnv
  ];

  shellHook = ''
    export LD_LIBRARY_PATH="${lib.makeLibraryPath [ neuropil ]}"
  ''
  + lib.optionalString withLuajit ''
    export LUA_PATH="${luajitPackages.getLuaPath neuropil_luajit}"
  '';
}
