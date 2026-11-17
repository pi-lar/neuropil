# SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
# SPDX-License-Identifier: MIT
{
  flake-inputs ? import (fetchTarball {
    url = "https://github.com/fricklerhandwerk/flake-inputs/tarball/4.1.0";
    sha256 = "1j57avx2mqjnhrsgq3xl7ih8v7bdhz1kj3min6364f486ys048bm";
  }),
  flake ? flake-inputs.import-flake { src = ./.; },
  inputs ? flake.inputs,
  system ? builtins.currentSystem,
  pkgs ? import inputs.nixpkgs {
    config = { };
    overlays = [
      # Extend set with neuropil packages
      flake.overlay

      # Override neuropil source, because `import-flake` currently does not
      # handle git submodules, so they're missing from `flake.self.outPath`.
      (final: prev: {
        neuropil = final.callPackage ./scripts/nix/neuropil.nix {
          source = ./.;
          version = "prod";
        };
      })
    ];
    inherit system;
  },
  lib ? import "${inputs.nixpkgs}/lib",
}:
let
  default = lib.makeScope pkgs.newScope (self: {
    inherit
      lib
      pkgs
      flake
      system
      ;

    # $ nix-build -A devPkgs.neuropil
    devPkgs = flake.packages.${system};

    # $ nix-shell
    devShell = self.callPackage ./scripts/nix/shell.nix {
      inherit (self) pkgs;
    };
  });
in
default // default.devPkgs // flake
