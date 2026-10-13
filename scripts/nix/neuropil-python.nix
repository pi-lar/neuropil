# SPDX-FileCopyrightText: 2016-2022 by pi-lar GmbH
# SPDX-License-Identifier: MIT
{
  lib,
  buildPythonPackage,

  # run-time
  clang,
  libsodium,
  neuropil,

  # build-system
  setuptools,

  # dependencies
  cffi,
}:
buildPythonPackage (finalAttrs: {
  pname = "neuropil-python";
  version = neuropil.version;
  pyproject = true;
  dontCheckPythonMetadata = true; # requires pname and version to match setup.py

  src = neuropil.src;
  sourceRoot = "${finalAttrs.src.name}/bindings/python_cffi";

  buildInputs = [
    clang
    libsodium
    neuropil
  ];

  build-system = [
    setuptools
  ];

  dependencies = [
    cffi
  ];
})
