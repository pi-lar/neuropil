# SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
# SPDX-License-Identifier: MIT

# IMPORTANT: make sure to initialize git submodules before
# using this shell:
#
# $ git submodule update --init --recursive --force
{
  default ? import ./. { },
}:
default.devShell
