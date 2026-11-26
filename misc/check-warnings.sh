#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Build drbd out of tree with W=1 and fail on any compiler or modpost
# warning, as the kernel test robot reports them for the in-tree driver.
# Kbuild skips W=1's kernel-doc check for external modules, so kernel-doc
# is not covered here.
#
#   misc/check-warnings.sh [KDIR]
#
# KDIR defaults to the build directory of the running kernel, or, if that
# does not exist (as in a build container), of the only kernel installed
# in /lib/modules. The full output goes to build.log, or to $LOG.
set -euo pipefail

cd "$(dirname "$0")/.."

kdir=${1:-${KDIR:-}}
if [ -z "$kdir" ]; then
	kdir=/lib/modules/$(uname -r)/build
	if [ ! -d "$kdir" ]; then
		releases=$(ls /lib/modules 2>/dev/null || true)
		if [ -z "$releases" ] || [ "$(echo "$releases" | wc -l)" -ne 1 ]; then
			echo "error: no kernel build directory for $(uname -r), and not exactly one in /lib/modules; pass KDIR" >&2
			exit 2
		fi
		kdir=/lib/modules/$releases/build
	fi
fi
log=${LOG:-build.log}

make -C drbd KDIR="$kdir" W=1 -j"$(nproc)" 2>&1 | tee "$log"

# Match the compiler's "file:line:col: warning:" form, so that notices of
# other tools in the build, such as egrep's from the compat generation and
# kbuild's compiler-version note, do not count.
if grep -E '^[^ :]+:[0-9]+:[0-9]+: warning:|^WARNING: modpost:' "$log"; then
	echo "W=1 warnings building against $kdir, see above" >&2
	exit 1
fi
