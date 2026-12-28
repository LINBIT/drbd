#!/bin/sh
# usage: strip-modules.sh <debug dir> <module>...
#
# Save the debug info of every module to <debug dir>, then strip it from the
# module. The debug file gets the path its module has below
# drbd/build-current/, which is also its path below updates/ once installed.

set -e

dbg_dir=$1
shift

for ko in "$@"; do
	dbg="$dbg_dir/${ko#drbd/build-current/}"
	install -d "$(dirname "$dbg")"
	objcopy --only-keep-debug "$ko" "$dbg"
	strip --strip-debug "$ko"
done
