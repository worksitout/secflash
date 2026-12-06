#!/bin/bash
# Clean-up helper.
STEAMROOT="$(cd "${0%/*}" && echo "$PWD")"
rm -rf "$STEAMROOT/"*  # expect: own-sh-rm
rm -rf $BUILD_DIR  # expect: own-sh-rm
rm -fr "$1"/cache  # expect: own-sh-rm
rm -r ${CACHE}/tmp  # expect: own-sh-rm
