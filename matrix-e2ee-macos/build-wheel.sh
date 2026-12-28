#!/bin/sh
# Rebuild wheels/python_olm-3.2.16-cp311-abi3-macosx_11_0_arm64.whl from the PyPI sdist.
#
# The sdist's vendored libolm does not compile with current Apple Clang: List<T>::operator=
# (libolm/include/olm/list.hh) dereferences the List instead of the element pointer.
# patches/libolm-list-copy-assignment.patch fixes that one line. The extension only uses the
# CPython stable ABI (cffi builds _libolm.abi3.so), so the wheel is tagged cp311-abi3 and serves
# every CPython >= 3.11. Requires: macOS on Apple silicon, Xcode command line tools, uv.
set -eu

sdist_url=https://files.pythonhosted.org/packages/b8/eb/23ca73cbdc8c7466a774e515dfd917d9fbe747c1257059246fdc63093f04/python-olm-3.2.16.tar.gz
sdist_sha256=a1c47fce2505b7a16841e17694cbed4ed484519646ede96ee9e89545a49643c9

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL "$sdist_url" -o "$work/python-olm-3.2.16.tar.gz"
echo "$sdist_sha256  $work/python-olm-3.2.16.tar.gz" | shasum -a 256 -c -
tar -xzf "$work/python-olm-3.2.16.tar.gz" -C "$work"
patch -d "$work/python-olm-3.2.16" -p1 < "$here/patches/libolm-list-copy-assignment.patch"

# Clang honours MACOSX_DEPLOYMENT_TARGET; setuptools tags the wheel with the build host's macOS
# instead, so the platform tag is set explicitly after checking the binary's real minimum.
# -Wl,-S drops the debug map, which would otherwise embed this machine's temporary build path.
MACOSX_DEPLOYMENT_TARGET=11.0 LDFLAGS=-Wl,-S \
    uv build --wheel --python 3.11 --out-dir "$work/dist" "$work/python-olm-3.2.16"
so=$(find "$work/python-olm-3.2.16/build" -name '_libolm.abi3.so' | head -n 1)
otool -l "$so" | grep -q 'minos 11.0' || { echo "error: $so does not target macOS 11.0" >&2; exit 1; }
if strings -a "$so" | grep -q -F "$(cd "$work" && pwd -P)"; then
    echo "error: $so embeds the build directory path" >&2
    exit 1
fi
uvx --from wheel==0.45.1 wheel tags --python-tag cp311 --abi-tag abi3 --platform-tag macosx_11_0_arm64 \
    --remove "$work"/dist/python_olm-3.2.16-*.whl

rm -f "$here"/wheels/python_olm-*.whl
cp "$work"/dist/python_olm-3.2.16-cp311-abi3-macosx_11_0_arm64.whl "$here/wheels/"
echo "wrote $here/wheels/python_olm-3.2.16-cp311-abi3-macosx_11_0_arm64.whl"
