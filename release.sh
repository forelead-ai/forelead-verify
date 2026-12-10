#!/bin/sh
# Builds a release of forelead-verify from this tree: the command for Linux,
# macOS and Windows, each on amd64 and arm64, and the web page, as plain files,
# with the licence, the notice and the third-party notices beside them and a
# SHA256SUMS file over all of them. Everything is built twice, each time from
# an empty build cache, and nothing is written unless both builds are the
# same, byte for byte. It is made so that a rebuild with the same Go release
# gives the same files.
#
# Usage: sh release.sh VERSION        for example: sh release.sh v1.0.0
# The files go into ../forelead-verify-VERSION, beside this tree. In a git
# checkout, the tree must be the commit tagged VERSION, with nothing changed.
set -eu
# Git answers for this checkout as it is: no replace ref standing in for a
# commit, no other repository or index named in the environment.
export GIT_NO_REPLACE_OBJECTS=1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_REPLACE_REF_BASE
fail() { echo "release.sh: $*" >&2; exit 1; }
[ $# -eq 1 ] || { echo "usage: sh release.sh VERSION (for example v1.0.0)" >&2; exit 2; }
version=$1
case $version in *[!0-9A-Za-z.-]*) fail "a version looks like v1.0.0 or v1.0.0-rc.1" ;; esac
printf '%s\n' "$version" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?' ||
  fail "a version looks like v1.0.0 or v1.0.0-rc.1"
cd "$(dirname "$0")"
out=$(cd .. && pwd -P)/forelead-verify-$version
[ ! -e "$out" ] && [ ! -L "$out" ] || fail "$out already exists"
toolchain=$(sed -n 's/^toolchain //p' go.mod)
[ -n "$toolchain" ] || fail "go.mod names no toolchain"
if [ -e .git ]; then
  changed=$(git status --porcelain --untracked-files=all --ignored) || fail "git could not read this checkout"
  [ -z "$changed" ] || fail "the checkout has changed, untracked or ignored files:
$changed"
  tagged=$(git rev-parse -q --verify "refs/tags/$version^{commit}") || fail "there is no tag $version"
  [ "$(git rev-parse HEAD)" = "$tagged" ] || fail "the checkout is not the commit tagged $version"
  # git status trusts the index, which can be told to look away from an edit
  # (assume-unchanged, skip-worktree), so every file is also hashed as it is.
  athead=$(git ls-tree -r HEAD | cut -d' ' -f3- | tr '\t' ' ' | LC_ALL=C sort)
  ondisk=$(find . -path ./.git -prune -o \( -type f -o -type l \) -print | sed 's#^\./##' |
    while read -r f; do echo "$(git hash-object --no-filters -- "$f") $f"; done | LC_ALL=C sort)
  [ "$athead" = "$ondisk" ] || fail "these files are not byte for byte as the commit tagged $version has them:
$(printf '%s\n' "$athead" "$ondisk" | LC_ALL=C sort | uniq -u | cut -d' ' -f2- | LC_ALL=C sort -u)
(git status was told to ignore an edit, or line ends were converted on checkout: check out again with core.autocrlf=false)"
else
  echo "release.sh: this tree is not a git checkout, so whether it is the commit tagged $version, unchanged, was not checked"
fi

# What decides the bytes: the exact Go release named in go.mod, no C compiler,
# and no build setting taken from the environment or from "go env -w" (GOENV=off
# ignores that file, so a proxy setting must be in the environment; GOTOOLCHAIN
# is set here, to the release go.mod names). A module that is downloaded is
# always checked against go.sum, and a Go release against the checksum
# database.
unset GOFLAGS GOAMD64 GOARM GOARM64 GO386 GOPPC64 GORISCV64 GOMIPS GOMIPS64 GOWASM GOEXPERIMENT GOFIPS140 \
  GOOS GOARCH GOCACHEPROG GOTOOLDIR GODEBUG GO_EXTLINK_ENABLED GOSUMDB GONOSUMDB GOPRIVATE GOINSECURE
export GOENV=off GOWORK=off GOTOOLCHAIN="$toolchain" CGO_ENABLED=0 LC_ALL=C
have=$(go env GOVERSION) || fail "go could not run $toolchain. Install that Go release, or let the go command fetch it: here it reads GOPROXY from the environment, not from go env -w"
[ "$have" = "$toolchain" ] || fail "this needs Go $toolchain exactly, and go is $have"
go mod verify > /dev/null || fail "the modules in the module cache are not the ones go.sum names"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# build NAME: every release file into $work/NAME, from an empty build cache.
build() {
  d=$work/$1
  mkdir "$d" "$work/cache-$1"
  for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
    os=${target%/*} arch=${target#*/} ext=
    case $os in windows) ext=.exe ;; esac
    GOCACHE=$work/cache-$1 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
      -o "$d/forelead-verify-$version-$os-$arch$ext" ./cmd/forelead-verify
  done
  GOCACHE=$work/cache-$1 go run -buildvcs=false ./cmd/forelead-verify/page -o "$work/page-$1" -version "$version" > /dev/null
  mv "$work/page-$1/audit-verify.html" "$d/forelead-verify-$version.html"
  cp LICENSE NOTICE THIRD_PARTY_NOTICES "$d/"
}
build first
build second
(cd "$work/first" && ls) > "$work/first.list"
(cd "$work/second" && ls) > "$work/second.list"
cmp -s "$work/first.list" "$work/second.list" || fail "the two builds made different files"
while read -r f; do
  cmp -s "$work/first/$f" "$work/second/$f" || fail "$f differs between the two builds, so it would not rebuild to the same bytes"
done < "$work/first.list"

# The worked example in examples/ must be what this code makes.
GOCACHE=$work/cache-first go test -buildvcs=false -count=1 -run '^TestWorkedExample$' ./cmd/forelead-verify \
  -args -example-dir "$work/examples" > /dev/null
diff -r examples "$work/examples" > /dev/null || fail "examples/ is not what this code generates"

mkdir "$out"
while read -r f; do mv "$work/first/$f" "$out/$f"; done < "$work/first.list"
cd "$out"
if command -v sha256sum > /dev/null; then
  sha256sum -- $(cat "$work/first.list") > SHA256SUMS
else
  shasum -a 256 -- $(cat "$work/first.list") > SHA256SUMS
fi
cat SHA256SUMS
echo "release $version: $out"
