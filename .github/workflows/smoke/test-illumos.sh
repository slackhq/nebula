#!/bin/sh

# Cross-compiles every package's tests for illumos and runs them in the OmniOS VM behind the `omnios` ssh alias.
# Go ships no illumos toolchain, so the binaries are built here and each runs from its package directory for testdata.

set -e -x

cd "$(dirname "$0")/../../.."

OUT=build/illumos-tests
VMSRC=/tmp/nebula-src

# A hung VM fails the step instead of running into the job timeout
SSH_OPTS="-o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=4"

rm -rf "$OUT"
mkdir -p "$OUT"

: >"$OUT/manifest"
# Only the packages that build for illumos; a package with no illumos files would fail go test -c
for pkg in $(GOOS=illumos go list ./...); do
    dir="${pkg#github.com/slackhq/nebula}"
    dir="${dir#/}"
    [ -n "$dir" ] || dir=.
    name="$(echo "$dir" | tr '/.' '__')"
    GOOS=illumos GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$OUT/$name.test" "$pkg"
    if [ -f "$OUT/$name.test" ]; then
        echo "$name $dir" >>"$OUT/manifest"
    fi
done

ssh $SSH_OPTS omnios "rm -rf $VMSRC"
rsync -a -e "ssh $SSH_OPTS" --exclude .git ./ "omnios:$VMSRC/"

# The VM logs in as root, but the tests expect an unprivileged user like every other CI run: root passes the control
# socket's peer check and may create directories a normal user cannot
TESTUSER=nebulatest
ssh $SSH_OPTS omnios "id $TESTUSER >/dev/null 2>&1 || useradd -m -d /export/home/$TESTUSER $TESTUSER; chown -R $TESTUSER $VMSRC"

# Tests that do not apply on illumos skip themselves, and say why in the log
ssh $SSH_OPTS omnios "su $TESTUSER -c 'cd $VMSRC && fail=0; while read -r name dir; do
    echo \"=== \$dir\"
    (cd \"\$dir\" && $VMSRC/$OUT/\$name.test) || fail=1
done <$OUT/manifest; exit \$fail'"
