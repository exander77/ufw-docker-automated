#!/bin/sh
set -eu

usage() {
    cat <<'EOF'
Usage: scripts/build-deb.sh [--version VERSION] [--arch ARCH] [--output DIR] [--binary FILE]

Build a Debian package without installing it. Requires dpkg-deb and Go unless
--binary supplies an already built Linux executable for the selected architecture.
Defaults: VERSION=0.12.0~dev.2, ARCH=host Debian architecture, OUTPUT_DIR=./dist.
SOURCE_DATE_EPOCH defaults to the latest commit timestamp for reproducible archives.
Supported architectures: amd64, arm64, armhf (ARMv7), armel (ARMv5).
EOF
}

project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
package_version=${VERSION:-0.12.0~dev.2}
package_arch=${ARCH:-$(dpkg --print-architecture)}
output_dir=${OUTPUT_DIR:-"$project_dir/dist"}
binary=${BINARY:-}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version|--arch|--output|--binary)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf 'Missing value for %s\n' "$1" >&2
                exit 2
            fi
            case "$1" in
                --version) package_version=$2 ;;
                --arch) package_arch=$2 ;;
                --output) output_dir=$2 ;;
                --binary) binary=$2 ;;
            esac
            shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
done

dpkg --validate-version "$package_version"
case "$package_arch" in
    amd64) go_arch=amd64; go_arm= ;;
    arm64) go_arch=arm64; go_arm= ;;
    armhf) go_arch=arm; go_arm=7 ;;
    armel) go_arch=arm; go_arm=5 ;;
    *) printf 'Unsupported Debian architecture: %s\n' "$package_arch" >&2; exit 2 ;;
esac

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$project_dir" log -1 --format=%ct 2>/dev/null || printf '0')
fi
case "$SOURCE_DATE_EPOCH" in
    ''|*[!0-9]*) printf 'SOURCE_DATE_EPOCH must be a nonnegative integer\n' >&2; exit 2 ;;
esac
export SOURCE_DATE_EPOCH
umask 022

stage=$(mktemp -d "${TMPDIR:-/tmp}/ufw-docker-deb.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT HUP INT TERM
chmod 0755 "$stage"
mkdir -p "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/lib/systemd/system" \
    "$stage/usr/share/doc/ufw-docker-automated" "$stage/usr/share/man/man1" \
    "$stage/usr/share/lintian/overrides" "$output_dir"
output_dir=$(CDPATH='' cd -- "$output_dir" && pwd)

if [ -n "$binary" ]; then
    install -m 0755 "$binary" "$stage/usr/bin/ufw-docker-automated"
else
    (
        cd "$project_dir"
        CGO_ENABLED=0 GOOS=linux GOARCH="$go_arch" GOARM="$go_arm" \
            go build -mod=readonly -trimpath -buildvcs=false \
            -ldflags="-s -w -X main.version=$package_version" \
            -o "$stage/usr/bin/ufw-docker-automated" .
    )
fi

install -m 0644 "$project_dir/packaging/ufw-docker-automated.service" \
    "$stage/usr/lib/systemd/system/ufw-docker-automated.service"
install -m 0644 "$project_dir/packaging/README.Debian" \
    "$stage/usr/share/doc/ufw-docker-automated/README.Debian"
install -m 0644 "$project_dir/packaging/copyright" "$stage/usr/share/doc/ufw-docker-automated/copyright"
install -m 0644 "$project_dir/packaging/lintian-overrides" "$stage/usr/share/lintian/overrides/ufw-docker-automated"
gzip -n -9 -c "$project_dir/packaging/changelog" > "$stage/usr/share/doc/ufw-docker-automated/changelog.gz"
gzip -n -9 -c "$project_dir/packaging/ufw-docker-automated.1" > "$stage/usr/share/man/man1/ufw-docker-automated.1.gz"
for script in postinst prerm postrm; do
    install -m 0755 "$project_dir/packaging/$script" "$stage/DEBIAN/$script"
done

installed_size=$(du -sk "$stage/usr" | cut -f1)
cat > "$stage/DEBIAN/control" <<EOF
Package: ufw-docker-automated
Version: $package_version
Section: admin
Priority: optional
Architecture: $package_arch
Maintainer: ufw-docker-automated maintainers <shinebayar-g@users.noreply.github.com>
Installed-Size: $installed_size
Depends: ufw, init-system-helpers (>= 1.54~)
Recommends: docker-compose-plugin | docker-compose-v2
Suggests: docker.io
Homepage: https://github.com/shinebayar-g/ufw-docker-automated
Description: Reconcile UFW firewall rules with running Docker containers
 Manages container firewall rules from Docker and Compose metadata, with
 full reconciliation, dry-run previews, and restart recovery.
 Fresh installations remain inactive. Existing manual services are migrated.
 Configure UFW before enabling the service.
EOF
(
    cd "$stage"
    find usr -type f -print | LC_ALL=C sort | xargs md5sum > DEBIAN/md5sums
)
find "$stage" -print0 | xargs -0 touch -h -d "@$SOURCE_DATE_EPOCH"
package_path="$output_dir/ufw-docker-automated_${package_version}_${package_arch}.deb"
dpkg-deb --root-owner-group --build "$stage" "$package_path"
printf '%s\n' "$package_path"
