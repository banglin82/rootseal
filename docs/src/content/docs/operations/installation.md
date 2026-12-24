---
title: Installation (RPM)
description: Building and installing the Rootseal RPM packages, including FIPS variants.
---

Each `v*` git tag publishes RPMs to
[GitHub Releases](https://github.com/banglin82/rootseal/releases). CI builds
them with GoReleaser `nfpms` (see `.goreleaser.yaml`). The binaries are
statically linked, so the same RPM works on EL9, EL10, and other RPM-based
distributions. `packaging/rootseal.spec` remains available for local
`rpmbuild` builds.

## Packages

| Package | Contents |
|---|---|
| `rootseal` | The host agent (`rootseal`) and initramfs/systemd integration. |
| `rootseal-controlplane` | The control plane server and admin CLI. |
| `rootseal-fips` | FIPS 140-3 build of the agent (see [FIPS builds](../fips/)). |
| `rootseal-controlplane-fips` | FIPS 140-3 build of the control plane. |

## Requirements

Building with `packaging/rootseal.spec` needs **Go ≥ 1.27.5**
(`BuildRequires: golang >= 1.27.5`). If your distribution's packaged Go is
older, install Go 1.27.5 separately and pass `--nodeps` to `rpmbuild`.

## Build from source

```sh
# Vendor modules so the build is hermetic
go mod vendor

# Set up the rpmbuild tree and stage the source
rpmdev-setuptree
VERSION=0.1.0
# Stage committed files plus vendor/ only, so local secrets are never packaged
stage=$(mktemp -d)
git archive --prefix=rootseal-${VERSION}/ HEAD | tar -x -C "$stage"
cp -R vendor "$stage/rootseal-${VERSION}/"
tar -czf ~/rpmbuild/SOURCES/rootseal-${VERSION}.tar.gz -C "$stage" rootseal-${VERSION}
rm -rf "$stage"
cp packaging/rootseal.spec ~/rpmbuild/SPECS/rootseal.spec

# Build the default packages
rpmbuild -ba --define "_pkgver ${VERSION}" --define "_pkgrel 1" \
    ~/rpmbuild/SPECS/rootseal.spec
```

### Build the FIPS subpackages

Pass `--with fips_build`:

```sh
rpmbuild -ba --with fips_build \
    --define "_pkgver ${VERSION}" --define "_pkgrel 1" \
    ~/rpmbuild/SPECS/rootseal.spec
```

## Versioning and changelog

Released packages take their version from the `v*` git tag, and GoReleaser
generates the release notes from git history.

For local builds, `Version` / `Release` come from `--define "_pkgver"` /
`--define "_pkgrel"` (defaulting to `0.1.0` / `1`), and
`packaging/gen-changelog.sh` can generate a `%changelog` block:

```sh
# Generate a changelog block for a version/release from git history
sh packaging/gen-changelog.sh 1.2.0 1
```

## Install

```sh
# x86_64 shown; use the aarch64 files on ARM
sudo dnf install ./rootseal-[0-9]*.x86_64.rpm ./rootseal-controlplane-[0-9]*.x86_64.rpm
```

Then configure the service via environment variables — see
[Configuration](../configuration/).
