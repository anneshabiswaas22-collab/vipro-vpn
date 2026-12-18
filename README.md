# Vipro VPN

Mandatory for all changes: [implementation and testing guide](docs/verification.md) · [issue #18](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/18).

Vipro VPN is a cross-platform VPN and proxy client based on [Hiddify](https://github.com/hiddify/hiddify-app). See [releases](https://github.com/anneshabiswaas22-collab/vipro-vpn/releases) for published builds and [issues](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues) for support.

## Build from source

Use Flutter **3.50.2** (Dart **3.14.2**), Go **1.27.5**, Git, Git LFS, Python 3, and GNU Make. Platform builds also need the relevant native compiler and Flutter platform tooling. Add `$(go env GOPATH)/bin` to your executable search path when building mobile or Apple targets.

| Platform | Prepare | Build |
| --- | --- | --- |
| Linux | `make linux-prepare` (see `linux_deps.list` for system packages) | `flutter build linux --release` |
| Windows x64 | `make windows-prepare` from Git Bash with Visual Studio C++ tools and `x86_64-w64-mingw32-gcc` available | `flutter build windows --release` |
| macOS | `make macos-prepare` with Xcode and CocoaPods | `make macos-dist-unsigned` |
| Android | `make android-prepare` with JDK 21 and the Android SDK/NDK | `flutter build apk --release` |
| iOS | `make ios-prepare` with Xcode and CocoaPods | `make ios-validate` |

Run `make build-core-local` to build only the Linux core on the host architecture. The default local build omits the optional Naive/Cronet backend. Set `CORE_NAIVE=1` to include that backend. Linux also needs `CRONET_DIR` set to a prepared cronet-go source tree. To explicitly use prebuilt core releases, pass `CORE_SOURCE=release CORE_URL=https://your-release-host/path` to the platform's prepare target. macOS compiles the shared C launcher directly from `hiddify-core/cmd/launcher/main.c`.

Run `make common-prepare`, then `bash tool/quality/app.sh origin/main` on Linux. Run `make core-deps` at the root before `(cd hiddify-core && go vet -mod=readonly ./...)`. Follow the [full verification matrix](docs/verification.md) before requesting review.

## Privacy

Analytics and startup update checks default to off. Sentry requires a build-supplied `sentry_dsn` and user opt-in for analytics. Diagnostics default to local handling. Manual update checks contact the Vipro VPN GitHub repository. When enabled or used, external routing lists, DNS, connectivity and leak tests contact their respective providers.

Managed Linux and macOS desktops offer a separate, opt-in [usage sharing setting](hiddify-core/docs/telemetry.md). It reports operation timings, error outcomes, byte counts and AI tip token usage to the enrolled organization.

## Optional DNS shield

The [DNS shield setup guide](hiddify-core/docs/dns-shield.md) covers the local HTTPS resolver, scheduled ad and tracker lists, app settings and signed webhook delivery. The shield is opt-in. Its upstream connection is direct unless you configure the VPN mixed proxy.

## Source and attribution

The standalone snapshot includes the exact upstream-pinned Hiddify core, local build wiring, Vipro VPN display names, and defaults for analytics and updates. Internal package names, native interfaces, and data formats retain upstream compatibility. See the [source manifest](hiddify-core/VENDOR_MANIFEST.md) and [license](LICENSE.md).
