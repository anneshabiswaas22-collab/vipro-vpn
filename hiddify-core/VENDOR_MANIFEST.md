# Source provenance

| Component | Upstream revision imported | License |
| --- | --- | --- |
| [Hiddify app](https://github.com/hiddify/hiddify-app) | `main` at `52eae018caa8c6d9d60b5108245fb2a2d2ec9700` | Hiddify Extended GPL v3, [license](../LICENSE.md) |
| [hiddify-core](https://github.com/hiddify/hiddify-core) | `v3`, exact app gitlink `e2975bc3daf6a7571623637deebd9beb54fcfaba` | GPL v3 with additional terms, [license](LICENSE.md) |
| [flutter_animate](https://pub.dev/packages/flutter_animate/versions/4.5.2) | 4.5.2 with the app's patch, app commit above, Git tree `8c0434b9ae9c4d3514cef2569f8767d8dadafc38` | [BSD 3-Clause](../third_party/flutter_animate/LICENSE) |
| [launch_at_startup](https://pub.dev/packages/launch_at_startup/versions/0.5.1) | 0.5.1 with the app's patch, app commit above, Git tree `f93d454211fb84b63be07b0699938a91c5531ef0` | [MIT](../third_party/launch_at_startup/LICENSE) |

The two Flutter packages were directories in the app checkout. The app records the upstream package versions and its patches in each package's `HIDDIFY.md`.

The core's local Go replacements are pinned in [tool/core-dependencies.lock](../tool/core-dependencies.lock). `make core-deps` resolves those exact source revisions over HTTPS into ignored directories. Other Go dependencies use the normal Go module proxy and checksum database.
