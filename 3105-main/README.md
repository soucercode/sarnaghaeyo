<p align="center">
  <img src="docs/images/app-icon.png" width="132" alt="Proxy SHOP DHP app icon">
</p>

<h1 align="center">3105</h1>

<p align="center">
  A native iOS workspace for app-container files, portable patches, limited cleanup, and PosterBoard wallpaper packages.
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-1.0%20beta%203-E6753A?style=flat-square">
  <img alt="iOS" src="https://img.shields.io/badge/iOS-15.0%20–%2018.7.1%20%7C%2026.0–26.6.1%20%7C%2027%20beta-222222?style=flat-square">
  <img alt="Swift" src="https://img.shields.io/badge/Swift-5-F05138?style=flat-square&logo=swift&logoColor=white">
  <img alt="Languages" src="https://img.shields.io/badge/languages-English%20%7C%20Tiếng%20Việt%20%7C%20简体中文-E6753A?style=flat-square">
</p>

<p align="center">
  <a href="README.vi.md">Tiếng Việt</a> ·
  <a href="#compatibility">Compatibility</a> ·
  <a href="#license">License</a>
</p>

> [!WARNING]
> 3105 is beta software for research and personal device management. Keep a backup and use it only on devices and data you own. Simulator screenshots demonstrate UI only; they do not verify device-level access.

## Preview

<p align="center">
  <img src="docs/images/home.png" width="245" alt="3105 Home">
  &nbsp;
  <img src="docs/images/patches.png" width="245" alt="3105 Patches">
  &nbsp;
  <img src="docs/images/cleaner.png" width="245" alt="3105 Cleaner">
</p>

## Highlights

- **App Data Browser** — resolves volatile container UUIDs to stable app bundle identifiers and exposes a native file workspace.
- **File operations** — search, import multiple files, rename, delete, create files and folders, and safely handle name conflicts.
- **Portable `.3105` patches** — bundle-based rules survive container-ID changes between devices; projects may include files or folders and support optional password protection.
- **Limited Cleaner** — scans only each app's `Library/Caches` and `tmp`, shows the recoverable size, and requires confirmation before deletion.
- **Wallpaper Lab** — imports `.tendies` packages, validates payloads, journals installed items, and resets only content installed by 3105.
- **No jailbreak installation** — 3105 does not install a persistent jailbreak, bootstrap, or daemon and does not inject code into third-party apps. Because it still uses device exploits and can modify app data, no universal guarantee can be made against every app's integrity or jailbreak-detection policy.
- **Localized interface** — English, Vietnamese, and Simplified Chinese.

## Compatibility

One shared IPA for iPhone & iPad. Only the ranges below are verified on real devices
(one source of truth: `helpers/SupportPolicy.swift`).

| System | Verified range | Exploit path |
| --- | --- | --- |
| iOS 15 | 15.0 → 15.8.x | Userland `bad_query` (MCM) |
| iOS 16 | 16.0 → 16.7.x | Userland `bad_query` (MCM) |
| iOS 17 | 17.0 → 17.7.x | Kernel `kexploit_opa334` |
| iOS 18 | 18.0 → 18.7.1 | Kernel `kexploit_opa334` |
| iOS 26 | 26.0 → 26.6.2 | Userland MCM / `bad_query` (MHA-C2) |
| iOS 27 | 27.0 beta 1–4: `24A5355q` · `24A5370h` · `24A5380h` · `24A5390f` | Userland MCM / `bad_query` (MHA-C2) |

**Not supported** — the app still opens, but patching is not verified and the app now says so instead of claiming 100%:
below iOS 15.0, `18.7.2` and later 18.x, `26.6.3` and later 26.x, any iOS 27.0 build outside the four listed, iOS 27.1 and later.

- iOS 17–18: kernel R/W is required before writing. Tap **Run kernel exploit** on the home screen once after each app launch (10–30 s, the device may freeze briefly). A failed attempt aborts instead of killing the app.
- iOS 26+: the sandbox-escape stage (`sandbox_escape`) must pass; the app verifies it by writing a probe file outside the sandbox.


## Installation notes

- Device functionality requires signing with an **enterprise certificate**.
- SideStore, AltStore, 3uTools, and LiveContainer are not supported installation paths.
- The target bundle identifier is intentionally `com.apple.mobile.MobileHouseArrest`; changing it can break the MHA-C2 app-container workflow.
- The source tree does not contain certificates, provisioning profiles, signed applications, or IPA files; release assets may provide an unsigned IPA.

## Project layout

```text
3105/
├── ThreeOneOSFive/          # SwiftUI app, helpers, native bridges, localizations
├── ThreeOneOSFive.xcodeproj # Xcode project and 3105 scheme
└── docs/images/             # Repository artwork and current UI previews
```

## Security and responsible use

Do not publish logs, app containers, cookies, account databases, or patch payloads containing personal data. Report security-sensitive issues privately to the maintainer.

## Credits

3105 is developed and designed by [YangJiii](https://x.com/duongduong0908). The project builds on research and community work from FilzaSlop, Pocket Poster/Nugget, CrazyMind90, forcequitOS, Dopamine, and their contributors. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attribution and upstream links.

## License

Original portions of 3105 are distributed under the [GNU General Public License v3.0](LICENSE). Third-party components remain subject to their respective upstream copyright and license terms; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
