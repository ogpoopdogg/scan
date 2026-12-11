# Scan: Android malware, spyware and backdoor scanner

Built for a Samsung Galaxy S23 Ultra, and works on other Android 13+ phones. **It only detects things.** It never deletes or changes anything on its own.

There are two tools. Both use the same detection feeds, which are refreshed and signed every day.

| | Phone app (`scan.apk`) | Windows scanner (`droidscan.exe`) |
|---|---|---|
| Runs on | The phone | A Windows PC, over a USB cable |
| Install needed | No root | None: one portable `.exe` with `adb` built in |
| Sees | Apps, special access, settings, hardware attestation, DNS lookups | Everything the app sees, plus the boot and firmware properties, running processes, `/data/local/tmp`, and deep scans of the APK files |

## What it checks

- **Known-bad apps**: package names, signing certificates and APK SHA-256 hashes from the feeds below.
- **Behaviour** (this catches malware that changes its fingerprint on every phone): sideloaded apps, hidden apps with no icon, Accessibility services, device admins, device owner, notification readers, apps holding 4 or more surveillance permissions, apps allowed to install other apps.
- **Firmware and boot**: security patch age, verified-boot state, bootloader lock, Knox warranty bit (best effort), build keys and type, SELinux, `su` binaries. The app also uses **hardware key attestation**: the phone's secure chip signs its real lock state, boot state and patch level. The app checks that this chain ends at Google's published roots and isn't on Google's revocation list.
- **Network**: global proxy, Private DNS, always-on VPN, Wireless debugging. The optional **DNS monitor** in the app answers lookups of known spyware and C2 domains with "not found" and alerts you.
- **Deep APK scan** (Windows tool): copies sideloaded APKs to a temporary folder, checks hashes and signing certificates, runs YARA rules over the code, and runs ClamAV if you have it.
- **Change alerts**: every scan is compared with the previous one. A new device admin, Accessibility service or sideloaded app is flagged. So is a patch level that went backwards.
- **Daily scans** (app): runs in the background and notifies you only about medium or high findings.
- **Optional forensic pass**: collect with [AndroidQF](https://github.com/mvt-project/androidqf), then run `droidscan.exe scan --androidqf <folder>`, which runs [MVT](https://docs.mvt.re/) (bundled in the `.exe`) against public spyware indicators.

## Detection feeds

The [Refresh detection feeds](.github/workflows/feeds.yml) workflow rebuilds `bundle.json` daily from these sources:

- [Echap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators): stalkerware package names, certificates, sample hashes and C2 domains.
- [MVT indicators](https://github.com/mvt-project/mvt-indicators): indicators from public spyware investigations (Amnesty International, Citizen Lab, Google and others).
- [MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch): recent malicious APK hashes. This source needs a free API key stored as a secret.

The workflow signs the bundle with Ed25519. Both tools refuse to use a bundle whose signature doesn't match the public key built into them. If the signed bundle is unavailable, they fall back to fetching Echap directly over HTTPS and tell you so.

## Using it on Windows without installing anything

1. Download `droidscan.exe`, `scan.apk` and `SHA256SUMS.txt` from the [latest release](https://github.com/ogpoopdogg/scan/releases/latest).
2. Check the download. In PowerShell, run `Get-FileHash .\droidscan.exe` and compare the result with `SHA256SUMS.txt`. Anyone with the GitHub CLI can also run `gh attestation verify droidscan.exe --repo ogpoopdogg/scan`, which proves the file was built by this repo's GitHub Actions.
3. On the phone, open Settings > About phone > Software information and tap **Build number** 7 times. Then go to Developer options and turn on **USB debugging**.
4. Plug in the phone, double-click `droidscan.exe`, and tap **Allow** on the phone. The HTML report opens when the scan is done and is also saved in `%USERPROFILE%\droidscan-reports`.
5. Turn USB debugging off afterwards.

To install the app over the cable, run `droidscan.exe install-app scan.apk` in the same folder. This is the only command that writes to the phone, and it runs only when you ask for it. You can also open `scan.apk` on the phone and allow the install.

**If you think the PC itself may be compromised:** a scan run from that PC can't be fully trusted, because malware on the PC could change the results. Prefer the phone app, or run the `.exe` from a computer you trust.

## Honest limits

- No scanner is bulletproof. A clean result means nothing known was found, not that the phone is proven safe.
- Without root, no app or USB tool can read other apps' private data, kernel memory, or the modem, bootloader and TrustZone code. Rooting to see more would weaken the phone and permanently trip Samsung's Knox fuse.
- Apps that use their own encrypted DNS (for example, a browser's Secure DNS) bypass the DNS monitor. Android allows only one VPN at a time.
- The YARA rules in `desktop/droidscan/rules` are original, generic heuristics, not family signatures. A match means "look closer".
- If you suspect stalkerware, removing it can alert the person who installed it. Read the [Stop Stalkerware survivor guide](https://stopstalkerware.org/information-for-survivors/) first.

## Repository setup (one time)

Under GitHub Settings > Secrets and variables > Actions, add:

- `FEED_SIGNING_KEY` (secret) and `FEED_PUBLIC_KEY` (variable): the feed-signing key pair. Create them once with `droidscan.exe keygen` on a computer you trust, paste them in, and close the window; the private key is not saved anywhere. Without them, the feed workflow refuses to publish and both tools use the unsigned direct fallback.
- `ABUSECH_AUTH_KEY` (optional): a free key from [auth.abuse.ch](https://auth.abuse.ch/) that adds MalwareBazaar hashes.
- `SCAN_KEYSTORE_BASE64`, `SCAN_KEYSTORE_PASSWORD`, `SCAN_KEY_ALIAS`, `SCAN_KEY_PASSWORD` (recommended): a fixed APK signing key. Without these, each build is signed with a throwaway debug key. Android then refuses updates, so you would have to uninstall the old app first.

To publish a release, push a tag such as `v0.1.0`. The workflow builds both files, writes checksums, creates build attestations and attaches everything to the release.

## Developing

```
pip install -e "desktop[yara,dev]"
pytest desktop/tests          # runs every check against a simulated phone
gradle -p android assembleRelease   # Gradle 9.6, JDK 21, Android SDK 36
```
