# Sipral Phone

Your PBX extension on your iPhone or Android phone, free. Type in the account your PBX or provider gave you and call: Sipral Phone is a SIP softphone built on the Sipral stack, and the full source of a working app for anyone building their own.

- **Calls on the system's own screen:** CallKit on iOS, Telecom on Android, so a call goes on through the lock screen, Bluetooth, the car and a cellular call arriving during it.
- **Calls that move with you:** a call keeps going when the phone moves between Wi-Fi and cellular.
- **Encrypted where the PBX is:** SIP over TLS, and SRTP offered or required.
- **What a phone needs:** a keypad, Recents, the phone's contacts, blind transfer, voicemail with a message count, and errors written in plain words.
- **Private:** beyond your own server, it sends nothing anywhere except the log you choose to share. Contacts are read, never changed.

It holds one SIP account and rings while it is open. When it leaves the screen with no call up it unregisters, so that callers reach your voicemail at once, and it registers again when you come back.

The app is in English and is identified as `org.sipral.phone` on both platforms.

## iOS

`apps/phone/ios` is an Xcode project (`SipralPhone.xcodeproj`) for iOS 15 and later, SwiftUI with CallKit. It links the Sipral Swift package that `scripts/package/xcframework.sh` builds from this tree into `target/ios-app/apple/spm`, so the app always runs the library of the checkout it is built from.

```sh
scripts/package/ios-app.sh --app phone
```

builds the XCFramework and the Swift package, draws the icon from `assets/sipral-mark.svg`, and builds the app for the simulator and, unsigned, for a phone. The products go to `target/ios-app/phone`. More options:

```sh
xcrun simctl list devices available            # a simulator's UDID
scripts/package/ios-app.sh --app phone --test UDID               # and the unit tests on that simulator
scripts/package/ios-app.sh --app phone --reuse-xcframework       # skip the XCFramework once it is built
DEVELOPMENT_TEAM=ABCDE12345 scripts/package/ios-app.sh --app phone --archive   # signed, and an IPA for App Store Connect
```

To build from Xcode, run the script once (so the Swift package exists), then open `apps/phone/ios/SipralPhone.xcodeproj`. The signing team goes in `apps/phone/ios/Local.xcconfig`, which git ignores:

```
DEVELOPMENT_TEAM = ABCDE12345
SIPRAL_PHONE_BUNDLE_ID = org.example.phone
```

The iOS simulator has no CallKit, so there the app rings and answers in its own screen; on a phone every call goes through the system's call screen.

## Android

`apps/phone/android` is a Gradle project: Jetpack Compose and Material 3 over the Kotlin binding (`sipral.aar`) and the telecom helper, which its settings include from `bindings/kotlin/android/telecom`. Minimum Android 8.0 (API 26), target API 37.

Built with the binding, the helper and the sample, its unit tests and the licence audit, inside the build image:

```sh
scripts/package/android.sh --out DIR --accept-android-sdk-licenses [--with-opus] [--release [--phone-version-code N]]
```

This writes `sipral-phone.apk` (debug-signed) and, with `--release`, `sipral-phone-release-unsigned.apk` and `.aab`, signed afterwards on the machine that holds the upload key:

```sh
scripts/package/android-sign.sh --in DIR --app phone
```

On a workstation with the Android SDK, once `target/android/maven` holds `sipral.aar` (the local repository android.sh writes; `-Psipral.repo=DIR` names another):

```sh
cd apps/phone/android
gradle :app:assembleDebug :app:testDebugUnitTest
```

The version name is the workspace version; the version code is 100 000 000 + (major·10000 + minor·100 + patch)·100, plus one for the build with Opus, so it never meets the sample's.

## Test hooks in debug builds

Both apps can be given an account without typing it, so that a test run on a simulator, an emulator or a lab phone never types a password into a screen. Release builds ignore both hooks.

**iOS: the launch environment.** A debug build reads `SIPRAL_PHONE_*` variables from its environment (`LaunchScript.swift`). `xcrun simctl launch` passes every `SIMCTL_CHILD_<NAME>` to the app as `<NAME>`, and on a phone Xcode's scheme editor or `devicectl ... --environment-variables` does the same:

```sh
SIMCTL_CHILD_SIPRAL_PHONE_SERVER=pbx.example.com \
SIMCTL_CHILD_SIPRAL_PHONE_USER=152 \
SIMCTL_CHILD_SIPRAL_PHONE_PASSWORD="$PASSWORD" \
SIMCTL_CHILD_SIPRAL_PHONE_CALL=170 \
SIMCTL_CHILD_SIPRAL_PHONE_CALL_SECONDS=20 \
  xcrun simctl launch UDID org.sipral.phone
```

The account variables are `_SERVER`, `_PORT`, `_TRANSPORT` (`udp`, `tcp`, `tls`), `_USER`, `_AUTH_USER`, `_PASSWORD`, `_PROXY`, `_SRTP` (`off`, `offered`, `required`), `_DTMF_MODE` (`rfc4733`, `info`), `_VOICEMAIL`, and `_REGISTER=0` for a peer with no registrar. An account given this way skips the first-run screens and is used for that run only, unless `SIPRAL_PHONE_SAVE=1` keeps it. `_CALL` dials once registered (`_CALL_AFTER` seconds later), `_CALL_SECONDS` hangs up after that long, `_DTMF` sends digits three seconds into the call, `_ANSWER=1` answers a call ringing in the app's own screen, `_EVIDENCE=1` writes the log file when a call ends, `_UNREGISTER=1` unregisters then, and `_SCREEN_ON=1` keeps the screen on. `_VIDEO=1` calls with video, and `LaunchScript.swift` lists what presses the camera's buttons.

**Android: a file handed over with `run-as`.** A debug build reads `files/account-import.properties` from its own storage once, when the process starts, and deletes it; the account then lives in the app's store with its password sealed by the Keystore. Only a debuggable build lets `run-as` write there:

```sh
adb shell run-as org.sipral.phone sh -c 'cat > files/account-import.properties' < account.properties
```

The keys are `server`, `username`, `password`, and optionally `name`, `auth_user`, `transport` (`udp`, `tcp`, `tls`), `encryption` (`off`, `preferred`, `required`), `outbound_proxy`, `stun` and `voicemail`. `files/video-test.properties` says how a test run wants video (`VideoTest.kt`).

`interop/video/iphone.sh` and `interop/video/android.py` use these to make a whole call with video on a simulator and on an emulator, the camera turned off and on and the network changed in the middle, and say what held. Both take a real phone too, unlocked and on the same network as the machine that runs them, and with `camera` they send the camera's picture.
