# QRBased Sentinel Android

This Android application is a secure mobile shell for the deployed QRBased Sentinel system at `https://qrbasedpaymentsentinel.vercel.app/`.

## Features

- Direct-install Android APK
- Existing QRBased Sentinel accounts, database, scanning, and email reporting
- Camera permission for live QR scanning
- Android image picker for QR image uploads
- Secure HTTPS-only WebView
- External links open outside the application
- Offline/retry screen
- Android back-button navigation

The application requires an internet connection because analysis and reporting are provided by the deployed backend.

## Build

From this directory:

```powershell
.\gradlew.bat assembleDebug
```

The Gradle output is generated at:

`app\build\outputs\apk\debug\app-debug.apk`

The user-friendly copy prepared for direct installation is:

`releases\QRBased-Sentinel-v1.0.0.apk`

## Install by USB

Enable **Developer options** and **USB debugging** on the Android phone, connect it, then run:

```powershell
adb install -r app\build\outputs\apk\debug\app-debug.apk
```

Alternatively, copy the APK to the phone and open it. Android may ask you to allow installation from that file manager or browser.
