# Reference platform code

Verbatim copies from the app, for reading. They don't build here: they need
the iOS SDK (with the app's Kotlin `Shared` framework) or the Android SDK.
Comments are in Italian, as in the app.

- `ios/CentralCrypto.swift`: the `CryptoPrimitives` of the iPhone app, with
  CryptoKit (AES-GCM, X25519, SHA-256, HMAC) and CommonCrypto (PBKDF2).
- `ios/KeychainStore.swift`: where the iPhone keeps keys. Keychain items are
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: not in iCloud backups,
  not transferable to another device.
- `ios/CryptoVectorsTests.swift`, `ios/CentralCryptoTests.swift`: the iOS
  tests run on the simulator against `testvectors/e2e-vectors.json`.
- `android/KeyManager.kt`: where Android keeps keys, in
  `EncryptedSharedPreferences` backed by the Android Keystore. App backup and
  device transfer are disabled in the app's manifest.
- `android/CryptoManager.kt`: the thin Android wrapper over `CryptoCore`.
- `android/TinkPrimitiveV2.kt`, `ios/CentralEd25519.swift`: the protocol v2
  primitives (Ed25519, HKDF, AES-GCM with associated data) on Android and
  iPhone.
- `web/e2e-v2.js`: protocol v2 in JavaScript, as served by the web
  dashboard. `web/e2e-v2.test.mjs` checks it against
  `testvectors/e2e-v2-vectors.json` with Node 20+. In the dashboard the
  @noble/curves X25519 fallback is loaded from `/static/x25519.js` only in
  browsers without WebCrypto X25519; Node doesn't need it.
