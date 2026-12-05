# Central E2E protocol, version 2 (forward secrecy)

Version 2 adds **forward secrecy** to Central's end-to-end encryption, for
one-to-one chats and for groups. It is based on the public Signal
specifications (X3DH and the Double Ratchet), implemented from scratch,
because libsignal's AGPL license is not compatible with a proprietary app.
It is **not** libsignal and it has not been independently audited.

Version 1 ([PROTOCOL.md](PROTOCOL.md)) stays: v1 messages remain readable
forever, and the app falls back to v1 whenever v2 can't be used (§7).

Byte-exact examples for every step are in `testvectors/e2e-v2-vectors.json`,
computed by `testvectors/genera_vettori_v2.py` (Python `cryptography`) and
checked by the Kotlin tests (Android and iPhone code), by the iOS tests in
the app's CI (CryptoKit), and by the browser implementation
(`reference/web/e2e-v2.test.mjs`). The full internal specification, in
Italian, is in [docs/forward-secrecy-v2.it.md](docs/forward-secrecy-v2.it.md).

| Code | What it is |
| --- | --- |
| `src/main/kotlin/.../security/v2/ProtocolloV2.kt` | X3DH, Double Ratchet (`SessioneV2`), envelope (`BustaV2`), HKDF, inner content |
| `src/main/kotlin/.../security/v2/GestoreE2eV2.kt` | device keys, prekey rotation, sessions, sealing and opening envelopes, groups, redelivery requests, history backup |
| `src/main/kotlin/.../security/v2/VerificaVettoriV2.kt` | the vector check shared by all test suites |
| `src/main/kotlin/.../security/v2/PortablePrimitiveV2.kt`, `JvmEd25519.kt` | primitives for iPhone and the JVM |
| `reference/android/TinkPrimitiveV2.kt` | primitives on Android (Tink + javax.crypto) |
| `reference/ios/CentralEd25519.swift` | Ed25519 on iPhone (CryptoKit) |
| `reference/web/e2e-v2.js` | the same protocol in JavaScript (WebCrypto, with the @noble/curves X25519 as fallback in browsers without it), used by the web dashboard |

## 1. Primitives and constants

X25519 (RFC 7748), Ed25519 (RFC 8032), HKDF-SHA256 (RFC 5869),
HMAC-SHA256, AES-256-GCM (12-byte IV, 16-byte tag).

| Constant | Value |
| --- | --- |
| `content` prefix | `CV2:` |
| `iv` field | `v2` |
| HKDF info: signing key / X3DH / ratchet / message | `Central-v2-identity-signing` / `Central-v2-X3DH` / `Central-v2-ratchet` / `Central-v2-message` |
| Signed prekey prefix | `CV2-SPK` |
| Skipped message keys kept | at most 1000 per session, 30 days |

Notation: `u32(n)` = 4 bytes big-endian; `lp(x)` = 2-byte big-endian length
then `x`; `||` = concatenation; `ZERO32` = 32 zero bytes.

## 2. Keys

- **Identity `IK`**: the account's existing X25519 key (v1). Unchanged, never
  deleted, restorable from the passphrase backup. Safety numbers are still
  computed on it only.
- **Signing key `SIG`**: `seed = HKDF(IK_priv, salt = ZERO32, info = "Central-v2-identity-signing", 32)`,
  Ed25519 from `seed`. Deterministic, so every device of the account has the
  same one. Contacts pin `SIG_pub` together with `IK_pub` on first use; if it
  changes while `IK_pub` doesn't, v2 to that contact is suspended (v1 is used).
- **Per device**, kept only on that device (Keystore / Keychain
  `ThisDeviceOnly`, never in the passphrase backup):
  - signed prekey `SPK` with a `u32` id, signature
    `Ed25519(SIG, "CV2-SPK" || u32(spk_id) || SPK_pub)`; rotated every 7 days,
    old private key deleted 30 days after rotation;
  - 100 one-time prekeys `OPK`, refilled below 20, each deleted after use.

## 3. Session setup (X3DH)

Device `dA` of Alice writes to device `dB` of Bob. It downloads `dB`'s bundle
(`IK_B`, `SIG_B`, `SPK_B` + signature + id, and an `OPK_B` if available),
checks the signature, creates an ephemeral `EK_A` and computes:

```
DH1 = X25519(IK_A, SPK_B)    DH2 = X25519(EK_A, IK_B)
DH3 = X25519(EK_A, SPK_B)    DH4 = X25519(EK_A, OPK_B)        # only with an OPK
SK  = HKDF(0xFF*32 || DH1 || DH2 || DH3 [|| DH4], salt = ZERO32, info = "Central-v2-X3DH", 32)
AD  = "CV2" || IK_A_pub || IK_B_pub || lp(utf8(dA)) || lp(utf8(dB))
```

`AD` binds the session to both devices, so a message can't be moved to
another device of the same account (they share `IK`). `EK_A_priv` is deleted
right away. Because `DH2` needs `IK_B_priv`, a fake prekey or a "ghost
device" added by the server can't read anything: the signature protects
forward secrecy against an active server, not confidentiality.

## 4. Double Ratchet

As in Signal's specification, with:

```
KDF_RK(rk, dh) = HKDF(dh, salt = rk, info = "Central-v2-ratchet", 64)  -> (rk', ck)
KDF_CK(ck)     = (ck' = HMAC(ck, 0x02), mk = HMAC(ck, 0x01))
key, iv        = HKDF(mk, salt = ZERO32, info = "Central-v2-message", 44)  -> (32, 12)
header         = DH_pub (32) || u32(pn) || u32(n)                          # 40 bytes
ciphertext     = AES-256-GCM(key, iv, plaintext, aad = AD || header)
```

Alice starts with a fresh ratchet key `DHs` and
`(RK, CKs) = KDF_RK(SK, X25519(DHs, SPK_B))`; Bob starts with `DHs = SPK_B`,
`RK = SK`. The derived IV is safe because each `mk` encrypts one message. A
message that fails to decrypt never changes the session state. Until Alice
receives a reply, her messages are type 1 (prekey) and repeat the X3DH data;
afterwards they are type 2.

## 5. On the wire

A message is still one row on the server; no column changes meaning.
`iv` is `v2` and `content` is `CV2:` + Base64 of:

```json
{"v":2,"sd":"<sender device>","r":[
  {"d":"<recipient device>","t":1,"h":"<b64 header>","c":"<b64 ciphertext>",
   "x":{"ik":"<b64 IK_A>","ek":"<b64 EK_A>","spk":7,"opk":42}},
  {"d":"<another device>","t":2,"h":"...","c":"..."}]}
```

`r` has one entry for every active device of the recipient(s) and for the
sender's other devices. The plaintext of each entry is UTF-8 JSON
`{"c":"<content>"}`, plus `"k":"<b64 file key>"` for media and
`"g":"<chat id>"` for group messages. The server sees device ids, not
content.

## 6. Media

Each v2 file gets its own random 32-byte key, used in the existing CEMD
format (PROTOCOL.md §4) and carried inside the encrypted message (`"k"`), so
the stored file has the same forward secrecy as the message.

## 7. Negotiation and fallback to v1

The sender uses v2 only if the server's switch is on for both accounts and
**every** active device of the recipient and every other active device of
the sender has published v2 keys ("active" = not revoked, seen in the last
30 days). Otherwise the message goes out in v1, byte for byte as before, so
an app version that doesn't know v2 never receives a message it can't open.
Every device with v2 keys always opens v2, even with the switch off.

The server can force v1 (it can say an account isn't ready). That downgrade
is visible in the data (`iv` is not `v2`) but not to the user: see
[Known limitations](README.md#known-limitations).

### 7.1 Groups

A group message is one envelope with an entry for every active device of
every member, over the same pairwise sessions as one-to-one chats. Someone
who leaves gets no entry in later messages. The inner content carries
`"g": chat_id`, and the receiver rejects it unless it matches the chat the
server delivered it in (and rejects a group message without `"g"`, or a
`"g"` in a one-to-one chat), so the server can't move messages between
chats. A group uses v2 only if **every** active device of every member
declares that it opens group v2 messages and the total is at most 60
devices; otherwise the group uses the v1 group key. Polls, reactions,
scheduled messages and boards still use v1.

## 8. Lost sessions and guaranteed delivery

A device that can't open a v2 message (missing session, missing entry,
prekey gone) asks the sending device, through the server, to deliver it
again (ids only, no content). The sender re-encrypts its own copy of the
text for that one device: in v2 on a new session, or with the v1 chat or
group key if v2 can't be used or the v2 redelivery didn't open either. The
server accepts these requests only for messages written after the
requester published its keys (and, in groups, after it joined). A v1
redelivery has no forward secrecy for that message: it is the price of
never losing a message. The sending device keeps its own plaintext (locally,
encrypted) to make this possible.

## 9. History on a new phone: encrypted backup

v2 messages are opened once and their keys are deleted, so a new or wiped
phone can't decrypt old v2 messages from the server. The app keeps an
encrypted backup of the user's decrypted v2 history on the server:

```
k    = HKDF(IK_priv, salt = "CV2-STORICO-SALE", info = "CV2-STORICO-CHIAVE", 32)
blob = iv(12) || AES-256-GCM(k, iv, chunk, aad = "CV2-STORICO")
```

Only the account's identity key opens it, and that key is restored on a new
phone with the user's recovery passphrase. **Consequence:** someone who
obtains both the identity private key (or the passphrase backup and the
passphrase) and the server data can read the v2 history kept in this
backup. Forward secrecy therefore protects against the theft of a device's
session keys and against later compromise of the transport, not against
the theft of the identity key together with the server's storage. The web
dashboard keeps its own decrypted copy in the browser (IndexedDB), encrypted
with `HKDF(IK_priv, ZERO32, "CV2-WEB-ARCHIVIO", 32)`.

## 10. What the server sees in v2

Device ids of sender and recipients, the message type, sizes and timing,
signed prekeys and one-time prekeys (public), redelivery requests (ids
only) and the encrypted history backup. Never private keys, session state
or plaintext.
