#!/usr/bin/env python3
"""
Riferimento del protocollo E2E v2 di Central (forward secrecy) e generatore
di testvectors/e2e-v2-vectors.json.

La specifica e' docs/forward-secrecy-v2.md. Questo file ne e' la versione
eseguibile: X3DH con prekey per dispositivo + Double Ratchet, con le stesse
costanti e lo stesso ordine di byte che dovranno usare il codice Kotlin
comune (Android e iPhone) e, piu' avanti, il pannello web.

I valori attesi li calcola la libreria Python "cryptography" (OpenSSL),
un'implementazione diversa da Tink, javax.crypto e CryptoKit: se le
piattaforme ritrovano gli stessi byte, il protocollo e' lo stesso ovunque.
Tutte le chiavi "casuali" dei vettori sono fisse, cosi' l'uscita e'
deterministica (Ed25519 lo e' gia' di suo).

Il file non tocca il protocollo v1 ne' testvectors/e2e-vectors.json: i
messaggi esistenti restano decifrati come oggi, per sempre.

Uso:
    pip install cryptography
    python3 testvectors/genera_vettori_v2.py           # riscrive il JSON
    python3 testvectors/genera_vettori_v2.py --check   # esce con 1 se il JSON non torna
"""
import base64
import hashlib
import hmac
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

FILE = Path(__file__).resolve().parent / "e2e-v2-vectors.json"

# ── Costanti del protocollo (docs/forward-secrecy-v2.md §2) ─────────────────

PROTOCOL_TAG = b"CV2"
ENVELOPE_PREFIX = "CV2:"          # campo content del messaggio
IV_MARKER = "v2"                  # campo iv del messaggio
INFO_SIGNING = b"Central-v2-identity-signing"
INFO_X3DH = b"Central-v2-X3DH"
INFO_RATCHET = b"Central-v2-ratchet"
INFO_MESSAGE = b"Central-v2-message"
SPK_SIGNATURE_PREFIX = b"CV2-SPK"
ZERO32 = bytes(32)
X3DH_PAD = b"\xff" * 32
MAX_SKIP = 1000
TYPE_PREKEY = 1
TYPE_NORMAL = 2


# ── Primitive ───────────────────────────────────────────────────────────────

def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s: str) -> bytes:
    return base64.b64decode(s)


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def x_pub(priv: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def dh(priv: bytes, pub: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(pub))


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def lp(b: bytes) -> bytes:
    """Campo a lunghezza prefissata: 2 byte big-endian + dati."""
    return struct.pack(">H", len(b)) + b


# ── Chiave di firma derivata dall'identita' (§3.2) ──────────────────────────

def signing_seed(identity_priv: bytes) -> bytes:
    return hkdf(identity_priv, ZERO32, INFO_SIGNING, 32)


def signing_pub(identity_priv: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(signing_seed(identity_priv)).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)


def spk_signed_bytes(spk_id: int, spk_pub: bytes) -> bytes:
    return SPK_SIGNATURE_PREFIX + u32(spk_id) + spk_pub


def sign_spk(identity_priv: bytes, spk_id: int, spk_pub: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(signing_seed(identity_priv)).sign(spk_signed_bytes(spk_id, spk_pub))


def verify_spk(sign_pub: bytes, spk_id: int, spk_pub: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(sign_pub).verify(sig, spk_signed_bytes(spk_id, spk_pub))
        return True
    except InvalidSignature:
        return False


# ── X3DH (§4) ───────────────────────────────────────────────────────────────

def associated_data(ik_initiator: bytes, ik_responder: bytes, dev_initiator: str, dev_responder: str) -> bytes:
    return (PROTOCOL_TAG + ik_initiator + ik_responder
            + lp(dev_initiator.encode()) + lp(dev_responder.encode()))


def x3dh_initiator(ik_a_priv, ek_a_priv, ik_b_pub, spk_b_pub, opk_b_pub):
    parts = [dh(ik_a_priv, spk_b_pub), dh(ek_a_priv, ik_b_pub), dh(ek_a_priv, spk_b_pub)]
    if opk_b_pub is not None:
        parts.append(dh(ek_a_priv, opk_b_pub))
    return hkdf(X3DH_PAD + b"".join(parts), ZERO32, INFO_X3DH, 32), parts


def x3dh_responder(ik_b_priv, spk_b_priv, opk_b_priv, ik_a_pub, ek_a_pub):
    parts = [dh(spk_b_priv, ik_a_pub), dh(ik_b_priv, ek_a_pub), dh(spk_b_priv, ek_a_pub)]
    if opk_b_priv is not None:
        parts.append(dh(opk_b_priv, ek_a_pub))
    return hkdf(X3DH_PAD + b"".join(parts), ZERO32, INFO_X3DH, 32), parts


# ── Double Ratchet (§5) ─────────────────────────────────────────────────────

def kdf_rk(rk: bytes, dh_out: bytes):
    out = hkdf(dh_out, rk, INFO_RATCHET, 64)
    return out[:32], out[32:]


def kdf_ck(ck: bytes):
    mk = hmac.new(ck, b"\x01", hashlib.sha256).digest()
    next_ck = hmac.new(ck, b"\x02", hashlib.sha256).digest()
    return next_ck, mk


def message_keys(mk: bytes):
    out = hkdf(mk, ZERO32, INFO_MESSAGE, 44)
    return out[:32], out[32:]


def encode_header(dh_pub: bytes, pn: int, n: int) -> bytes:
    return dh_pub + u32(pn) + u32(n)


def decode_header(h: bytes):
    if len(h) != 40:
        raise ValueError("intestazione di lunghezza errata")
    return h[:32], struct.unpack(">I", h[32:36])[0], struct.unpack(">I", h[36:40])[0]


class DecryptError(Exception):
    pass


@dataclass
class Session:
    ad: bytes
    rk: bytes
    dhs_priv: bytes | None
    dhr: bytes | None
    cks: bytes | None = None
    ckr: bytes | None = None
    ns: int = 0
    nr: int = 0
    pn: int = 0
    skipped: dict = field(default_factory=dict)  # (dh_pub, n) -> mk
    # Finche' l'altro non ha mai risposto, i messaggi portano i dati X3DH.
    pending_prekey: dict | None = None
    keygen: list = field(default_factory=list)   # chiavi del ratchet, in ordine (solo vettori)

    def _new_ratchet_key(self) -> bytes:
        return self.keygen.pop(0)

    @staticmethod
    def initiator(sk, ad, spk_b_pub, ratchet_priv, prekey_info, keygen):
        s = Session(ad=ad, rk=sk, dhs_priv=ratchet_priv, dhr=spk_b_pub, keygen=keygen)
        s.rk, s.cks = kdf_rk(sk, dh(ratchet_priv, spk_b_pub))
        s.pending_prekey = prekey_info
        return s

    @staticmethod
    def responder(sk, ad, spk_b_priv, keygen):
        return Session(ad=ad, rk=sk, dhs_priv=spk_b_priv, dhr=None, keygen=keygen)

    def encrypt(self, plaintext: bytes):
        self.cks, mk = kdf_ck(self.cks)
        header = encode_header(x_pub(self.dhs_priv), self.pn, self.ns)
        self.ns += 1
        key, iv = message_keys(mk)
        ct = AESGCM(key).encrypt(iv, plaintext, self.ad + header)
        return header, ct, mk

    def _skip(self, until: int):
        if self.ckr is None:
            return
        if until - self.nr > MAX_SKIP:
            raise DecryptError("troppi messaggi saltati")
        while self.nr < until:
            self.ckr, mk = kdf_ck(self.ckr)
            self.skipped[(self.dhr, self.nr)] = mk
            self.nr += 1

    def _dh_ratchet(self, dh_pub: bytes):
        self.pn, self.ns, self.nr = self.ns, 0, 0
        self.dhr = dh_pub
        self.rk, self.ckr = kdf_rk(self.rk, dh(self.dhs_priv, self.dhr))
        self.dhs_priv = self._new_ratchet_key()
        self.rk, self.cks = kdf_rk(self.rk, dh(self.dhs_priv, self.dhr))

    def decrypt(self, header: bytes, ct: bytes):
        """Decifra su una COPIA dello stato: se il messaggio e' falso lo stato non cambia."""
        import copy
        trial = copy.deepcopy(self)
        dh_pub, pn, n = decode_header(header)
        mk = trial.skipped.pop((dh_pub, n), None)
        if mk is None:
            if dh_pub != trial.dhr:
                trial._skip(pn)
                trial._dh_ratchet(dh_pub)
            trial._skip(n)
            trial.ckr, mk = kdf_ck(trial.ckr)
            trial.nr += 1
        key, iv = message_keys(mk)
        try:
            pt = AESGCM(key).decrypt(iv, ct, trial.ad + header)
        except InvalidTag:
            raise DecryptError("messaggio manomesso o chiave sbagliata")
        trial.pending_prekey = None  # l'altro ha risposto: sessione confermata
        self.__dict__.update(trial.__dict__)
        return pt, mk


# ── Busta sul filo (§6) ─────────────────────────────────────────────────────

def inner_payload(content: str, media_key: bytes | None = None) -> bytes:
    d = {"c": content}
    if media_key is not None:
        d["k"] = b64(media_key)
    return json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode()


def envelope(sender_device: str, entries: list) -> str:
    body = {"v": 2, "sd": sender_device, "r": entries}
    return ENVELOPE_PREFIX + b64(json.dumps(body, separators=(",", ":")).encode())


def envelope_entry(recipient_device: str, session: Session, header: bytes, ct: bytes) -> dict:
    e = {"d": recipient_device,
         "t": TYPE_PREKEY if session.pending_prekey else TYPE_NORMAL,
         "h": b64(header),
         "c": b64(ct)}
    if session.pending_prekey:
        e["x"] = session.pending_prekey
    return e


# ── Vettori ─────────────────────────────────────────────────────────────────

def k(n: int) -> bytes:
    """Chiave privata fissa per i vettori: 32 byte tutti uguali a n."""
    return bytes([n]) * 32


RFC_ALICE = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
RFC_BOB = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")


def build() -> dict:
    dev_a, dev_b = "dev-alice-1", "dev-bob-1"
    ik_a, ik_b = RFC_ALICE, RFC_BOB
    spk_id, spk_b = 7, k(0x11)
    opk_id, opk_b = 42, k(0x22)
    ek_a = k(0x33)
    alice_ratchet = [k(0x41), k(0x42), k(0x43), k(0x44)]
    bob_ratchet = [k(0x51), k(0x52), k(0x53), k(0x54)]

    sig = sign_spk(ik_b, spk_id, x_pub(spk_b))
    assert verify_spk(signing_pub(ik_b), spk_id, x_pub(spk_b), sig)
    assert not verify_spk(signing_pub(ik_a), spk_id, x_pub(spk_b), sig)

    sk_a, parts = x3dh_initiator(ik_a, ek_a, x_pub(ik_b), x_pub(spk_b), x_pub(opk_b))
    sk_b, _ = x3dh_responder(ik_b, spk_b, opk_b, x_pub(ik_a), x_pub(ek_a))
    assert sk_a == sk_b
    sk_no_opk, _ = x3dh_initiator(ik_a, ek_a, x_pub(ik_b), x_pub(spk_b), None)
    assert sk_no_opk == x3dh_responder(ik_b, spk_b, None, x_pub(ik_a), x_pub(ek_a))[0]

    ad = associated_data(x_pub(ik_a), x_pub(ik_b), dev_a, dev_b)
    prekey_info = {"ik": b64(x_pub(ik_a)), "ek": b64(x_pub(ek_a)), "spk": spk_id, "opk": opk_id}
    alice = Session.initiator(sk_a, ad, x_pub(spk_b), alice_ratchet.pop(0), prekey_info, alice_ratchet)
    bob = Session.responder(sk_b, ad, spk_b, bob_ratchet)

    flow = []

    def send(frm, to, sess, name, text, media_key=None):
        pt = inner_payload(text, media_key)
        was_prekey = sess.pending_prekey is not None
        header, ct, mk = sess.encrypt(pt)
        entry = envelope_entry(to, sess, header, ct)
        assert (entry["t"] == TYPE_PREKEY) == was_prekey
        rec = {"name": name, "from": frm, "to": to, "type": entry["t"],
               "plaintext_utf8": pt.decode(), "header_hex": header.hex(),
               "message_key_hex": mk.hex(), "ciphertext_b64": entry["c"],
               "envelope": envelope(frm, [entry])}
        flow.append(rec)
        return rec

    def receive(sess, rec):
        pt, mk = sess.decrypt(bytes.fromhex(rec["header_hex"]), unb64(rec["ciphertext_b64"]))
        assert pt.decode() == rec["plaintext_utf8"], rec["name"]
        assert mk.hex() == rec["message_key_hex"]

    a1 = send(dev_a, dev_b, alice, "a1_primo_prekey", "Ciao Bob, sono arrivata 🏠")
    a2 = send(dev_a, dev_b, alice, "a2_ancora_prekey", "Ci vediamo alle 18:30 — ñ ß ü 中文")
    receive(bob, a1)
    receive(bob, a2)
    b1 = send(dev_b, dev_a, bob, "b1_risposta", "Perfetto!")
    b2 = send(dev_b, dev_a, bob, "b2_con_media", "", media_key=k(0x77))
    receive(alice, b1)
    receive(alice, b2)
    a3 = send(dev_a, dev_b, alice, "a3_dopo_risposta_normale", "Ok")
    receive(bob, a3)
    b3 = send(dev_b, dev_a, bob, "b3_consegnato_dopo", "terzo")
    b4 = send(dev_b, dev_a, bob, "b4_consegnato_prima", "quarto")
    receive(alice, b4)   # fuori ordine: b4 prima di b3
    receive(alice, b3)
    a4 = send(dev_a, dev_b, alice, "a4_vuoto", "")
    receive(bob, a4)

    # Manomissioni: devono essere rifiutate e lasciare lo stato intatto.
    tamper = []
    probe = send(dev_a, dev_b, alice, "a5_sonda_manomissioni", "sonda")
    flow.pop()
    ct = bytearray(unb64(probe["ciphertext_b64"]))
    ct[0] ^= 0x01
    hdr = bytearray(bytes.fromhex(probe["header_hex"]))
    hdr[-1] ^= 0x01
    other_ad_sess = Session(**{**bob.__dict__, "ad": associated_data(x_pub(ik_a), x_pub(ik_b), dev_a, "dev-bob-2")})
    cases = [
        ("ciphertext_alterato", probe["header_hex"], b64(bytes(ct)), bob),
        ("contatore_alterato", bytes(hdr).hex(), probe["ciphertext_b64"], bob),
        ("dispositivo_sbagliato", probe["header_hex"], probe["ciphertext_b64"], other_ad_sess),
    ]
    for name, h, c, sess in cases:
        before = repr(sess.__dict__)
        try:
            sess.decrypt(bytes.fromhex(h), unb64(c))
            raise AssertionError(f"manomissione accettata: {name}")
        except DecryptError:
            pass
        assert repr(sess.__dict__) == before, f"stato cambiato dopo {name}"
        tamper.append({"name": name, "header_hex": h, "ciphertext_b64": c,
                       "receiver_device": "dev-bob-2" if sess is other_ad_sess else dev_b})
    receive(bob, probe)  # il vero messaggio passa ancora dopo i tentativi falsi

    # Forward secrecy: le chiavi usate non sono piu' nello stato.
    assert not bob.skipped and not alice.skipped

    return {
        "description": "Vettori del protocollo E2E v2 di Central (X3DH + Double Ratchet), generati da "
                       "testvectors/genera_vettori_v2.py. Specifica: docs/forward-secrecy-v2.md. Non modificare a mano.",
        "version": 2,
        "constants": {
            "envelope_prefix": ENVELOPE_PREFIX, "iv_marker": IV_MARKER,
            "info_signing": INFO_SIGNING.decode(), "info_x3dh": INFO_X3DH.decode(),
            "info_ratchet": INFO_RATCHET.decode(), "info_message": INFO_MESSAGE.decode(),
            "spk_signature_prefix": SPK_SIGNATURE_PREFIX.decode(), "max_skip": MAX_SKIP,
        },
        "identity_signing": {
            "identity_private_hex": ik_b.hex(),
            "signing_seed_hex": signing_seed(ik_b).hex(),
            "signing_public_b64": b64(signing_pub(ik_b)),
            "spk_id": spk_id, "spk_public_b64": b64(x_pub(spk_b)),
            "spk_signature_b64": b64(sig),
        },
        "x3dh": {
            "alice_identity_private_hex": ik_a.hex(), "alice_identity_public_b64": b64(x_pub(ik_a)),
            "alice_ephemeral_private_hex": ek_a.hex(), "alice_ephemeral_public_b64": b64(x_pub(ek_a)),
            "bob_identity_private_hex": ik_b.hex(), "bob_identity_public_b64": b64(x_pub(ik_b)),
            "bob_spk_private_hex": spk_b.hex(), "bob_spk_public_b64": b64(x_pub(spk_b)),
            "bob_opk_id": opk_id,
            "bob_opk_private_hex": opk_b.hex(), "bob_opk_public_b64": b64(x_pub(opk_b)),
            "dh_outputs_hex": [p.hex() for p in parts],
            "shared_key_hex": sk_a.hex(),
            "shared_key_without_opk_hex": sk_no_opk.hex(),
            "alice_device": dev_a, "bob_device": dev_b,
            "associated_data_hex": ad.hex(),
        },
        "ratchet": {
            "alice_ratchet_privates_hex": [k(0x41).hex(), k(0x42).hex(), k(0x43).hex(), k(0x44).hex()],
            "bob_ratchet_privates_hex": [k(0x51).hex(), k(0x52).hex(), k(0x53).hex(), k(0x54).hex()],
            "note": "Ogni parte prende le sue chiavi del ratchet in ordine. Bob parte dalla sua prekey firmata. "
                    "Ordine di consegna: a1,a2 a Bob; b1,b2 ad Alice; a3 a Bob; b4 POI b3 ad Alice; a4 a Bob.",
            "delivery_order": ["a1_primo_prekey", "a2_ancora_prekey", "b1_risposta", "b2_con_media",
                               "a3_dopo_risposta_normale", "b4_consegnato_prima", "b3_consegnato_dopo",
                               "a4_vuoto"],
            "messages": flow,
        },
        "tamper_must_fail": tamper,
    }


def main() -> int:
    data = build()
    text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if not FILE.exists() or FILE.read_text(encoding="utf-8") != text:
            print("e2e-v2-vectors.json non corrisponde: rigenerare", file=sys.stderr)
            return 1
        print("e2e-v2-vectors.json OK")
        return 0
    FILE.write_text(text, encoding="utf-8")
    print(f"scritto {FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
