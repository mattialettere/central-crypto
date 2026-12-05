// Protocollo E2E v2 di Central (X3DH + Double Ratchet) per il pannello web.
//
// Porta in JavaScript di shared/.../security/v2/ProtocolloV2.kt e
// GestoreE2eV2.kt dell'app (specifica: docs/forward-secrecy-v2.md). Deve
// coincidere byte per byte con l'app: tests/test_e2e_v2_web_js.py la
// verifica con node sugli stessi vettori (testvectors/e2e-v2-vectors.json).
//
// Il modulo non sa niente della pagina: archivio, server e lucchetto gli
// arrivano da fuori (vedi dashboard_e2e_v2.py), cosi' si prova anche fuori
// dal browser.

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export const PREFISSO_BUSTA = 'CV2:';
export const MARCATORE_IV = 'v2';
export const TIPO_PREKEY = 1;
export const TIPO_NORMALE = 2;
export const MAX_SALTATI = 1000;

const TAG = te.encode('CV2');
const INFO_FIRMA = te.encode('Central-v2-identity-signing');
const INFO_X3DH = te.encode('Central-v2-X3DH');
const INFO_RATCHET = te.encode('Central-v2-ratchet');
const INFO_MESSAGGIO = te.encode('Central-v2-message');
const PREFISSO_FIRMA_SPK = te.encode('CV2-SPK');
export const ZERO32 = new Uint8Array(32);
const PAD_X3DH = new Uint8Array(32).fill(0xff);

// ── Byte ──────────────────────────────────────────────────────────────

export function concat(...parti) {
  let n = 0;
  for (const p of parti) n += p.length;
  const out = new Uint8Array(n);
  let i = 0;
  for (const p of parti) { out.set(p, i); i += p.length; }
  return out;
}

export function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function deB64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export function deHex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(2 * i, 2), 16);
  return out;
}

function uguali(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function u32(n) {
  if (!(n >= 0 && n <= 0xffffffff)) throw new Error('u32 fuori intervallo');
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function leggiU32(b, da) {
  return ((b[da] << 24) >>> 0) + (b[da + 1] << 16) + (b[da + 2] << 8) + b[da + 3];
}

function lp(b) {
  if (b.length > 0xffff) throw new Error('troppo lungo');
  return concat(new Uint8Array([(b.length >>> 8) & 0xff, b.length & 0xff]), b);
}

// ── Primitive (WebCrypto; X25519 con ripiego @noble/curves) ───────────

const PKCS8_X25519 = deHex('302e020100300506032b656e04220420');
const PKCS8_ED25519 = deHex('302e020100300506032b657004220420');
let nobleX25519 = null;

async function noble() {
  if (!nobleX25519) nobleX25519 = (await import('/static/x25519.js')).x25519;
  return nobleX25519;
}

function daBase64Url(s) {
  return deB64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
}

export function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export function x25519PrivateKey() {
  return randomBytes(32);
}

export async function x25519PublicKey(priv) {
  try {
    const k = await subtle.importKey('pkcs8', concat(PKCS8_X25519, priv), 'X25519', true, ['deriveBits']);
    return daBase64Url((await subtle.exportKey('jwk', k)).x);
  } catch (e) {
    return (await noble()).getPublicKey(priv);
  }
}

export async function x25519(priv, pub) {
  try {
    const k = await subtle.importKey('pkcs8', concat(PKCS8_X25519, priv), 'X25519', false, ['deriveBits']);
    const p = await subtle.importKey('raw', pub, 'X25519', false, []);
    return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: p }, k, 256));
  } catch (e) {
    if (e && e.name === 'OperationError') throw e;   // chiave pubblica non valida
    return (await noble()).getSharedSecret(priv, pub);
  }
}

export async function hmac(key, data) {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}

export async function aesCifra(key, iv, plain, aad) {
  const k = await subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, plain));
}

export async function aesDecifra(key, iv, ct, aad) {
  const k = await subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, ct));
}

async function ed25519Chiave(seme) {
  return subtle.importKey('pkcs8', concat(PKCS8_ED25519, seme), { name: 'Ed25519' }, true, ['sign']);
}

export async function ed25519PublicKey(seme) {
  return daBase64Url((await subtle.exportKey('jwk', await ed25519Chiave(seme))).x);
}

export async function ed25519Firma(seme, msg) {
  return new Uint8Array(await subtle.sign({ name: 'Ed25519' }, await ed25519Chiave(seme), msg));
}

export async function ed25519Verifica(pub, msg, firma) {
  try {
    const k = await subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
    return await subtle.verify({ name: 'Ed25519' }, k, firma, msg);
  } catch (e) {
    return false;
  }
}

/** Il browser sa fare Ed25519 (serve per firmare le prekey)? */
export async function supportato() {
  try {
    const seme = new Uint8Array(32).fill(7);
    const pub = await ed25519PublicKey(seme);
    const f = await ed25519Firma(seme, TAG);
    return pub.length === 32 && await ed25519Verifica(pub, TAG, f)
      && (await x25519PublicKey(seme)).length === 32;
  } catch (e) {
    return false;
  }
}

// ── HKDF e chiavi derivate ────────────────────────────────────────────

export async function hkdf(ikm, salt, info, lunghezza) {
  const prk = await hmac(salt.length ? salt : ZERO32, ikm);
  const out = new Uint8Array(lunghezza);
  let t = new Uint8Array(0);
  let scritti = 0;
  for (let i = 1; scritti < lunghezza; i++) {
    t = await hmac(prk, concat(t, info, new Uint8Array([i])));
    const n = Math.min(t.length, lunghezza - scritti);
    out.set(t.subarray(0, n), scritti);
    scritti += n;
  }
  return out;
}

export function semeFirma(identitaPrivata) {
  return hkdf(identitaPrivata, ZERO32, INFO_FIRMA, 32);
}

export async function firmaPubblica(identitaPrivata) {
  return ed25519PublicKey(await semeFirma(identitaPrivata));
}

function datiFirmatiPrekey(spkId, spkPub) {
  return concat(PREFISSO_FIRMA_SPK, u32(spkId), spkPub);
}

export async function firmaPrekey(identitaPrivata, spkId, spkPub) {
  return ed25519Firma(await semeFirma(identitaPrivata), datiFirmatiPrekey(spkId, spkPub));
}

export function verificaPrekey(firmaPub, spkId, spkPub, firma) {
  return ed25519Verifica(firmaPub, datiFirmatiPrekey(spkId, spkPub), firma);
}

// ── X3DH ──────────────────────────────────────────────────────────────

export function datiAssociati(idIniziatore, idRisponditore, devIniziatore, devRisponditore) {
  return concat(TAG, idIniziatore, idRisponditore, lp(te.encode(devIniziatore)), lp(te.encode(devRisponditore)));
}

async function segretoX3dh(parti) {
  return hkdf(concat(PAD_X3DH, ...parti), ZERO32, INFO_X3DH, 32);
}

export async function x3dhIniziatore(ik, ek, idAltro, spkAltro, opkAltro) {
  const parti = [await x25519(ik, spkAltro), await x25519(ek, idAltro), await x25519(ek, spkAltro)];
  if (opkAltro) parti.push(await x25519(ek, opkAltro));
  return { segreto: await segretoX3dh(parti), parti };
}

export async function x3dhRisponditore(ik, spk, opk, idAltro, ekAltro) {
  const parti = [await x25519(spk, idAltro), await x25519(ik, ekAltro), await x25519(spk, ekAltro)];
  if (opk) parti.push(await x25519(opk, ekAltro));
  return segretoX3dh(parti);
}

// ── Contenuto interno (spec par. 6) ───────────────────────────────────

export function contenutoInterno(content, chiaveMedia, gruppo) {
  const o = { c: content };
  if (chiaveMedia) o.k = b64(chiaveMedia);
  // Messaggio di gruppo: la chat dentro la parte cifrata (spec par. 7.2).
  if (gruppo) o.g = gruppo;
  return te.encode(JSON.stringify(o));
}

export function leggiContenutoInterno(bytes) {
  const o = JSON.parse(td.decode(bytes));
  if (typeof o.c !== 'string') throw new Error('contenuto senza c');
  return { c: o.c, k: typeof o.k === 'string' ? deB64(o.k) : null, g: typeof o.g === 'string' ? o.g : null };
}

/**
 * Il messaggio sta nella chat in cui il server lo ha messo? `gruppo` del
 * contenuto, `chat` del server, `eGruppo` true/false/null (non si sa).
 */
export function chatCoerente(gruppo, chat, eGruppo) {
  return gruppo != null ? chat === gruppo && eGruppo !== false : eGruppo !== true;
}

/** Come sul telefono: la chiave del file va nel contenuto, campo "k". */
export function unisciChiaveMedia(content, chiave) {
  if (!chiave) return content;
  let base = {};
  if (content && content.trim()) {
    try { base = JSON.parse(content); } catch (e) { return content; }
    if (!base || typeof base !== 'object' || Array.isArray(base)) return content;
  }
  base.k = b64(chiave);
  return JSON.stringify(base);
}

export function separaChiaveMedia(content) {
  let o;
  try { o = JSON.parse(content); } catch (e) { return { content, chiave: null }; }
  if (!o || typeof o !== 'object' || Array.isArray(o) || typeof o.k !== 'string') return { content, chiave: null };
  let k;
  try { k = deB64(o.k); } catch (e) { return { content, chiave: null }; }
  if (k.length !== 32) return { content, chiave: null };
  delete o.k;
  return { content: Object.keys(o).length ? JSON.stringify(o) : '', chiave: k };
}

export function eV2(iv, content) {
  return iv === MARCATORE_IV && typeof content === 'string' && content.startsWith(PREFISSO_BUSTA);
}

// ── Busta sul filo ────────────────────────────────────────────────────

export function codificaBusta(mittente, voci) {
  const r = voci.map(v => {
    const o = { d: v.dispositivo, t: v.tipo, h: b64(v.intestazione), c: b64(v.cifrato) };
    if (v.prekey) {
      o.x = { ik: b64(v.prekey.identita), ek: b64(v.prekey.effimera), spk: v.prekey.spkId, opk: v.prekey.opkId == null ? null : v.prekey.opkId };
    }
    return o;
  });
  return PREFISSO_BUSTA + b64(te.encode(JSON.stringify({ v: 2, sd: mittente, r })));
}

export function decodificaBusta(content) {
  if (!content.startsWith(PREFISSO_BUSTA)) throw new Error("non e' una busta v2");
  const o = JSON.parse(td.decode(deB64(content.slice(PREFISSO_BUSTA.length))));
  if (o.v !== 2) throw new Error('versione della busta sconosciuta');
  const voci = o.r.map(v => ({
    dispositivo: String(v.d),
    tipo: v.t,
    intestazione: deB64(v.h),
    cifrato: deB64(v.c),
    prekey: v.x && typeof v.x === 'object' ? {
      identita: deB64(v.x.ik),
      effimera: deB64(v.x.ek),
      spkId: Number(v.x.spk),
      opkId: v.x.opk == null ? null : Number(v.x.opk),
    } : null,
  }));
  return { mittente: String(o.sd), voci };
}

// ── Double Ratchet ────────────────────────────────────────────────────

export class ErroreDecifratura extends Error {}

async function kdfRk(rk, dh) {
  const out = await hkdf(dh, rk, INFO_RATCHET, 64);
  return [out.slice(0, 32), out.slice(32, 64)];
}

async function kdfCk(ck) {
  return [await hmac(ck, new Uint8Array([2])), await hmac(ck, new Uint8Array([1]))];
}

async function chiaviMessaggio(mk) {
  const out = await hkdf(mk, ZERO32, INFO_MESSAGGIO, 44);
  return [out.slice(0, 32), out.slice(32, 44)];
}

function chiaveSaltata(dh, n) {
  return b64(dh) + ':' + n;
}

export function intestazione(dh, pn, n) {
  return concat(dh, u32(pn), u32(n));
}

/**
 * Stato di una sessione fra due dispositivi. Un messaggio che non si apre
 * non cambia lo stato: si lavora su una copia e la si adotta solo se il tag
 * GCM torna.
 */
export class Sessione {
  constructor(s, nuovaChiave) {
    Object.assign(this, s);
    this.nuovaChiave = nuovaChiave || x25519PrivateKey;
  }

  get tipo() { return this.prekeyInAttesa ? TIPO_PREKEY : TIPO_NORMALE; }

  static async iniziatore(segreto, ad, spkAltro, primaChiave, prekey, nuovaChiave) {
    const s = new Sessione({
      ad, rk: segreto, dhs: primaChiave, dhr: spkAltro, cks: null, ckr: null,
      ns: 0, nr: 0, pn: 0, saltate: new Map(), prekeyInAttesa: prekey,
    }, nuovaChiave);
    [s.rk, s.cks] = await kdfRk(segreto, await x25519(primaChiave, spkAltro));
    return s;
  }

  static risponditore(segreto, ad, spkPrivata, nuovaChiave) {
    return new Sessione({
      ad, rk: segreto, dhs: spkPrivata, dhr: null, cks: null, ckr: null,
      ns: 0, nr: 0, pn: 0, saltate: new Map(), prekeyInAttesa: null,
    }, nuovaChiave);
  }

  async cifra(testo) {
    if (!this.cks) throw new Error('sessione senza catena di invio');
    const [catena, mk] = await kdfCk(this.cks);
    this.cks = catena;
    const h = intestazione(await x25519PublicKey(this.dhs), this.pn, this.ns);
    this.ns++;
    const [k, iv] = await chiaviMessaggio(mk);
    return { intestazione: h, cifrato: await aesCifra(k, iv, testo, concat(this.ad, h)), chiaveMessaggio: mk };
  }

  async decifra(h, cifrato) {
    const prova = this.copia();
    const r = await prova._decifra(h, cifrato);
    prova.prekeyInAttesa = null;   // l'altro ha risposto: sessione confermata
    Object.assign(this, prova);
    return r;
  }

  async _decifra(h, cifrato) {
    if (h.length !== 40) throw new ErroreDecifratura('intestazione di lunghezza errata');
    const dh = h.slice(0, 32);
    const pnMsg = leggiU32(h, 32);
    const n = leggiU32(h, 36);
    const id = chiaveSaltata(dh, n);
    let mk = this.saltate.get(id);
    if (mk) {
      this.saltate.delete(id);
    } else {
      if (!this.dhr || !uguali(dh, this.dhr)) {
        await this._salta(pnMsg);
        await this._passoDh(dh);
      }
      await this._salta(n);
      const [catena, m] = await kdfCk(this.ckr);
      this.ckr = catena;
      this.nr++;
      mk = m;
    }
    const [k, iv] = await chiaviMessaggio(mk);
    let testo;
    try {
      testo = await aesDecifra(k, iv, cifrato, concat(this.ad, h));
    } catch (e) {
      throw new ErroreDecifratura('messaggio manomesso o chiave sbagliata');
    }
    return { testo, mk };
  }

  async _salta(finoA) {
    if (!this.ckr) return;
    if (finoA - this.nr > MAX_SALTATI) throw new ErroreDecifratura('troppi messaggi saltati');
    let ck = this.ckr;
    while (this.nr < finoA) {
      const [nuova, mk] = await kdfCk(ck);
      this.saltate.set(chiaveSaltata(this.dhr, this.nr), mk);
      ck = nuova;
      this.nr++;
    }
    this.ckr = ck;
    while (this.saltate.size > 2 * MAX_SALTATI) this.saltate.delete(this.saltate.keys().next().value);
  }

  async _passoDh(dh) {
    this.pn = this.ns; this.ns = 0; this.nr = 0;
    this.dhr = dh;
    [this.rk, this.ckr] = await kdfRk(this.rk, await x25519(this.dhs, dh));
    this.dhs = await this.nuovaChiave();
    [this.rk, this.cks] = await kdfRk(this.rk, await x25519(this.dhs, dh));
  }

  copia() {
    const c = new Sessione({
      ad: this.ad, rk: this.rk, dhs: this.dhs, dhr: this.dhr, cks: this.cks, ckr: this.ckr,
      ns: this.ns, nr: this.nr, pn: this.pn, saltate: new Map(this.saltate), prekeyInAttesa: this.prekeyInAttesa,
    }, this.nuovaChiave);
    return c;
  }

  /** Stato serializzato (stesso formato dell'app). Va salvato cifrato. */
  esporta() {
    const o = { v: 1, ad: b64(this.ad), rk: b64(this.rk), dhs: b64(this.dhs) };
    if (this.dhr) o.dhr = b64(this.dhr);
    if (this.cks) o.cks = b64(this.cks);
    if (this.ckr) o.ckr = b64(this.ckr);
    o.ns = this.ns; o.nr = this.nr; o.pn = this.pn;
    o.sk = [...this.saltate].map(([i, mk]) => ({ i, mk: b64(mk) }));
    if (this.prekeyInAttesa) {
      const x = this.prekeyInAttesa;
      o.x = { ik: b64(x.identita), ek: b64(x.effimera), spk: x.spkId };
      if (x.opkId != null) o.x.opk = x.opkId;
    }
    return JSON.stringify(o);
  }

  static importa(json, nuovaChiave) {
    const o = JSON.parse(json);
    const b = n => (o[n] == null ? null : deB64(o[n]));
    const saltate = new Map();
    for (const e of o.sk || []) saltate.set(e.i, deB64(e.mk));
    const x = o.x ? {
      identita: deB64(o.x.ik), effimera: deB64(o.x.ek), spkId: Number(o.x.spk), opkId: o.x.opk == null ? null : Number(o.x.opk),
    } : null;
    return new Sessione({
      ad: b('ad'), rk: b('rk'), dhs: b('dhs'), dhr: b('dhr'), cks: b('cks'), ckr: b('ckr'),
      ns: Number(o.ns), nr: Number(o.nr), pn: Number(o.pn), saltate, prekeyInAttesa: x,
    }, nuovaChiave);
  }
}

// ── Gestore: chiavi del dispositivo, sessioni, buste ──────────────────
//
// Stesse regole di GestoreE2eV2.kt. In ogni dubbio sigilla() restituisce
// null e la pagina manda v1, come prima.
//
// archivio: { get(nome), put(nome, valore), del(nome), nomi(prefisso) },
//   valori stringa, gia' separato per account e cifrato dalla pagina.
// server:   { stato(), pubblica(corpo), aggiungi(corpo), pacchetto(userId, noti),
//   ripristino(dispositivo, ids, fallback) }
// lucchetto(fn): esegue fn da solo, anche fra schede dello stesso browser.

export const OPK_LOTTO = 100;
export const OPK_MINIMO = 20;
export const SESSIONI_VECCHIE = 3;
const GIORNO_MS = 24 * 60 * 60 * 1000;
export const ROTAZIONE_SPK_MS = 7 * GIORNO_MS;
export const CONSERVA_SPK_MS = 30 * GIORNO_MS;
const PACCHETTO_VALIDO_MS = 30000;
const CONSERVA_INVIATI_MS = 7 * GIORNO_MS;
const AAD_STORICO = te.encode('CV2-STORICO');
const SALE_STORICO = te.encode('CV2-STORICO-SALE');
const INFO_STORICO = te.encode('CV2-STORICO-CHIAVE');

function u32Casuale() {
  const b = randomBytes(4);
  return leggiU32(b, 0);
}

export class Gestore {
  constructor({ archivio, server, dispositivo, identita, lucchetto, adesso, log }) {
    this.a = archivio;
    this.server = server;
    this.dev = dispositivo;
    this.ik = identita;
    this.lucchetto = lucchetto || (fn => fn());
    this.adesso = adesso || (() => Date.now());
    this.log = log || (() => {});
    this.pacchetti = new Map();
    this.pacchettiGruppo = new Map();
    this.mancanti = new Map();
    this.richiesti = new Set();
  }

  async _id() {
    if (!this._mioId) this._mioId = await x25519PublicKey(this.ik);
    return this._mioId;
  }

  async _firma() {
    if (!this._miaFirma) this._miaFirma = await firmaPubblica(this.ik);
    return this._miaFirma;
  }

  /** Ha (o ha avuto) chiavi v2 su questo browser. */
  async attivo() {
    return (await this.a.get('spkcur')) != null;
  }

  // ── Chiavi del dispositivo ──────────────────────────────────────────

  /** Pubblica o ruota la prekey firmata, ricarica le monouso. false se il v2 e' spento. */
  preparaChiavi() {
    return this.lucchetto(async () => {
      const st = await this.server.stato();
      if (!st.enabled || st.web === false) return false;
      const ora = this.adesso();
      const idPub = b64(await this._id());
      const firmaPub = b64(await this._firma());

      let spkId = await this.a.get('spkcur');
      spkId = spkId == null ? null : Number(spkId);
      const azzerato = spkId == null;
      let spk = spkId == null ? null : await this._leggiSpk(spkId);
      const ruotata = !spk || ora - spk.creata > ROTAZIONE_SPK_MS;
      if (ruotata) {
        let nuovo;
        do nuovo = u32Casuale(); while ((await this.a.get('spk_' + nuovo)) != null);
        const priv = x25519PrivateKey();
        await this.a.put('spk_' + nuovo, b64(priv) + '|' + ora);
        await this.a.put('spkcur', String(nuovo));
        spkId = nuovo;
        spk = { priv, creata: ora };
      }
      for (const n of await this.a.nomi('spk_')) {
        const id = Number(n.slice(4));
        if (id === spkId) continue;
        const v = await this._leggiSpk(id);
        if (v && ora - v.creata > ROTAZIONE_SPK_MS + CONSERVA_SPK_MS) await this.a.del(n);
      }
      for (const n of await this.a.nomi('out_')) {
        const v = await this.a.get(n);
        const quando = Number((v || '').split('|')[0]) || 0;
        if (ora - quando > CONSERVA_INVIATI_MS) await this.a.del(n);
      }
      const spkPub = await x25519PublicKey(spk.priv);
      const firmata = { id: spkId, public: b64(spkPub), signature: b64(await firmaPrekey(this.ik, spkId, spkPub)) };

      if (!st.published || azzerato) {
        for (const n of await this.a.nomi('opk_')) await this.a.del(n);
        await this.server.pubblica({
          identity_public: idPub, signing_public: firmaPub, signed_prekey: firmata,
          one_time_prekeys: await this._nuoveMonouso(OPK_LOTTO), replace_one_time_prekeys: true, media: true, groups: true,
        });
        this.log('chiavi v2 pubblicate');
      } else if (ruotata || st.spk_id !== spkId || !st.media || st.groups === false) {
        const extra = st.one_time_prekeys < OPK_MINIMO ? await this._nuoveMonouso(OPK_LOTTO - st.one_time_prekeys) : [];
        await this.server.pubblica({
          identity_public: idPub, signing_public: firmaPub, signed_prekey: firmata,
          one_time_prekeys: extra, media: true, groups: true,
        });
      } else if (st.one_time_prekeys < OPK_MINIMO) {
        await this.server.aggiungi({ one_time_prekeys: await this._nuoveMonouso(OPK_LOTTO - st.one_time_prekeys) });
      }
      return true;
    });
  }

  async _nuoveMonouso(quante) {
    let prossimo = Number(await this.a.get('opkn'));
    if (!(prossimo >= 0)) prossimo = u32Casuale() & 0x7fffffff;
    const lista = [];
    for (let i = 0; i < Math.max(0, Math.min(quante, OPK_LOTTO)); i++) {
      const id = prossimo;
      prossimo = (prossimo + 1) % 0x100000000;
      const priv = x25519PrivateKey();
      await this.a.put('opk_' + id, b64(priv));
      lista.push({ id, public: b64(await x25519PublicKey(priv)) });
    }
    await this.a.put('opkn', String(prossimo));
    return lista;
  }

  async _leggiSpk(id) {
    const v = await this.a.get('spk_' + id);
    if (!v) return null;
    const [k, quando] = v.split('|');
    try { return { priv: deB64(k), creata: Number(quando) }; } catch (e) { return null; }
  }

  // ── Invio ───────────────────────────────────────────────────────────

  async _pacchetto(utente) {
    const ora = this.adesso();
    const c = this.pacchetti.get(utente);
    if (c && ora - c.quando < PACCHETTO_VALIDO_MS) return c.b;
    const noti = [];
    for (const n of await this.a.nomi('s_')) {
      const s = await this._leggiSessione(n.slice(2));
      if (s && s.utente === utente) noti.push(n.slice(2));
    }
    let b;
    try { b = await this.server.pacchetto(utente, noti.slice(0, 50)); }
    catch (e) { this.log('pacchetto non disponibile: ' + e.message); return null; }
    this.pacchetti.set(utente, { quando: ora, b });
    return b;
  }

  /** La chiave di firma di un contatto si fissa la prima volta. */
  async _fissaFirma(altro, identita, firma) {
    const n = 'pin_' + altro;
    const salvata = await this.a.get(n);
    if (salvata != null && salvata.split('|')[0] === identita) {
      if (salvata.slice(salvata.indexOf('|') + 1) === firma) return true;
      this.log('chiave di firma del contatto cambiata, resto su v1');
      return false;
    }
    await this.a.put(n, identita + '|' + firma);
    return true;
  }

  /** Un file per `altro` puo' partire in v2? */
  mediaPossibili(me, altro, chiaveAltro) {
    return this.lucchetto(async () => {
      if (altro === me) return false;
      const loro = await this._pacchetto(altro);
      if (!loro || !loro.enabled || !loro.complete || !loro.media || !loro.devices.length) return false;
      if (loro.identity_public !== chiaveAltro) return false;
      const miei = await this._pacchetto(me);
      return !!(miei && miei.complete && miei.media);
    });
  }

  /**
   * Busta v2 di `testo` per tutti i dispositivi di `altro` e gli altri
   * miei. null: si manda v1.
   */
  sigilla(me, altro, chiaveAltro, testo, { contenutoMedia = false, chiaveMedia = null } = {}) {
    return this.lucchetto(async () => {
      if (altro === me) return null;
      const mioId = await this._id();
      const mioIdB64 = b64(mioId);
      const miaFirma = b64(await this._firma());
      const loro = await this._pacchetto(altro);
      if (!loro || !loro.enabled || !loro.complete || !loro.devices.length) return null;
      if (contenutoMedia && !loro.media) return null;
      if (loro.identity_public !== chiaveAltro) { this.log("identita' del pacchetto diversa, resto su v1"); return null; }
      const firmaLoro = loro.signing_public;
      if (!firmaLoro || !(await this._fissaFirma(altro, chiaveAltro, firmaLoro))) return null;
      const miei = await this._pacchetto(me);
      if (!miei || !miei.complete || miei.identity_public !== mioIdB64) return null;
      if (contenutoMedia && !miei.media) return null;
      if (miei.devices.length && miei.signing_public !== miaFirma) return null;

      const destinatari = loro.devices.map(d => [altro, chiaveAltro, firmaLoro, d])
        .concat(miei.devices.filter(d => d.device_id !== this.dev).map(d => [me, mioIdB64, miaFirma, d]));
      const contenuto = contenutoInterno(testo, chiaveMedia);
      const voci = [];
      const daSalvare = [];
      for (const [utente, identita, firma, d] of destinatari) {
        const r = await this._cifraPer(utente, identita, firma, d, contenuto);
        if (!r) return null;
        voci.push(r.voce);
        daSalvare.push([d.device_id, r.archiviata]);
      }
      for (const [d, s] of daSalvare) await this._scriviSessione(d, s);
      if (destinatari.some(([, , , d]) => d.reset || d.one_time_prekey)) {
        this.pacchetti.delete(altro); this.pacchetti.delete(me);
      }
      const busta = codificaBusta(this.dev, voci);
      await this.a.put('out_' + await this._impronta(busta), this.adesso() + '|' + unisciChiaveMedia(testo, chiaveMedia));
      return busta;
    });
  }

  // ── Gruppi (spec par. 7.2) ──────────────────────────────────────────

  async _pacchettoGruppo(chat) {
    const ora = this.adesso();
    const c = this.pacchettiGruppo.get(chat);
    if (c && ora - c.quando < PACCHETTO_VALIDO_MS) return c.b;
    const membri = c ? new Set((c.b.members || []).map(m => m.user_id)) : null;
    const noti = [];
    for (const n of await this.a.nomi('s_')) {
      const s = await this._leggiSessione(n.slice(2));
      if (s && (!membri || membri.has(s.utente))) noti.push(n.slice(2));
    }
    let b;
    try { b = await this.server.pacchettoGruppo(chat, noti.slice(0, 150)); }
    catch (e) { this.log('pacchetto del gruppo non disponibile: ' + e.message); return null; }
    if (!b) return null;
    this.pacchettiGruppo.set(chat, { quando: ora, b });
    return b;
  }

  /** La composizione e' cambiata: il prossimo invio chiede un pacchetto nuovo. */
  dimenticaGruppo(chat) { this.pacchettiGruppo.delete(chat); }

  /** Un file per il gruppo puo' partire in v2? */
  mediaPossibiliGruppo(me, chat) {
    return this.lucchetto(async () => {
      const p = await this._pacchettoGruppo(chat);
      return !!(p && p.enabled && p.complete && p.media && p.chat_id === chat
        && (p.members || []).some(m => m.user_id === me) && (p.members || []).some(m => m.devices.length));
    });
  }

  /** Busta v2 per tutti i dispositivi dei membri del gruppo. null: si manda v1. */
  sigillaGruppo(me, chat, testo, { contenutoMedia = false, chiaveMedia = null } = {}) {
    return this.lucchetto(async () => {
      const mioIdB64 = b64(await this._id());
      const miaFirma = b64(await this._firma());
      const p = await this._pacchettoGruppo(chat);
      if (!p || !p.enabled || !p.complete || p.chat_id !== chat) return null;
      if (contenutoMedia && !p.media) return null;
      const io = (p.members || []).find(m => m.user_id === me);
      if (!io || io.identity_public !== mioIdB64) return null;
      if (io.devices.length && io.signing_public !== miaFirma) return null;
      const destinatari = [];
      for (const m of p.members) {
        if (!m.devices.length) continue;
        let identita, firma;
        if (m.user_id === me) { identita = mioIdB64; firma = miaFirma; } else {
          identita = m.identity_public; firma = m.signing_public;
          if (!identita || !firma || !(await this._fissaFirma(m.user_id, identita, firma))) return null;
        }
        for (const d of m.devices) if (d.device_id !== this.dev) destinatari.push([m.user_id, identita, firma, d]);
      }
      if (!destinatari.length) return null;
      const contenuto = contenutoInterno(testo, chiaveMedia, chat);
      const voci = [];
      const daSalvare = [];
      for (const [utente, identita, firma, d] of destinatari) {
        const r = await this._cifraPer(utente, identita, firma, d, contenuto);
        if (!r) return null;
        voci.push(r.voce);
        daSalvare.push([d.device_id, r.archiviata]);
      }
      for (const [d, s] of daSalvare) await this._scriviSessione(d, s);
      if (destinatari.some(([, , , d]) => d.reset || d.one_time_prekey)) this.pacchettiGruppo.delete(chat);
      const busta = codificaBusta(this.dev, voci);
      await this.a.put('out_' + await this._impronta(busta), this.adesso() + '|' + unisciChiaveMedia(testo, chiaveMedia));
      return busta;
    });
  }

  /** Riconsegna a un solo dispositivo. null: va in v1. `gruppo`: chat del gruppo ("g"). */
  sigillaPer(me, utente, chiaveUtente, dispositivo, testo, chiaveMedia, gruppo = null) {
    return this.lucchetto(async () => {
      if (dispositivo === this.dev) return null;
      const miaFirma = b64(await this._firma());
      let pacc = await this._pacchetto(utente);
      if (!pacc) return null;
      if (!pacc.devices.some(d => d.device_id === dispositivo)) {
        this.pacchetti.delete(utente);
        pacc = await this._pacchetto(utente);
        if (!pacc) return null;
      }
      if (pacc.identity_public !== chiaveUtente) return null;
      let firma;
      if (utente === me) {
        if (pacc.signing_public !== miaFirma) return null;
        firma = miaFirma;
      } else {
        firma = pacc.signing_public;
        if (!firma || !(await this._fissaFirma(utente, chiaveUtente, firma))) return null;
      }
      const d = pacc.devices.find(x => x.device_id === dispositivo);
      if (!d) return null;
      const r = await this._cifraPer(utente, chiaveUtente, firma, d, contenutoInterno(testo, chiaveMedia, gruppo));
      if (!r) return null;
      await this._scriviSessione(dispositivo, r.archiviata);
      if (d.reset || d.one_time_prekey) this.pacchetti.delete(utente);
      return codificaBusta(this.dev, [r.voce]);
    });
  }

  async _cifraPer(utente, identita, firma, d, contenuto) {
    const archiviata = await this._leggiSessione(d.device_id);
    const propria = archiviata && archiviata.utente === utente ? archiviata : null;
    let esistente = null;
    if (propria && propria.attuale && !d.reset) {
      try { esistente = Sessione.importa(propria.attuale.s); } catch (e) { esistente = null; }
    }
    const sessione = esistente || await this._avvia(deB64(identita), firma, d);
    if (!sessione) return null;
    const tipo = sessione.tipo;
    const cif = await sessione.cifra(contenuto);
    const voce = { dispositivo: d.device_id, tipo, intestazione: cif.intestazione, cifrato: cif.cifrato, prekey: sessione.prekeyInAttesa };
    let nuova;
    if (esistente) {
      nuova = { utente, attuale: { ek: propria.attuale.ek, s: sessione.esporta() }, vecchie: propria.vecchie };
    } else {
      const ek = sessione.prekeyInAttesa ? b64(sessione.prekeyInAttesa.effimera) : null;
      nuova = { utente, attuale: { ek, s: sessione.esporta() }, vecchie: tutte(propria).slice(0, SESSIONI_VECCHIE) };
    }
    return { voce, archiviata: nuova };
  }

  async _avvia(identita, firma, d) {
    const spkPub = deB64(d.signed_prekey.public);
    if (!(await verificaPrekey(deB64(firma), d.signed_prekey.id, spkPub, deB64(d.signed_prekey.signature)))) {
      this.log('firma della prekey non valida, resto su v1');
      return null;
    }
    const ek = x25519PrivateKey();
    const opk = d.one_time_prekey;
    const { segreto } = await x3dhIniziatore(this.ik, ek, identita, spkPub, opk ? deB64(opk.public) : null);
    const mioId = await this._id();
    const ad = datiAssociati(mioId, identita, this.dev, d.device_id);
    return Sessione.iniziatore(segreto, ad, spkPub, x25519PrivateKey(), {
      identita: mioId, effimera: await x25519PublicKey(ek), spkId: d.signed_prekey.id, opkId: opk ? opk.id : null,
    });
  }

  // ── Ricezione ───────────────────────────────────────────────────────

  /**
   * Apre una busta. `mittente` e' l'autore secondo il server, `chiaveMittente`
   * la sua identita' nota. Il testo aperto resta nell'archivio (m_<id>): un
   * v2 si decifra una volta sola. null: non e' per questo browser o non si apre.
   */
  apri(me, idMessaggio, mittente, chiaveMittente, content, riconsegna = false, contesto = null) {
    return this.lucchetto(async () => {
      if (idMessaggio) {
        const gia = await this.a.get('m_' + idMessaggio);
        if (gia != null) return gia;
      }
      let busta;
      try { busta = decodificaBusta(content); } catch (e) { return null; }
      if (busta.mittente === this.dev) {
        const n = 'out_' + await this._impronta(content);
        const v = await this.a.get(n);
        if (v == null) return null;
        const testo = v.slice(v.indexOf('|') + 1);
        if (idMessaggio) { await this.a.put('m_' + idMessaggio, testo); await this.a.del(n); }
        return testo;
      }
      const voce = busta.voci.find(v => v.dispositivo === this.dev);
      if (!voce) { this._segnaMancante(busta.mittente, idMessaggio, riconsegna); return null; }
      let bytes;
      try {
        bytes = voce.tipo === TIPO_PREKEY
          ? await this._apriPrekey(mittente, chiaveMittente, busta.mittente, voce)
          : await this._apriNormale(mittente, busta.mittente, voce);
      } catch (e) {
        if (!(e instanceof ErroreDecifratura)) throw e;
        this.log('messaggio v2 non decifrato: ' + e.message);
        this._segnaMancante(busta.mittente, idMessaggio, riconsegna);
        return null;
      }
      if (!bytes) return null;
      const { c, k, g } = leggiContenutoInterno(bytes);
      // `contesto` {chat, gruppo}: la chat in cui il server lo ha messo.
      if (contesto && !chatCoerente(g, contesto.chat, contesto.gruppo)) {
        this.log('messaggio in una chat diversa da quella del mittente, scartato');
        return null;
      }
      const chiaro = unisciChiaveMedia(c, k);
      if (idMessaggio) await this.a.put('m_' + idMessaggio, chiaro);
      return chiaro;
    });
  }

  async _apriPrekey(mittente, chiaveMittente, devMittente, voce) {
    const x = voce.prekey;
    if (!x) return null;
    const ek = b64(x.effimera);
    const archiviata = await this._leggiSessione(devMittente);
    const propria = archiviata && archiviata.utente === mittente ? archiviata : null;
    const esistente = tutte(propria).find(v => v.ek === ek);
    if (esistente) return this._decifraSu(devMittente, propria, esistente, voce);
    if (!chiaveMittente) throw new ErroreDecifratura('chiave del mittente non disponibile');
    if (b64(x.identita) !== chiaveMittente) { this.log("identita' nell'avvio diversa da quella del mittente"); return null; }
    const spk = await this._leggiSpk(x.spkId);
    if (!spk) throw new ErroreDecifratura("prekey firmata non piu' disponibile");
    const opkNome = x.opkId == null ? null : 'opk_' + x.opkId;
    let opk = null;
    if (opkNome) {
      const v = await this.a.get(opkNome);
      if (v == null) throw new ErroreDecifratura("prekey monouso gia' usata");
      opk = deB64(v);
    }
    const sk = await x3dhRisponditore(this.ik, spk.priv, opk, x.identita, x.effimera);
    const ad = datiAssociati(x.identita, await this._id(), devMittente, this.dev);
    const s = Sessione.risponditore(sk, ad, spk.priv);
    const { testo } = await s.decifra(voce.intestazione, voce.cifrato);
    if (opkNome) await this.a.del(opkNome);
    await this._scriviSessione(devMittente, {
      utente: mittente, attuale: { ek, s: s.esporta() }, vecchie: tutte(propria).slice(0, SESSIONI_VECCHIE),
    });
    return testo;
  }

  async _apriNormale(mittente, devMittente, voce) {
    const a = await this._leggiSessione(devMittente);
    if (!a) throw new ErroreDecifratura('nessuna sessione');
    if (a.utente !== mittente) return null;
    for (const v of tutte(a)) {
      try { return await this._decifraSu(devMittente, a, v, voce); } catch (e) { /* la prossima */ }
    }
    throw new ErroreDecifratura('nessuna sessione apre il messaggio');
  }

  async _decifraSu(dev, a, v, voce) {
    let s;
    try { s = Sessione.importa(v.s); } catch (e) { throw new ErroreDecifratura('stato non leggibile'); }
    const { testo } = await s.decifra(voce.intestazione, voce.cifrato);
    const altre = tutte(a).filter(x => x !== v);
    await this._scriviSessione(dev, { utente: a.utente, attuale: { ek: v.ek, s: s.esporta() }, vecchie: altre.slice(0, SESSIONI_VECCHIE) });
    return testo;
  }

  _segnaMancante(dispositivo, idMessaggio, fallback) {
    const chiave = dispositivo + '|' + idMessaggio + '|' + fallback;
    if (idMessaggio && this.richiesti.has(chiave)) return;
    if (idMessaggio) this.richiesti.add(chiave);
    if (!this.mancanti.has(dispositivo)) this.mancanti.set(dispositivo, { messaggi: new Set(), inV1: new Set() });
    const coda = this.mancanti.get(dispositivo);
    if (idMessaggio && !String(idMessaggio).startsWith('pending_')) (fallback ? coda.inV1 : coda.messaggi).add(idMessaggio);
  }

  /** Manda le richieste di ripristino e riconsegna accumulate. */
  async inviaRichieste() {
    const coda = this.mancanti;
    this.mancanti = new Map();
    for (const [dev, m] of coda) {
      for (const [ids, fallback] of [[[...m.messaggi], false], [[...m.inV1], true]]) {
        if (!ids.length && (fallback || m.inV1.size)) continue;
        const blocchi = [];
        for (let i = 0; i < ids.length; i += 100) blocchi.push(ids.slice(i, i + 100));
        if (!blocchi.length) blocchi.push([]);
        for (const blocco of blocchi) {
          try {
            await this.server.ripristino(dev, blocco, fallback);
          } catch (e) {
            for (const id of blocco) {
              this.richiesti.delete(dev + '|' + id + '|' + fallback);
              this._segnaMancante(dev, id, fallback);
            }
          }
        }
      }
    }
  }

  // ── Backup della cronologia (scritto dai telefoni) ──────────────────

  async decifraStorico(blob) {
    if (blob.length < 13) return null;
    const k = await hkdf(this.ik, SALE_STORICO, INFO_STORICO, 32);
    try { return await aesDecifra(k, blob.slice(0, 12), blob.slice(12), AAD_STORICO); } catch (e) { return null; }
  }

  // ── Archivio ────────────────────────────────────────────────────────

  async _leggiSessione(dev) {
    const json = await this.a.get('s_' + dev);
    if (!json) return null;
    try {
      const o = JSON.parse(json);
      const voce = e => ({ ek: e.ek == null ? null : e.ek, s: e.s });
      return { utente: o.u, attuale: o.a ? voce(o.a) : null, vecchie: (o.o || []).map(voce) };
    } catch (e) { return null; }
  }

  async _scriviSessione(dev, a) {
    const voce = v => (v.ek == null ? { s: v.s } : { ek: v.ek, s: v.s });
    const o = { u: a.utente };
    if (a.attuale) o.a = voce(a.attuale);
    o.o = a.vecchie.map(voce);
    await this.a.put('s_' + dev, JSON.stringify(o));
  }

  async _impronta(busta) {
    return hex((await hmac(ZERO32, te.encode(busta))).slice(0, 16));
  }
}

function tutte(a) {
  if (!a) return [];
  return (a.attuale ? [a.attuale] : []).concat(a.vecchie || []);
}
