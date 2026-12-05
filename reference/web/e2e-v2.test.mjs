// Verifica di static/e2e-v2.js (pannello web) con node:
//   node tests/e2e_v2_web.test.mjs
// 1. gli stessi vettori dell'app (tests/fixtures/e2e-v2-vectors.json, copia di
//    testvectors/e2e-v2-vectors.json di central-apple): byte per byte;
// 2. due gestori che si scrivono attraverso un server finto: avvio, risposte,
//    ordine sparso, copia agli altri propri dispositivi, manomissioni.
// Esce con codice 1 al primo errore.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as V from './e2e-v2.js';

const dir = fileURLToPath(new URL('.', import.meta.url));
const v = JSON.parse(readFileSync(dir + '../../testvectors/e2e-v2-vectors.json', 'utf8'));
const errori = [];
const controlla = (cosa, ok) => { if (!ok) errori.push(cosa); };
const uguali = (cosa, a, b) => controlla(`${cosa}: atteso ${V.hex(a)}, ottenuto ${V.hex(b)}`, V.hex(a) === V.hex(b));
const td = new TextDecoder();
const te = new TextEncoder();

// ── 1. Vettori ──────────────────────────────────────────────────────
controlla('Ed25519 e X25519 disponibili', await V.supportato());
const c = v.constants;
controlla('prefisso', c.envelope_prefix === V.PREFISSO_BUSTA);
controlla('marcatore', c.iv_marker === V.MARCATORE_IV);
controlla('max saltati', c.max_skip === V.MAX_SALTATI);

const f = v.identity_signing;
const idPriv = V.deHex(f.identity_private_hex);
uguali('seme di firma', V.deHex(f.signing_seed_hex), await V.semeFirma(idPriv));
uguali('firma pubblica', V.deB64(f.signing_public_b64), await V.firmaPubblica(idPriv));
const spkPubV = V.deB64(f.spk_public_b64);
controlla('firma dei vettori', await V.verificaPrekey(V.deB64(f.signing_public_b64), f.spk_id, spkPubV, V.deB64(f.spk_signature_b64)));
const nuova = await V.firmaPrekey(idPriv, f.spk_id, spkPubV);
uguali('firma deterministica', V.deB64(f.spk_signature_b64), nuova);
controlla('firma su altra prekey rifiutata', !(await V.verificaPrekey(V.deB64(f.signing_public_b64), f.spk_id + 1, spkPubV, nuova)));

const x = v.x3dh;
const ikA = V.deHex(x.alice_identity_private_hex), ekA = V.deHex(x.alice_ephemeral_private_hex);
const ikB = V.deHex(x.bob_identity_private_hex), spkB = V.deHex(x.bob_spk_private_hex), opkB = V.deHex(x.bob_opk_private_hex);
const pub = V.x25519PublicKey;
uguali('pubblica Alice', V.deB64(x.alice_identity_public_b64), await pub(ikA));
uguali('effimera Alice', V.deB64(x.alice_ephemeral_public_b64), await pub(ekA));
uguali('pubblica Bob', V.deB64(x.bob_identity_public_b64), await pub(ikB));
const { segreto: skA, parti } = await V.x3dhIniziatore(ikA, ekA, await pub(ikB), await pub(spkB), await pub(opkB));
x.dh_outputs_hex.forEach((h, i) => uguali('DH' + (i + 1), V.deHex(h), parti[i]));
uguali('segreto X3DH Alice', V.deHex(x.shared_key_hex), skA);
uguali('segreto X3DH Bob', V.deHex(x.shared_key_hex), await V.x3dhRisponditore(ikB, spkB, opkB, await pub(ikA), await pub(ekA)));
uguali('segreto senza monouso', V.deHex(x.shared_key_without_opk_hex),
  (await V.x3dhIniziatore(ikA, ekA, await pub(ikB), await pub(spkB), null)).segreto);
const devA = x.alice_device, devB = x.bob_device;
const ad = V.datiAssociati(await pub(ikA), await pub(ikB), devA, devB);
uguali('dati associati', V.deHex(x.associated_data_hex), ad);

const r = v.ratchet;
const chiaviA = r.alice_ratchet_privates_hex.map(V.deHex);
const chiaviB = r.bob_ratchet_privates_hex.map(V.deHex);
const msg = Object.fromEntries(r.messages.map(m => [m.name, m]));
const prekey = { identita: await pub(ikA), effimera: await pub(ekA), spkId: 7, opkId: 42 };
const alice = await V.Sessione.iniziatore(skA, ad, await pub(spkB), chiaviA.shift(), prekey, () => chiaviA.shift());
const bob = V.Sessione.risponditore(skA, ad, spkB, () => chiaviB.shift());

async function invia(s, nome, da, a) {
  const m = msg[nome];
  controlla(nome + ': tipo', s.tipo === m.type);
  const tipo = s.tipo;
  const cif = await s.cifra(te.encode(m.plaintext_utf8));
  uguali(nome + ': intestazione', V.deHex(m.header_hex), cif.intestazione);
  uguali(nome + ': chiave', V.deHex(m.message_key_hex), cif.chiaveMessaggio);
  uguali(nome + ': cifrato', V.deB64(m.ciphertext_b64), cif.cifrato);
  const busta = V.codificaBusta(da, [{ dispositivo: a, tipo, intestazione: cif.intestazione, cifrato: cif.cifrato, prekey: s.prekeyInAttesa }]);
  controlla(nome + ': busta', busta === m.envelope);
  const letta = V.decodificaBusta(m.envelope);
  controlla(nome + ': busta riletta', V.codificaBusta(letta.mittente, letta.voci) === m.envelope);
}
async function ricevi(s, nome) {
  const m = msg[nome];
  try {
    const { testo, mk } = await s.decifra(V.deHex(m.header_hex), V.deB64(m.ciphertext_b64));
    controlla(nome + ': testo', td.decode(testo) === m.plaintext_utf8);
    uguali(nome + ': chiave ricevuta', V.deHex(m.message_key_hex), mk);
  } catch (e) { errori.push(nome + ': non decifrato ' + e.message); }
}
await invia(alice, 'a1_primo_prekey', devA, devB);
await invia(alice, 'a2_ancora_prekey', devA, devB);
await ricevi(bob, 'a1_primo_prekey'); await ricevi(bob, 'a2_ancora_prekey');
await invia(bob, 'b1_risposta', devB, devA);
await invia(bob, 'b2_con_media', devB, devA);
await ricevi(alice, 'b1_risposta'); await ricevi(alice, 'b2_con_media');
await invia(alice, 'a3_dopo_risposta_normale', devA, devB);
await ricevi(bob, 'a3_dopo_risposta_normale');
await invia(bob, 'b3_consegnato_dopo', devB, devA);
await invia(bob, 'b4_consegnato_prima', devB, devA);
await ricevi(alice, 'b4_consegnato_prima'); await ricevi(alice, 'b3_consegnato_dopo');
await invia(alice, 'a4_vuoto', devA, devB);
await ricevi(bob, 'a4_vuoto');

const media = msg.b2_con_media.plaintext_utf8;
controlla('contenuto interno media', td.decode(V.contenutoInterno('', new Uint8Array(32).fill(0x77))) === media);
const letto = V.leggiContenutoInterno(te.encode(media));
controlla('contenuto interno riletto', letto.c === '' && V.hex(letto.k) === '77'.repeat(32));
controlla('unisci/separa chiave', V.unisciChiaveMedia('', letto.k) === '{"k":"' + V.b64(letto.k) + '"}'
  && V.separaChiaveMedia(V.unisciChiaveMedia('{"fileName":"a.pdf"}', letto.k)).content === '{"fileName":"a.pdf"}');
controlla('esporta/importa', V.Sessione.importa(bob.esporta()).esporta() === bob.esporta());

for (const t of v.tamper_must_fail) {
  const bersaglio = t.receiver_device === devB ? bob : V.Sessione.importa(bob.esporta().replace(
    V.b64(ad), V.b64(V.datiAssociati(await pub(ikA), await pub(ikB), devA, t.receiver_device))));
  const prima = bersaglio.esporta();
  let rifiutato = false;
  try { await bersaglio.decifra(V.deHex(t.header_hex), V.deB64(t.ciphertext_b64)); } catch (e) { rifiutato = e instanceof V.ErroreDecifratura; }
  controlla(t.name + ': manomissione accettata', rifiutato);
  controlla(t.name + ': stato cambiato', bersaglio.esporta() === prima);
}

// ── 2. Gestori attraverso un server finto ────────────────────────────
//
// Utente U1 con due dispositivi (pannello web W1 e "telefono" P1, anche lui
// un gestore), utente U2 con il pannello W2. Il server fa quello che fa
// /e2e/v2: chiavi pubblicate, pacchetti con una monouso consumata a testa.

function archivioInMemoria() {
  const m = new Map();
  return {
    m,
    get: async n => (m.has(n) ? m.get(n) : null),
    put: async (n, val) => { m.set(n, val); },
    del: async n => { m.delete(n); },
    nomi: async p => [...m.keys()].filter(k => k.startsWith(p)),
  };
}

const server = { dispositivi: new Map(), utenti: new Map(), ripristini: [], gruppi: new Map() };
function serverPer(utente, dev) {
  return {
    async stato() {
      const d = server.dispositivi.get(dev);
      return { published: !!d, spk_id: d ? d.spk.id : null, one_time_prekeys: d ? d.opk.length : 0, enabled: true, media: d ? d.media : false, web: true, groups: d ? !!d.groups : false };
    },
    async pubblica(b) {
      const u = server.utenti.get(utente);
      if (b.identity_public !== u.identita) throw new Error('identity_mismatch');
      const ok = await V.verificaPrekey(V.deB64(b.signing_public), b.signed_prekey.id, V.deB64(b.signed_prekey.public), V.deB64(b.signed_prekey.signature));
      if (!ok) throw new Error('invalid_signature');
      const prima = server.dispositivi.get(dev);
      const opk = b.replace_one_time_prekeys || !prima ? [] : prima.opk;
      server.dispositivi.set(dev, { utente, firma: b.signing_public, spk: b.signed_prekey, opk: opk.concat(b.one_time_prekeys), media: b.media, groups: b.groups });
      return { one_time_prekeys: server.dispositivi.get(dev).opk.length };
    },
    async aggiungi(b) { server.dispositivi.get(dev).opk.push(...b.one_time_prekeys); return {}; },
    async pacchetto(altro, noti) {
      const u = server.utenti.get(altro);
      const devs = [...server.dispositivi].filter(([id, d]) => d.utente === altro && id !== dev);
      return {
        user_id: altro, identity_public: u.identita, signing_public: devs.length ? devs[0][1].firma : (server.dispositivi.get(dev) || {}).firma,
        enabled: true, complete: true, media: true,
        devices: devs.map(([id, d]) => ({
          device_id: id, signed_prekey: d.spk, reset: false,
          one_time_prekey: noti.includes(id) ? null : (d.opk.shift() || null),
        })),
      };
    },
    async pacchettoGruppo(chat, noti) {
      const membri = server.gruppi.get(chat);
      if (!membri.includes(utente)) throw new Error('404');
      const tutti = [...server.dispositivi.values()].filter(d => membri.includes(d.utente));
      if (!tutti.every(d => d.groups)) return { chat_id: chat, enabled: true, complete: false, media: false, members: [] };
      const members = [];
      for (const m of membri) {
        const b = await this.pacchetto(m, noti);
        members.push({ user_id: m, identity_public: b.identity_public, signing_public: b.signing_public, devices: b.devices });
      }
      return { chat_id: chat, enabled: true, complete: true, media: true, members };
    },
    async ripristino(d, ids, fallback) { server.ripristini.push({ da: dev, a: d, ids, fallback }); },
  };
}

async function nuovoUtente(id) {
  const ik = V.x25519PrivateKey();
  server.utenti.set(id, { identita: V.b64(await pub(ik)) });
  return ik;
}
async function nuovoGestore(utente, ik, dev) {
  const g = new V.Gestore({ archivio: archivioInMemoria(), server: serverPer(utente, dev), dispositivo: dev, identita: ik });
  controlla(dev + ': chiavi preparate', await g.preparaChiavi());
  return g;
}
const ik1 = await nuovoUtente('U1');
const ik2 = await nuovoUtente('U2');
const W1 = await nuovoGestore('U1', ik1, 'W1');
const P1 = await nuovoGestore('U1', ik1, 'P1');
const W2 = await nuovoGestore('U2', ik2, 'W2');
const id1 = server.utenti.get('U1').identita, id2 = server.utenti.get('U2').identita;

let n = 0;
async function scambio(daG, da, a, idA, testo, lettori) {
  const busta = await daG.sigilla(da, a, idA, testo);
  controlla('busta creata: ' + testo, !!busta);
  if (!busta) return;
  const mid = 'm' + (++n);
  for (const [g, chiave] of lettori) {
    const t = await g.apri(g === W2 ? 'U2' : 'U1', mid, da, chiave, busta);
    controlla(`letto "${testo}" da ${g.dev}: ${t}`, t === testo);
  }
  // Una seconda apertura non rifa' la decifratura: il testo e' in archivio.
  const t2 = await lettori[0][0].apri('x', mid, da, null, busta);
  controlla('seconda lettura dall\'archivio', t2 === testo);
  // Chi l'ha scritta la rilegge dalla propria copia.
  controlla('eco del mittente', (await daG.apri(da, mid, da, null, busta)) === testo);
  return busta;
}
await scambio(W1, 'U1', 'U2', id2, 'ciao dal pannello', [[W2, id1], [P1, id1]]);
await scambio(W2, 'U2', 'U1', id1, 'ciao a te 🏠', [[W1, id2], [P1, id2]]);
await scambio(W1, 'U1', 'U2', id2, 'secondo', [[W2, id1], [P1, id1]]);
await scambio(P1, 'U1', 'U2', id2, 'dal telefono', [[W2, id1], [W1, id1]]);

// Ordine sparso: due messaggi consegnati al contrario.
const b1 = await W2.sigilla('U2', 'U1', id1, 'primo');
const b2 = await W2.sigilla('U2', 'U1', id1, 'secondo');
controlla('fuori ordine 2', (await W1.apri('U1', 'x2', 'U2', id2, b2)) === 'secondo');
controlla('fuori ordine 1', (await W1.apri('U1', 'x1', 'U2', id2, b1)) === 'primo');

// File: la chiave viaggia nella busta e torna nel contenuto.
const k = V.randomBytes(32);
controlla('media possibili', await W1.mediaPossibili('U1', 'U2', id2));
const bm = await W1.sigilla('U1', 'U2', id2, '', { contenutoMedia: true, chiaveMedia: k });
const lettoMedia = await W2.apri('U2', 'mm', 'U1', id1, bm);
controlla('chiave del file ricevuta', V.separaChiaveMedia(lettoMedia).chiave && V.hex(V.separaChiaveMedia(lettoMedia).chiave) === V.hex(k));

// Busta manomessa: nessun testo, stato invariato, richiesta di riconsegna.
const bt = await W1.sigilla('U1', 'U2', id2, 'vero');
const o = JSON.parse(Buffer.from(bt.slice(4), 'base64').toString());
const cifr = Buffer.from(o.r[0].c, 'base64'); cifr[0] ^= 1; o.r[0].c = cifr.toString('base64');
const falsa = 'CV2:' + Buffer.from(JSON.stringify(o)).toString('base64');
const voceW2 = o.r.findIndex(e => e.d === 'W2');
controlla('voce per W2', voceW2 >= 0);
controlla('manomesso rifiutato', (await W2.apri('U2', 'mt', 'U1', id1, falsa)) === null);
await W2.inviaRichieste();
controlla('riconsegna chiesta', server.ripristini.some(x => x.da === 'W2' && x.a === 'W1' && x.ids.includes('mt')));
controlla('il vero si apre ancora', (await W2.apri('U2', 'mv', 'U1', id1, bt)) === 'vero');

// Riconsegna a un solo dispositivo.
const br = await W1.sigillaPer('U1', 'U2', id2, 'W2', 'di nuovo');
controlla('riconsegna aperta', (await W2.apri('U2', 'mr', 'U1', id1, br, true)) === 'di nuovo');

// Backup della cronologia: stessa chiave e AAD dell'app.
const kStorico = await V.hkdf(ik1, te.encode('CV2-STORICO-SALE'), te.encode('CV2-STORICO-CHIAVE'), 32);
const ivS = V.randomBytes(12);
const blob = V.concat(ivS, await V.aesCifra(kStorico, ivS, te.encode('{"v":1,"m":[]}'), te.encode('CV2-STORICO')));
controlla('backup aperto', td.decode(await W1.decifraStorico(blob)) === '{"v":1,"m":[]}');
controlla('backup di altri rifiutato', (await W2.decifraStorico(blob)) === null);

// ── 3. Gruppi (spec par. 7.2) ─────────────────────────────────────────
controlla('gruppi dichiarati', [...server.dispositivi.values()].every(d => d.groups === true));
server.gruppi.set('G', ['U1', 'U2']);
server.gruppi.set('H', ['U1', 'U2']);
const ctxG = { chat: 'G', gruppo: true };
const bg = await W1.sigillaGruppo('U1', 'G', 'ciao gruppo');
controlla('busta di gruppo', !!bg);
controlla('gruppo letto da W2', (await W2.apri('U2', 'g1', 'U1', id1, bg, false, ctxG)) === 'ciao gruppo');
controlla('gruppo letto da P1', (await P1.apri('U1', 'g1', 'U1', id1, bg, false, ctxG)) === 'ciao gruppo');
const bg2 = await P1.sigillaGruppo('U1', 'G', 'dal telefono nel gruppo');
controlla('gruppo letto dal pannello', (await W1.apri('U1', 'g2', 'U1', id1, bg2, false, ctxG)) === 'dal telefono nel gruppo');
// Messaggio spostato dal server in un'altra chat: scartato.
controlla('altro gruppo rifiutato', (await W2.apri('U2', 'g3', 'U1', id1, await W1.sigillaGruppo('U1', 'G', 'x'), false, { chat: 'H', gruppo: true })) === null);
controlla('gruppo in chat 1:1 rifiutato', (await W2.apri('U2', 'g4', 'U1', id1, await W1.sigillaGruppo('U1', 'G', 'y'), false, { chat: 'G', gruppo: false })) === null);
controlla('1:1 in un gruppo rifiutato', (await W2.apri('U2', 'g5', 'U1', id1, await W1.sigilla('U1', 'U2', id2, 'z'), false, ctxG)) === null);
controlla('1:1 al suo posto', (await W2.apri('U2', 'g6', 'U1', id1, await W1.sigilla('U1', 'U2', id2, 'ok'), false, { chat: 'ab', gruppo: false })) === 'ok');
// File nel gruppo.
controlla('media nel gruppo', await W1.mediaPossibiliGruppo('U1', 'G'));
const kg = V.randomBytes(32);
const bgm = await W1.sigillaGruppo('U1', 'G', '', { contenutoMedia: true, chiaveMedia: kg });
const lg = V.separaChiaveMedia(await W2.apri('U2', 'g7', 'U1', id1, bgm, false, ctxG));
controlla('chiave del file nel gruppo', lg.chiave && V.hex(lg.chiave) === V.hex(kg));
// Riconsegna legata al gruppo.
const bgr = await W1.sigillaPer('U1', 'U2', id2, 'W2', 'riconsegna nel gruppo', null, 'G');
controlla('riconsegna nel gruppo', (await W2.apri('U2', 'g8', 'U1', id1, bgr, true, ctxG)) === 'riconsegna nel gruppo');
// Un dispositivo senza gruppi: v1.
server.dispositivi.get('P1').groups = false;
W1.dimenticaGruppo('G');
controlla('gruppo v1 se un dispositivo non lo apre', (await W1.sigillaGruppo('U1', 'G', 'v1')) === null);
controlla('ripubblica con i gruppi', (await P1.preparaChiavi()) && server.dispositivi.get('P1').groups === true);
W1.dimenticaGruppo('G');
controlla('di nuovo v2', !!(await W1.sigillaGruppo('U1', 'G', 'v2')));

if (errori.length) {
  console.error('ERRORI (' + errori.length + '):\n' + errori.join('\n'));
  process.exit(1);
}
console.log('OK: vettori v2 e gestori web');
