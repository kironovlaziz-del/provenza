// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// The page: drop or paste a Provenza file, read the verdict. Nothing leaves
// the browser - the page's own Content-Security-Policy forbids every request.

import { KINDS, verify } from "./run.mjs";

const T = {
  en: {
    title: "Provenza offline verifier",
    lead: "Check a Provenza evidence file yourself - a receipt, a Proof of Authority, a stop receipt and more. "
      + "Everything is checked here, in this page: nothing is sent anywhere, and it works without the internet.",
    drop: "Drop a file here, or choose one",
    choose: "Choose a file",
    paste: "…or paste its text",
    check: "Check",
    pinsTitle: "What you trust (optional, but it is what turns \"untouched\" into \"from them\")",
    audit: "Audit key fingerprints you trust",
    auditHelp: "From the organization (its Audit Log page, or where it published it) - never from the file itself. One per line (SHA256:…, with or without SHA256:).",
    passkeys: "Administrator or approver passkey fingerprints you trust",
    passkeysHelp: "From the people themselves (My profile → Passkeys). One per line.",
    agent: "The agent's key fingerprint",
    agentHelp: "From the agent's page, to check the agent signed with its own key.",
    nonce: "Your nonce (for a stop check)",
    nonceHelp: "The nonce you asked with: the answers must name it, so they cannot be older than your question.",
    publishing: "The organization's publishing key fingerprints (Sigstore Rekor)",
    publishingHelp: "From its Audit Log page: the key that publishes its checkpoints in Rekor. One per line.",
    pinned: "A checkpoint you saved earlier (for a consistency proof)",
    pinnedHelp: "Your own copy: the proof must extend exactly that checkpoint, so the server cannot choose the older end.",
    rekor: "Another Rekor log's public key (PEM)",
    rekorHelp: "Only for an organization that publishes to its own Rekor log; the public Sigstore log is built in.",
    requireAll: "Fail unless every link is proven (every enforcement point answered, a checkpoint published in Rekor, nothing rests on the server's word)",
    timeline: "Timeline (who vouches for each line)",
    verified: "VERIFIED",
    gaps: "VERIFIED, WITH GAPS",
    failed: "NOT VERIFIED",
    unreadable: "CANNOT CHECK",
    sumVerified: "The file is exactly as it was signed, and every signature in it checks out.",
    sumGaps: "Everything signed checks out, but some links rest on the server's word - listed below.",
    sumFailed: "Something in this file does not hold: it was changed, or it is not what it says. Do not rely on it.",
    sumUnreadable: "This is not a Provenza evidence file this page can read.",
    sumUnpinned: "Who signed it is not checked yet: add the organization's audit key fingerprint under \"What you trust\" and check again.",
    sumUntrusted: "It is not signed by a key you said you trust, so it is not shown to come from them. Compare the fingerprint you entered with the one the organization gives: a wrong or outdated fingerprint is the usual cause. If they match, do not rely on this file.",
    youEntered: "what you entered",
    unused: "Not used for this kind of file, so not checked",
    kind: "What it is",
    details: "What was checked",
    notProven: "Not proven",
    notes: "Notes",
    trustChain: "Trust chain",
    offline: "Offline: this page makes no network requests.",
    privacy: "The file is read in your browser and never leaves it.",
    another: "Check another file",
  },
  uz: {
    title: "Provenza oflayn tekshiruvchisi",
    lead: "Provenza dalil faylini o'zingiz tekshiring - kvitansiya, Proof of Authority, to'xtatish kvitansiyasi va boshqalar. "
      + "Hammasi shu sahifada tekshiriladi: hech narsa hech qayerga yuborilmaydi va internetsiz ishlaydi.",
    drop: "Faylni shu yerga tashlang yoki tanlang",
    choose: "Fayl tanlash",
    paste: "…yoki matnini joylashtiring",
    check: "Tekshirish",
    pinsTitle: "Nimaga ishonasiz (ixtiyoriy, lekin aynan bu \"o'zgarmagan\"ni \"ulardan\"ga aylantiradi)",
    audit: "Siz ishonadigan audit kaliti barmoq izlari",
    auditHelp: "Tashkilotning o'zidan (Audit jurnali sahifasi yoki u e'lon qilgan joy) - hech qachon faylning o'zidan emas. Har biri alohida qatorda (SHA256:…, SHA256: bilan yoki usiz).",
    passkeys: "Siz ishonadigan administrator yoki tasdiqlovchi passkey barmoq izlari",
    passkeysHelp: "Odamlarning o'zidan (Mening profilim → Passkeylar). Har biri alohida qatorda.",
    agent: "Agent kalitining barmoq izi",
    agentHelp: "Agent sahifasidan - agent o'z kaliti bilan imzolaganini tekshirish uchun.",
    nonce: "Sizning nonce (to'xtatishni tekshirish uchun)",
    nonceHelp: "Siz so'ragan nonce: javoblar uni ko'rsatishi shart, shuning uchun ular savolingizdan eski bo'lolmaydi.",
    publishing: "Tashkilotning e'lon qilish kaliti barmoq izlari (Sigstore Rekor)",
    publishingHelp: "Uning Audit jurnali sahifasidan: nazorat nuqtalarini Rekor'da e'lon qiladigan kalit. Har biri alohida qatorda.",
    pinned: "Avval saqlab qo'ygan nazorat nuqtangiz (izchillik isboti uchun)",
    pinnedHelp: "O'z nusxangiz: isbot aynan shu nazorat nuqtasini davom ettirishi shart, shunda eski uchini server tanlay olmaydi.",
    rekor: "Boshqa Rekor jurnalining ochiq kaliti (PEM)",
    rekorHelp: "Faqat o'z Rekor jurnalida e'lon qiladigan tashkilot uchun; ommaviy Sigstore jurnali ichida bor.",
    requireAll: "Har bir bog'lanish isbotlanmasa, rad etilsin (har bir nazorat nuqtasi javob bergan, nazorat nuqtasi Rekor'da e'lon qilingan, hech narsa serverning so'ziga tayanmaydi)",
    timeline: "Vaqt chizig'i (har bir qatorga kim kafolat beradi)",
    verified: "TASDIQLANDI",
    gaps: "TASDIQLANDI, BO'SHLIQLAR BILAN",
    failed: "TASDIQLANMADI",
    unreadable: "TEKSHIRIB BO'LMAYDI",
    sumVerified: "Fayl imzolanganidek aynan o'zi va undagi har bir imzo to'g'ri.",
    sumGaps: "Imzolangan hamma narsa to'g'ri, lekin ayrim bog'lanishlar serverning so'ziga tayanadi - quyida ko'rsatilgan.",
    sumFailed: "Bu fayldagi nimadir to'g'ri emas: u o'zgartirilgan yoki o'zi aytgan narsa emas. Unga tayanmang.",
    sumUnreadable: "Bu sahifa o'qiy oladigan Provenza dalil fayli emas.",
    sumUnpinned: "Kim imzolagani hali tekshirilmagan: \"Nimaga ishonasiz\" bo'limiga tashkilotning audit kaliti barmoq izini qo'shing va qayta tekshiring.",
    sumUntrusted: "U siz ishonaman degan kalit bilan imzolanmagan, shuning uchun uning o'sha tashkilotdan ekani ko'rsatilmagan. Kiritgan barmoq izingizni tashkilot bergani bilan solishtiring: odatda sabab - noto'g'ri yoki eskirgan barmoq izi. Agar ular mos kelsa, bu faylga tayanmang.",
    youEntered: "siz kiritgan",
    unused: "Bu turdagi fayl uchun ishlatilmaydi, shuning uchun tekshirilmadi",
    kind: "Bu nima",
    details: "Nima tekshirildi",
    notProven: "Isbotlanmagan",
    notes: "Izohlar",
    trustChain: "Ishonch zanjiri",
    offline: "Oflayn: bu sahifa hech qanday tarmoq so'rovi yubormaydi.",
    privacy: "Fayl brauzeringizda o'qiladi va undan chiqmaydi.",
    another: "Boshqa faylni tekshirish",
  },
};

const KINDS_UZ = {
  receipt: "Agent harakati kvitansiyasi",
  authority: "Proof of Authority (vakolat isboti)",
  completeness: "To'liqlik hisoboti",
  release: "Imzolangan siyosat relizi",
  audit_proof: "Audit jurnali yozuvi",
  checkpoint: "Audit jurnali nazorat nuqtasi",
  consistency: "Audit jurnali izchillik isboti",
  stop: "To'xtatish kvitansiyasi (kill switch)",
  stop_check: "To'xtatishni tekshirish (hali ham to'xtatilganmi?)",
  incident: "Hodisa to'plami (incident bundle)",
  revocations: "Agent Manifest bekor qilishlar ro'yxati",
  trace: "TRACE ishonch yozuvi",
  report: "Muvofiqlik hisoboti",
};

// the field each option of verify() comes from, by its label on the page
const FIELD_LABEL = {
  fingerprints: (t) => t.audit, passkeys: (t) => t.passkeys, agentFingerprint: (t) => t.agent, nonce: (t) => t.nonce,
  publishingKeys: (t) => t.publishing, rekorKeys: (t) => t.rekor, pinned: (t) => t.pinned, requireAll: (t) => t.requireAll,
};

let lang = (navigator.language || "en").toLowerCase().startsWith("uz") ? "uz" : "en";
let lastText = null;
let pinnedText = "";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

function applyLang() {
  document.documentElement.lang = lang;
  for (const node of document.querySelectorAll("[data-t]")) node.textContent = T[lang][node.dataset.t];
  $("lang").textContent = lang === "en" ? "O'zbekcha" : "English";
  if (lastText !== null) check(lastText);
}

function lines(list) {
  const ul = el("ul");
  for (const l of list) ul.append(el("li", null, l));
  return ul;
}

function section(title, list, cls) {
  const s = el("section", cls);
  s.append(el("h3", null, title), lines(list));
  return s;
}

function check(text) {
  lastText = text;
  const opts = {
    fingerprints: $("pin-audit").value, passkeys: $("pin-passkeys").value,
    agentFingerprint: $("pin-agent").value, nonce: $("pin-nonce").value, requireAll: $("require-all").checked,
    publishingKeys: $("pin-publishing").value, rekorKeys: $("pin-rekor").value, pinned: pinnedText,
    trustSource: T[lang].youEntered,
  };
  const r = verify(text, opts);
  const out = $("result");
  out.replaceChildren();
  out.className = `result ${r.status}`;
  const t = T[lang];
  const head = el("div", "verdict");
  head.append(el("div", "badge", t[r.status]));
  // refused for a key you trust that did not sign it: the file itself may be whole
  head.append(el("p", "summary", r.trustFailed ? t.sumUntrusted : { verified: t.sumVerified, gaps: t.sumGaps,
    failed: t.sumFailed, unreadable: t.sumUnreadable }[r.status]));
  if (r.unpinned && r.status !== "failed") head.append(el("p", "summary", t.sumUnpinned));
  out.append(head);
  if (r.kind) {
    const k = el("p", "kind");
    k.append(el("strong", null, `${t.kind}: `), document.createTextNode(lang === "uz" ? (KINDS_UZ[r.kind] || r.kind)
      : (KINDS[r.kind] || r.kind)));
    out.append(k);
  }
  out.append(el("p", "headline", r.headline));
  if (r.lines.length) out.append(section(t.details, r.lines, "lines"));
  if (r.timeline && r.timeline.length) out.append(section(t.timeline, r.timeline, "timeline"));
  if (r.gaps.length) out.append(section(t.notProven, r.gaps, "gaps"));
  if (r.trust.length) out.append(section(t.trustChain, r.trust, "trust"));
  const notes = [...r.notes];
  if (r.unused && r.unused.length) notes.push(`${t.unused}: ${r.unused.map((k) => FIELD_LABEL[k](t).split(" (")[0]).join("; ")}`);
  if (notes.length) out.append(section(t.notes, notes, "notes"));
  out.hidden = false;
  out.scrollIntoView({ behavior: "smooth", block: "start" });
}

function readFile(file) {
  const reader = new FileReader();
  reader.onload = () => {
    $("paste").value = "";
    $("file-name").textContent = file.name;
    check(String(reader.result));
  };
  reader.readAsText(file);
}

function init() {
  $("lang").addEventListener("click", () => { lang = lang === "en" ? "uz" : "en"; applyLang(); });
  $("file").addEventListener("change", (e) => { if (e.target.files[0]) readFile(e.target.files[0]); });
  const drop = $("drop");
  for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); });
  for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    if (e.dataTransfer.files[0]) readFile(e.dataTransfer.files[0]);
  });
  $("check").addEventListener("click", () => {
    const text = $("paste").value.trim() ? $("paste").value : lastText;
    if (text) check(text);
  });
  $("pinned-file").addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      pinnedText = String(reader.result);
      $("pinned-name").textContent = file.name;
      if (lastText !== null) check(lastText);
    };
    reader.readAsText(file);
  });
  for (const id of ["pin-audit", "pin-passkeys", "pin-agent", "pin-nonce", "pin-publishing", "pin-rekor", "require-all"]) {
    $(id).addEventListener("change", () => { if (lastText !== null) check(lastText); });
  }
  applyLang();
}

init();
