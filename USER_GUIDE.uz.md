# Provenza — Administrator qo‘llanmasi

Ushbu qo‘llanma Provenza  platformasidan administrator sifatida
veb-interfeys orqali qanday **foydalanishni** tushuntiradi. O‘rnatish,
joylashtirish va dasturlash uchun [README.md](README.md) ga qarang.

> English version: **[USER_GUIDE.md](USER_GUIDE.md)**

---

## 1. Birinchi kirish

1. Brauzeringizda platforma manzilini oching.
2. Birinchi tashkilot va uning admini o‘rnatish vaqtida serverda
   yaratiladi (`sudo provenza run create-admin --org "Company" --email
   ...`, qarang: [self-hosting](docs/self-hosting.md)); boshqa
   foydalanuvchilar **Settings → Users** orqali taklif qilinadi. Kirish
   sahifasidagi **Register organization** faqat server ommaviy ro‘yxatdan
   o‘tishga ruxsat berganda ko‘rinadi.
3. Kirish uchun tashkilotingizning qisqa identifikatorini (masalan,
   `corp`), **elektron pochta** va **parol**ingizni kiriting.
4. Kirish sahifasi yuqorisidagi **Language** tanlagichi orqali istalgan
   vaqtda English va O‘zbekcha o‘rtasida almashishingiz mumkin.

### Rollar

| Rol | Nimalar qila oladi |
|-----|--------------------|
| **admin** | Hamma narsa: foydalanuvchilar, ulanishlar, telemetriya manbalari, domenlar katalogi, kashfiyot |
| **approver** | Tasdiqlash so‘rovlarini ko‘rib chiqish va hal qilish; kundalik amallar |
| **user** | AI ro‘yxatidan boshlaydi; kundalik sahifalarni o‘qiydi (inventar, agentlar, agent faolligi) va hodisa haqida xabar bera oladi; tasdiqlash va sozlamalarsiz |
| **auditor** | Admin yoki tasdiqlovchi ko‘radigan hamma narsani - inventar, siyosatlar, agentlar, audit jurnali, muvofiqlik - o‘qiydi va hech narsani o‘zgartirmaydi; audit jurnalini tekshirishi va muvofiqlik hisobotini yaratishi mumkin |
| **compliance** | Muvofiqlik mas’uli (DPO, Chief AI Officer): auditor kabi o‘qiydi va muvofiqlik talablarini tasdiqlaydi |

Rollarni admin **Settings → Users** sahifasida beradi. Agar tashkilot ikki
bosqichli kirishni "tasdiqlovchilar uchun" talab qilsa, bu auditor va
muvofiqlik mas’uliga ham tegishli.

### Passkey va bitta seans (admin va tasdiqlovchilar)

Administrator va tasdiqlovchilar o‘z amallarini **passkey** bilan
tasdiqlaydi: bu telefon yoki kompyuterda saqlanadigan va PIN-kod yoki
barmoq izi bilan ochiladigan kalit. Uni **My profile → Passkeys** bo‘limida
qo‘shing (parol qayta so‘raladi; ikkinchi passkeydan boshlab mavjudi uni
tasdiqlaydi). Telefon yo‘qolsa kira olmay qolmaslik uchun turli
qurilmalarda ikkita qo‘shing.

- Har kirishdan keyin brauzer passkeyni bir marta so‘raydi; ungacha banner
  kirish tasdiqlanmaganini ko‘rsatadi.
- Bir vaqtda **faqat bitta seans** bo‘ladi. Seans ochiq turganda siz (yoki
  parolingizni bilgan kishi) boshqa joydan kirsangiz, yangi kirish kutib
  turadi, ochiq seansda esa vaqt, manzil va brauzer ko‘rsatilgan qizil
  banner chiqadi: **Kiritish** (passkey bilan) yoki **Rad etish**. Hodisa
  (incident) ochiladi va `session_conflict` bildirishnomasi yuboriladi.
- Agar ochiq seans endi qo‘lingizda bo‘lmagan qurilmada bo‘lsa, kutayotgan
  kirish **boshqa seansni yakunlashi** mumkin - faqat passkey bilan.
- Chiqish yoki parolni o‘zgartirish seansni va uning kalitini yakunlaydi.

---

## 2. Yo‘l topish: oddiy rejim va to‘liq konsol

Konsol **oddiy rejimda** ochiladi: eng keraklisi to‘rtta yorliqda.
Kirgandan so‘ng hamma **AI agents** (AI agentlar) sahifasiga tushadi.

- **AI agents** — tashkilot agentlari; administratorlar yangisini
  **Connect an agent** (Agentni ulash) orqali ulaydi (8.4.2-bo‘lim).
- **Rules** — siyosatlar ierarxiyasi (darajalar, qoidalar paketlari,
  imzolangan siyosat) va agentlar AI modellar, MCP va HTTP vositalar,
  boshqa agentlar va tashqi API'larga murojaat qiladigan **Gateways**
  (shlyuzlar).
- **Audit log** — odamlar va agentlarning har bir harakati, isbotlari va
  yuklab olish bilan.
- **Shadow AI** — xodimlar ruxsatsiz ishlatadigan AI, administratorlar
  uchun esa **What works** (Nima ishlayapti): brauzer kengaytmasi va
  endpoint agent xabar beryaptimi, hamda DNS va proksi jurnallarini import
  qilish.
- **Qidiruv** (yoki **Ctrl K**) istalgan sahifani, jumladan oddiy rejim
  ko‘rsatmaydiganlarini ham nomi bo‘yicha ochadi.
- **Himoya** belgisi (administratorlar): himoya qamrovi bo‘yicha
  **Protected** (himoyalangan), **Needs attention** (e’tibor talab qiladi)
  yoki **Setup unfinished** (sozlash tugallanmagan); u Sozlamalarni ochadi.
- **Stop all** (administratorlar) Kill switch sahifasini ochadi. Biror
  to‘xtatish amal qilayotgan paytda panel ostidagi qizil qator buni har
  bir sahifada ko‘rsatadi.
- **Qo‘ng‘iroqcha** (administratorlar, tasdiqlovchilar, auditorlar,
  muvofiqlik xodimlari): kutayotgan tasdiqlashlar va ochiq hodisalar soni;
  u Inbox'ni ochadi.
- **Sozlamalar (⚙)** — siz, odamlar va bildirishnomalar; administratorlar
  uchun tepasida sozlash ro‘yxati va himoya qamrovi.
- **Yordam (?)** — har bir rol uchun qo‘llanmalar, har bir funksiya
  haqida maqola va ko‘p beriladigan savollar, ingliz va o‘zbek tillarida.
- **Hisob menyusi** — profil, til, yorug‘ yoki qorong‘i mavzu, chiqish.

**To‘liq konsol** barcha sahifalarni ko‘rsatadi. Uni **Settings → Open the
full console** (To‘liq konsolni ochish) orqali oching; **Back to simple
mode** (Oddiy rejimga qaytish) orqaga qaytaradi. Brauzer tanlovni eslab
qoladi, ikkala rejim bir xil ma’lumotlar va qoidalarni ko‘rsatadi. To‘liq
konsolda administratorlar, tasdiqlovchilar, auditorlar va muvofiqlik
xodimlari **Inbox** (Kiruvchi) sahifasiga, qolganlar esa **AI** ro‘yxatiga
tushadi, panel esa to‘rt qismdan iborat:

- **Inbox** — inson qarorini kutayotgan narsalar: tasdiqlashlar (qaror
  to‘g‘ridan-to‘g‘ri ro‘yxatda), ochiq hodisalar va hali hech kim ko‘rib
  chiqmagan, foydalanilayotgan AI; o‘ngda — so‘nggi yetti kun bir qarashda.
  Yorliqlar: Inbox, Approvals, Incidents. Yorliqdagi raqam — kutayotgan
  tasdiqlashlar soni.
- **AI** — barcha AI tizimlari: AI inventory, agentlar, AI provayderlar,
  shadow AI topilmalari, topilgan agentlar, agentlar kuzatuvi; **More**
  ostida: ulanishlar, qurilmalar, jonli xarita, vakolat zanjirlari,
  foydalanish holatlari, jamoalar va tarmoq kashfiyoti.
- **Rules** — siyosatlar ierarxiyasi, agent siyosatlari, vositalar
  reyestri, circuit breaker va xulq-atvor monitori.
- **Evidence** — audit jurnali, muvofiqlik va har bir to‘xtatish tarixi
  bilan Kill switch.
- **Sozlamalar (⚙)** barcha sozlamalarni guruhlarda ko‘rsatadi (siz,
  odamlar, shlyuzlar va agent identifikatori, kalitlar va ma’lumotlar,
  tizim).

Quyidagi sahifalar to‘liq konsoldagi nomlari bilan atalgan; ularning har
biri ikkala rejimda ham qidiruv yoki havola orqali ochiladi.

Rol ko‘rmaydigan sahifa rad etilgan ma’lumotlarni ko‘rsatish o‘rniga
"Bu sahifaga kirish huquqingiz yo‘q" deb javob beradi.

Agentlar kuzatuvi agentlar nima qilayotganini faqat metama’lumot sifatida
ko‘rsatadi. Admin bitta hodisaning mazmunini (agent nima yuborgani va nima
olgani) sabab ko‘rsatib ochishi mumkin, bu audit jurnaliga yoziladi; bu
mazmun qancha saqlanishi Settings → Data retention'da belgilanadi.

---

## 3. Ulanishlar (AI provayderlar)

Agentlar AI provayderni shlyuz orqali chaqira olishidan oldin ulanish qo‘shing.

1. **AI → More → Connections**.
2. **Connect** → turini tanlang (openai, anthropic, groq, azure_openai
   yoki custom), nom bering va API kalitni joylashtiring.
3. Kalit **brauzeringizda** egress proksilarning o‘z kalitlariga
   **muhrlanadi** (Gateways → External APIs → Proxies har bir proksi kalitining
   barmoq izini ko‘rsatadi; uni proksi o‘z xostida chiqargani bilan
   solishtiring). Provenza faqat o‘zi ocha olmaydigan narsani saqlaydi,
   kalitdan esa proksilar foydalanadi — shuning uchun kalitli ulanish egress
   proksi orqali chaqiriladi. Kalit talab qilmaydigan o‘z serveringizdagi
   model kalitsiz ishlaydi. Egress marshrutlari, MCP serverlari, A2A
   hamkorlari va HTTP vositalarining hisob ma’lumotlari ham xuddi shunday.
   Muhrlash sizning imzoingizni (ushbu sessiya kaliti) so‘raydi: enforce
   rejimidagi proksi faqat imzolangan siyosat administratori muhrlagan
   narsani ochadi. Server avval saqlagan kalitdan o‘zi muhrlagan hisob
   ma’lumoti uchun *Vouch for it* tugmasi chiqadi.
4. Keyin agentlar o‘z kaliti bilan egress proksi orqali chaqiradi:
   OpenAI base URL sifatida `http://<proxy>/_llm/v1`, MCP uchun `/_mcp`,
   A2A uchun `/_a2a/<peer>`, HTTP vositalari uchun esa SDK’ning
   `egress_proxy` sozlamasi (`PROVENZA_EGRESS_PROXY`). Hisob ma’lumotini
   saqlaydigan MCP serverlari va A2A hamkorlarini proksilar sinxronlaydi;
   ularning vositalari va kartalarini Provenza’da odatdagidek tasdiqlang.

Provayder xavfini kuzatish uchun SLA va xavf balini ham belgilashingiz
mumkin.

---

## 4. Siyosatlar ierarxiyasi

Policies → **Policy hierarchy**: bitta siyosat uch darajada - tashkilot,
jamoa (va uning kichik jamoalari), agent - forma yoki YAML sifatida
tahrirlanadi. Pastki daraja faqat qattiqlashtira oladi: eng kichik limit
g'olib, har bir darajaning ruxsat ro'yxati ruxsat berishi kerak, barcha
taqiq / tasdiq ro'yxatlari amal qiladi. LLM shlyuzga (limitlar, modellar,
provayderlar) va agent amallariga (vositalar, delegatsiya chuqurligi)
qo'llaniladi. Tahrirlash paytida *Effective policy* har bir qiymatni u
kelgan daraja bilan ko'rsatadi va yuqoridagi daraja qattiqroq bo'lgani
uchun ta'siri yo'q narsalarni sanab beradi. Har bir saqlash audit
jurnalida. Batafsil: docs/policies.md.

Policies → **Agent policies** agent amallari uchun vizual tuzilgan
qoidalarni saqlaydi (vositani taqiqlash, faqat ayrim vositalarga ruxsat,
tasdiq talab qilish, limitlar).

**Imzolangan siyosat** (Policy hierarchy sahifasining yuqorisi).
Administratorlar ruxsat yoki rad etishni hal qiladigan hamma narsani -
agentlar huquqlari, siyosatlar, Tool Registry, shlyuzlar va ularning
yo'nalishlari - hamda kalitlarni *relizga* muzlatib, passkey bilan
imzolaydi (**Prepare the first release**, keyin **Sign with passkey**).
Reliz kuchga kirgach:

- qattiqlashtiruvchi o'zgarish (agentni to'xtatish, vositani olib tashlash,
  taqiq qoidasi) darhol kuchga kiradi;
- yumshatuvchi o'zgarish (yangi agent yoki vosita, yangi yo'nalish yoki MCP
  server, yuqoriroq limit) kvorum keyingi relizni imzolaguncha kutadi; panel
  va banner hali imzolanmaganlarni ko'rsatadi;
- yangi agent yoki agentning yangi kaliti faqat imzolangandan keyin ishlaydi.

Kvorumni (nechta administrator imzolashi kerak; 2 va undan ko'p tavsiya
etiladi), reliz amal qilish muddatini va oflayn vaqtni *Quorum, validity,
offline time, mode* bo'limida belgilang: ular keyingi relizdan qo'llaniladi. Oflayn
vaqt - egress proksi (enforce rejimida) va pin qilingan sensorlar ushbu
serversiz qancha ishlashi: undan keyin ular to'xtaydi - *lokal kill switch*.
To'xtagan proksi Gateways → External APIs → Proxies ostida shu orada nima
o'zgargani bilan ko'rinadi; u uzilishdan oldin ushlab turgan reliz
administratorlari uni passkey bilan yechadi va hech bir imzolangan reliz
tushuntirmaydigan har bir o'zgarishni qabul qiladi.
Muddati tugashidan oldin relizni yangilang - aks holda yangisi
imzolanmaguncha hech bir agent amaliga ruxsat berilmaydi.
`tools/provenza_audit.py release` relizni oflayn tekshiradi.

Shu sozlamalardagi *Mode*: **Enforce** - agentning o'z imzosi va imzolangan
siyosatsiz hech bir amal bajarilmaydi. Shunda Provenzaning o'z shlyuzlari
hech narsani bajarmaydi, agentning o'zi qilgan tekshiruvi esa faqat kuzatadi:
har bir amal agent imzolagan holda enforce rejimidagi egress proksi orqali
o'tadi - SDKlar imzolaydi; imzolay olmaydigan mijoz (oddiy OpenAI yoki MCP
mijozi) uchun uning yonida proksining agent rejimini ishga tushiring:
agent foydalanuvchisi nomidan, uning `provenza-agent.json` fayli bilan
`provenza-proxy connect gemini-cli` (yoki `claude-code`, `cursor`, `openai`)
uni ishga tushiradi va mijozga Provenzaning MCP manzilini beradi
(`proxy/README.md` ga qarang). Yoqish
darhol kuchga kiradi; o'chirish uchun imzolangan reliz kerak. Yoqishdan
oldin barcha agentlarni proksi ortiga o'tkazing.

---

## 5. Foydalanish holatlari (Use Cases)

Foydalanish holati maqsad, uning xavf darajasi va egasini qayd etadi.

1. **AI → More → Use Cases** → **New use case**.
2. Nom, xavf darajasi va (ixtiyoriy) egasini belgilang.

### 5.1 Ta'sirni baholash

AI tizimi sahifasida (AI inventory → tizim) **EU AI Act bo'yicha bizning
rolimiz**ni belgilang - provider, deployer, importer, distributor - va
**Ta'sirni baholash**ni oching. Bitta so'rovnoma ISO/IEC 42005 ta'sirni
baholashi, GDPR DPIA (tizim shaxsiy ma'lumotlarni qayta ishlasa, uning
shaxsiy ma'lumotlar qismi paydo bo'ladi) va EU AI Act FRIA vazifasini
bajaradi. Ishlash davomida qoralama sifatida saqlang; **Tasdiqlash** o'sha
versiyani muzlatadi (admin va muvofiqlik mas'uli), keyingi o'zgarish yangi
versiyani boshlaydi, shuning uchun avvalgi qarorlar saqlanib qoladi.
Muvofiqlik sahifasi tasdiqlangan versiyani EU AI Act 27-modda, GDPR 35-modda
va ISO 42001 A.5 uchun o'qiydi va qayta ko'rib chiqish sanasi o'tganda yana
belgilaydi.

O'sha sahifadagi **Sinov va kafolat** tizim o'tgan sinovlarni - baholash,
bias testi, red teaming, barqarorlik sinovi - sana, kim o'tkazgani, natija va
hisobot havolasi bilan qayd etadi (admin, tasdiqlovchi va muvofiqlik
mas'uli; yozuvlarni keyin o'zgartirib bo'lmaydi). Sinov bir yil amal qiladi:
EU AI Act 15-modda baholash hamda red teaming yoki barqarorlik sinovini,
10-modda bias testini, ISO 42001 A.6.2.4 va NIST MEASURE 1 esa minimaldan
yuqori xavfli har bir tizim uchun sinovni talab qiladi.

---

## 6. Tasdiqlash

Siyosat inson tasdig'ini talab qilgan agent amali **Inbox →
Approvals**da kutadi. Admin va tasdiqlovchilar uni argumentlari bo'yicha
baholab, sabab bilan **Approve** yoki **Reject** qiladi. Tasdiq seans
kalitingiz bilan imzolanadi, uni esa kirishda passkeyingiz tasdiqlagan:
avval **My profile**da passkey qo'shing va kirishni tasdiqlang (yuqoridagi
banner), shundan keyin tasdiqlang. Bajarilgan amal kvitansiyasida imzolangan
tasdiq bo'ladi va `tools/provenza_audit.py receipt --approver-passkey` uni
oflayn tekshiradi (barmoq izlari My profile → Passkeys da). Tasdiqlashning
o'zi hech narsani ishga tushirmaydi: agent aynan shu chaqiruvni (o'sha
argumentlar, o'sha zanjir) takrorlaydi va u tasdiqdan keyin bir soat
ichida bir marta bajariladi - istalgan shlyuz yoki SDK orqali
(`wait_for_approval` qarorni kutadi). Barcha qarorlar auditga yoziladi.

Agent chaqiruv bog'liq bo'lgan holatni (hisob-faktura holati, balans)
yuborgan bo'lsa, karta uni argumentlar ostida ko'rsatadi va siz chaqiruvni
aynan shu holatda tasdiqlaysiz. Agent chaqiruvni takrorlaganda holat
boshqacha bo'lsa, tasdig'ingiz bekor bo'ladi va chaqiruv yana insonni
kutadi, holat tasdiqdan keyin o'zgargani qayd etiladi.

---

## 7. Hodisalar kuzatuvchisi (Incident Tracker)

1. **Inbox → Incidents**.
2. Hodisalar qo‘lda yoki avtomatik yaratilishi mumkin (masalan,
   bloklangan AI domeni aniqlanganda — Shadow AI Monitorga qarang).
3. Hodisani **Open → Investigating → Resolved** bosqichlaridan o‘tkazing
   va asosiy sababni yozing. Hammasi auditga yoziladi.

---

## 8. Shadow AI Monitor

Shadow AI Monitor tashkilotingizdagi ruxsatsiz AI foydalanishini
aniqlaydi. Ma’lumot uch manbadan keladi — **endpoint agenti**,
**brauzer kengaytmasi** va **tarmoq kashfiyoti** — va ularning barchasi
yagona **Sightings** ro‘yxatini to‘ldiradi.

### 8.1 Telemetriya manbalari (mashina kalitlari)

Kollektorlar foydalanuvchi hisobi bilan emas, mashina kaliti bilan
autentifikatsiya qiladi.

1. **Settings (⚙) → Ingestion Sources** (faqat admin).
2. **New source** → turini tanlang (Gateway, Endpoint agent, Browser
   extension) va nom bering.
3. **Telemetriya kaliti faqat bir marta ko‘rsatiladi** — uni hozir
   nusxalab oling. U hesh ko‘rinishida saqlanadi va keyin qayta olib
   bo‘lmaydi. Yo‘qotsangiz, manbani bekor qilib, yangisini yarating.

### 8.2 AI domenlar katalogi

Katalog aniqlangan domen qanday qayta ishlanishini belgilaydi.

1. **Settings (⚙) → AI Domain Catalog** (faqat admin).
2. Domen qo‘shing va siyosatini belgilang: **Allowed** (faqat qayd
   etiladi), **Blocked** (avtomatik hodisa yaratadi) yoki **Unknown**
   (ko‘rib chiqish uchun signal yaratadi). Katalogda yo‘q har qanday
   narsa Unknown deb hisoblanadi.
3. Mashhur domen (masalan, `chat.openai.com`) yozganingizda, forma vosita
   nomi va kategoriyasini avtomatik to‘ldirishni taklif qiladi.

### 8.3 Sightings (aniqlangan holatlar)

**AI → Shadow AI Sightings**. Har bir yozuv vositani, manbani
(brauzer kengaytmasi, endpoint agenti, lokal jarayon/tarmoq/model fayli,
DNS yoki proksi jurnali yoki qo‘lda), ma’lum bo‘lsa xodim haqidagi malumotni, holatni va
takroriy aniqlashlar uchun "seen N times" hisoblagichini ko‘rsatadi. Har
biri uchun siz:

- uni ko‘rib chiqish uchun **Take on** qilishingiz,
- **Register** orqali sanksiyalangan provayderga aylantirishingiz (haqiqiy
  ulanishga aylanadi),
- **Dismiss** qilishingiz mumkin.

Shuningdek, **Report a sighting** orqali qo‘lda ham qo‘shishingiz mumkin.

### 8.3.1 DNS va proksi jurnallarini import qilish

Administratorlar Provenza'ga DNS serverlari va veb-proksi allaqachon
yuritadigan jurnallarni berishi mumkin: **Shadow AI → Jurnallarni import
qilish**, faylni tanlang (Squid, BIND, dnsmasq / Pi-hole, Unbound, Windows
DNS debug log, Zeek, JSON qatorlari, key=value yoki Cisco Umbrella,
Zscaler, Netskope, Palo Alto'dan CSV eksport; gzip ham bo‘ladi), **Import
qilish**. Faqat AI xizmatiga yetgan qatorlar saqlanadi va har bir xizmat,
kishi va kompyuter uchun bitta tashrifga yig‘iladi; xizmatlar *DNS jurnali*
yoki *Proksi jurnali* manbasi bilan topilmalar sifatida paydo bo‘ladi, kim
kirganini biladigan proksi esa kimligini ham aytadi. Har bir jurnalni bir
marta import qiling. Doimiy oqim uchun jurnal yo‘naltiruvchisi yangi
qatorlarni *Gateway* kaliti bilan yuborishi mumkin —
[Shadow AI kollektorlari](docs/shadow-ai.md#dns-and-proxy-logs) ga qarang.

### 8.4 Endpoint agentini joylashtirish

Agent — bu kuzatmoqchi bo‘lgan mashinada xizmat sifatida ishlaydigan
kichik native dastur: xodimning Windows kompyuteri yoki Mac’i, yoki Linux
server. U lokal AI vositalarini (ishlayotgan jarayonlar, tinglayotgan
portlar, model fayllari) va AI agentlarni aniqlaydi va yoqilgan bo‘lsa,
tarmoq xizmatlarini kashf qiladi. Tarmoq yoki Provenza ishlamay qolsa,
topilmalarni diskda saqlaydi va keyinroq yuboradi.

Provenza serverining o‘zida hech narsa qilish shart emas: o‘rnatuvchi
agentni u yerda kaliti bilan ishga tushiradi (`provenza edge setup`,
[Self-hosting](docs/self-hosting.md) ga qarang) va uning qurilmasi darhol
ro‘yxatda paydo bo‘ladi. Boshqa har qanday mashinada:

1. *Endpoint agent* turidagi **Ingestion Source** yarating va kalitni
   nusxalang. Bitta manba butun park uchun yetarli.
2. O‘sha sahifa Windows, macOS va Linux uchun o‘rnatish buyrug‘ini
   ko‘rsatadi. Uni administrator sifatida ishga tushiring (Windows’da
   PowerShell *Run as administrator*, macOS va Linux’da `sudo`) va
   so‘raganda kalitni joylang. Buyruq agentni Provenzangizdan yuklab
   oladi, `SHA256SUMS` bilan tekshiradi va xizmat sifatida o‘rnatadi.
   Intune, Group Policy, Jamf va Ansible uchun, shuningdek agent har bir
   tizimda nimani ko‘rishi haqida
   [Shadow AI kollektorlari](docs/shadow-ai.md#endpoint-agent) ga qarang.
3. Yangi topilmalar bir daqiqa ichida paydo bo‘ladi: lokal AI vositalari
   **Shadow AI → Shadow AI Sightings**da, AI agentlar **Discovery →
   Agents Found**da, mashinaning o‘zi esa **Discovery → Devices**da.

### 8.4.1 Topilgan agentlar va qurilmalar

Endpoint agent (v1.2.0 yoki yangiroq) mashinada ishlayotgan AI
agentlarni taniydi — kod agentlari (Claude Code, Cursor, GitHub Copilot,
Codex CLI, Gemini CLI, Aider, …), agent freymvorklari (CrewAI,
LangGraph, AutoGen Studio, Letta) va agent platformalari (n8n, Flowise,
Langflow). U faqat qaysi mahsulot topilganini va qanday tanilganini
yuboradi; API kalitlari bo‘lishi mumkin bo‘lgan jarayon buyruq qatori
mashinadan hech qachon chiqmaydi.

- **Discovery → Agents Found** har bir agentni qurilma bo‘yicha
  ko‘rsatadi, ko‘rib chiqilishi kerak bo‘lganlar birinchi. **Register**
  agentni ro‘yxatdan o‘tkazish formasini nom va tur bilan to‘ldirib
  ochadi; ro‘yxatdan o‘tgach topilma boshqariladigan agentga bog‘lanadi
  va uning siyosatlari ostiga o‘tadi. **Ignore** topilmani yashiradi
  (keyin qaytarish mumkin).
- **Discovery → Devices** hisobot beradigan barcha kompyuter va
  brauzerlarni ko‘rsatadi: foydalanuvchi, OT, kollektor versiyasi,
  oxirgi faollik va unda topilgan agentlar. Bir kun jim bo‘lgan qurilma
  *quiet* deb belgilanadi.

Tanilgan mahsulot bo‘lmagan agentlar — kompaniyaning o‘z botlari va
skriptlari — xatti-harakati bo‘yicha topiladi (endpoint agent v1.3.0 yoki
yangiroq) va ishlayotgan skript yoki dastur nomi bilan **Tanilmagan
agent** sifatida ko‘rsatiladi:

- jarayon LLM API bilan ulangan (OpenAI, Anthropic, Google Gemini,
  Mistral, Groq, DeepSeek, OpenRouter, AWS Bedrock, …);
- yoki unda LLM SDK yuklangan (OpenAI / Anthropic Python SDK, tiktoken,
  Hugging Face tokenizers).

Muhitdagi LLM API kalit o‘zgaruvchilari (`OPENAI_API_KEY`, …) ishonchni
oshiradi; faqat ularning nomlari yuboriladi, qiymatlari hech qachon.
Faqat API ulanishi asosidagi topilma *o‘rtacha ishonchli*: ba’zi
provayderlar CDN manzillarini boshqa saytlar bilan bo‘lishadi. Mashinadagi
barcha foydalanuvchilar jarayonlarini ko‘rish uchun endpoint agentni root
sifatida ishga tushiring; oddiy foydalanuvchi sifatida u faqat o‘sha
foydalanuvchi jarayonlarini ko‘radi. Xuddi shu mashinadagi LLMga ataylab
murojaat qiladigan xizmatlar (masalan, Provenzaning o‘z backendi) ham bu
yerda paydo bo‘ladi — ularni bir marta e’tiborsiz qoldiring.

Ikkala sahifa adminlar va tasdiqlovchilarga ko‘rinadi; topilmalarni
faqat adminlar ro‘yxatdan o‘tkazadi yoki e’tiborsiz qoldiradi.

### 8.4.2 Agentni ro'yxatga olish

**AI agents → Connect an agent** (Agentni ulash) — ikki bosqichli qisqa
yo'l: agent foydalana oladigan vositalarni belgilang (shlyuzlarning
tasdiqlangan vositalari taklif qilinadi, tasdiqlashni kutayotganlari nomi
bilan ko'rsatiladi), so'ng **Next: connect** tokenni beradi va quyidagi
buyruqlarni ko'rsatadi. **Start over** hali hech kim ishlatmagan tokenni
bekor qiladi.

Ko'proq narsa kerak bo'lsa — imkoniyatlar, modellar, delegatsiya
chuqurligi, jamoa yoki rol, yoki SDK agentining o'z kodidagi vositalar
([agent freymvorklari](docs/integrations.md)) — to'liq shakldan
foydalaning: **More options → the full registration form**, yoki to'liq
konsolda Agents → **Register agent**. Agent nima qila olishini kiriting va
**Issue enrollment token** tugmasini bosing.

Eng oson yo'l — **AI mijozini ulash** (Gemini CLI, Claude Code, Cursor
yoki istalgan OpenAI-mos mijoz): mijozni tanlang va ko'rsatilgan bitta
buyruqni nusxalang. Uni mijoz ishlaydigan mashinada, u ishlaydigan
foydalanuvchi nomidan ishga tushiring (Linux, amd64 yoki arm64). U
Provenzangizdan `provenza-proxy` ni yuklab oladi va tekshiradi, agent
kalitlarini o'sha yerda yaratadi, agentni ro'yxatga oladi va mijozni
proksining agent rejimi orqali ulaydi: har bir chaqiruv agent nomidan
imzolanadi, tekshiriladi va qayd etiladi. Tugagach sahifada *Connected*
ko'rinadi. Xuddi shu panel agent sahifasidagi **Issue re-key token**
uchun ham chiqadi.

Boshqa usullar: tokenni agentni ishga tushiradigan odamga bering; u o'sha
kompyuterda ko'rsatilgan buyruqni ishga tushiradi, masalan

    python tools/provenza_sign.py enroll --server https://provenza.example.com --token pvz_enr_...

Yoki **Enroll in this browser** tugmasini bosing: kalitlar sahifada
yaratiladi va `provenza-agent.json` sifatida yuklab olinadi (serverga
yuborilmaydi); faylni agent kompyuteriga ko'chiring. Buyruq uchun Python va
`pip install cryptography` kerak; sahifa bu haqda ogohlantiradi.

Agent kalitlari o'sha yerda yaratiladi va u yerdan chiqmaydi; agent
chaqiruvni imzolab ularga egaligini isbotlaydi va shundan keyingina
reyestrda paydo bo'ladi - aynan siz belgilagan huquqlar bilan. Token bir
marta ishlaydi va muddati tugaydi (1 soatdan 7 kungacha). Ochiq va
ishlatilgan tokenlar Agent Identity sahifasida.

Kalitlar `python tools/provenza_sign.py rotate` bilan almashtiriladi (eski
kalit rozilik beradi, yangisi o'zini isbotlaydi). Kalit yo'qolsa, uni agent
sahifasida bekor qiling va **Issue re-key token** tugmasini bosing.

### 8.4.3 Jamoalar va rol shablonlari

Agents → **Teams & Roles**. Jamoalar daraxt hosil qiladi (tashkilot →
jamoa → kichik jamoa → agent); agent jamoaga uning id si orqali tegishli,
shuning uchun jamoa nomini o'zgartirsangiz, u hamma joyda o'zgaradi.

**Rol shabloni** - huquqlarning nomlangan to'plami: imkoniyatlar,
vositalar, modellar, delegatsiya chuqurligi hamda gibrid kalit (keyinroq
attestatsiya ham) talab qilinadimi. Rolga ega agent aynan rol huquqlariga
ega - ularni agentda tahrirlab bo'lmaydi - rolni tahrirlash esa unga ega
barcha agentlarni yangilaydi (sahifa nechtaligini ko'rsatadi). Butun
tashkilot roli har qanday agentga, jamoa roli faqat o'sha jamoa agentlariga
beriladi.

Jamoa va rolni **Register agent** sahifasida tanlang (huquq maydonlari rol
huquqlari bilan almashtiriladi) yoki agent sahifasida o'zgartiring
(**Jamoa va rol → O'zgartirish**). Agent roldan chiqarilsa, joriy
huquqlari saqlanadi va endi agent bo'yicha tahrirlanadi. Hali
ishlatilayotgan jamoa yoki rol (agentlar, kichik jamoalar, ochiq tokenlar)
o'chirilmaydi. Yangilashda mavjud `owner_team` nomlari jamoalarga
aylanadi.

### 8.4.4 Ish yuklamasi attestatsiyasi

Agents → **Attestation**. Siyosat agentlar qayerda ishlayotganini
isbotlashi kerakligini belgilaydi: Kubernetes klasteringiz (emitenti va imzo
kalitlari - `kubectl get --raw /openid/v1/jwks`), token audience'i (xuddi
shu qiymat pod spetsifikatsiyasiga yoziladi), ruxsat etilgan namespace /
service account'lar va isbot qancha amal qilishi. Teams & Roles'da rolda
**Require attestation**ni belgilang va siyosatni tanlang: uning agentlari
attestatsiyadan o'tmaguncha harakat qila olmaydi. Siyosatdagi **Setup** pod
spetsifikatsiyasi qismini va agent ishga tushiradigan buyruqni ko'rsatadi
(`provenza_sign.py attest --every 10`); **Test a token** tokenni hech narsa
yozmasdan tekshiradi. Har bir urinish sahifada ko'rsatiladi va audit
jurnaliga yoziladi; agent sahifasi u attestatsiyadan o'tganmi va nega
o'tmaganini ko'rsatadi. Batafsil: docs/attestation.md.

**Iste'foga chiqarilgan** agent (agent sahifasi → Retire) yakuniy: u harakat
qila olmaydi, jamoa yoki rolda hisoblanmaydi va qayta yoqilmaydi.
To'xtatilgan (kill) agentni qayta yoqish mumkin - agar uni favqulodda
to'xtatish hali ushlab turmasa: unda o'sha to'xtatishni bekor qiling (8.4.5).

### 8.4.5 Favqulodda to'xtatish (Kill switch)

Overview → **Kill switch** AI'ni to'rt bosqichda to'xtatadi: bitta
**agent**, **jamoa** (quyi jamoalari bilan), **barcha agentlar** yoki **butun
AI trafigi** (barcha agentlar, shuningdek shlyuz orqali barcha
chaqiruvlar). Har bir to'xtatish sababni talab qiladi; tashkilot
miqyosidagi ikki daraja uchun `STOP` deb yozish ham kerak. To'xtatilgan
agentlar suspended holatiga o'tadi va (belgini olib tashlamasangiz) ularning
delegatsiya zanjirlari tugaydi. To'xtatish amalda ekan, u qamragan narsa
to'xtatilganicha qoladi: uning doirasida yaratilgan yoki unga o'tkazilgan
agentlar to'xtatilgan holda boshlanadi, u ushlab turgan agentni qo'lda qayta
yoqib bo'lmaydi.

**Lift** passkey bilan imzolanadi (passkey tasdiqlagan ushbu kirish kaliti
orqali), agentni karantindan chiqarish kabi; to'xtatish uchun imzo kerak
emas. U bitta to'xtatishni bekor qiladi va aynan u to'xtatgan narsani
qaytaradi: oldinroq boshqa sabab bilan to'xtatilgan agentlar to'xtatilganicha
qoladi, shu orada o'zgargan agentlarga (masalan, retired) tegilmaydi, boshqa
to'xtatish hali ushlab turgan agent o'shanga o'tadi. Tugatilgan delegatsiya
zanjirlari tiklanmaydi. Har bir to'xtatish va bekor qilish sahifadagi
tarixda, audit jurnalida va - kanalni `kill_switch` hodisasiga obuna
qilsangiz - bildirishnomalarda. Agent sahifasidagi **Kill** agent
darajasidagi to'xtatish bilan bir xil. Batafsil: docs/kill-switch.md.

### 8.5 Brauzer kengaytmasini joylashtirish

Kengaytma (Chrome va Edge) AI xizmatlariga tashriflar haqida xabar beradi va
**AI domenlar katalogida bloklangan deb belgilanganlarini yopadi**, o‘rniga
ruxsat etilganlarini taklif qiladi. U katalogni har soatda yangilaydi, shuning
uchun **Sozlamalar (⚙) → AI Domain Catalog**da qabul qilingan qaror bir soat
ichida barcha brauzerlarga yetib boradi. Shuningdek, AI vositasiga maxfiy
ma’lumot joylashdan oldin ogohlantiradi; bu ogohlantirish brauzerda qoladi.

1. Sinov uchun: **Sozlamalar (⚙) → Ingestion Sources** sahifasida
   **Download extension** tugmasini bosing (unda ushbu server manzili va yangi
   kalit bor), arxivdan chiqaring, `chrome://extensions` oching,
   **Developer mode**ni yoqing, **Load unpacked** bosing va papkani tanlang.
2. Butun tashkilot uchun: uni Chrome yoki Edge siyosati orqali majburiy
   o‘rnating va server manzili hamda kalitni boshqariladigan sozlama sifatida
   bering — shunda xodimlar uni o‘chira ham, qayta sozlay ham olmaydi.
   Windows, macOS, Linux va Google Admin konsoli uchun qadamlar
   [docs/shadow-ai.md](docs/shadow-ai.md#installing-it-for-the-whole-organization) da.
3. Har bir AI xizmatidan **kim** foydalanayotganini ko‘rish uchun har bir
   brauzerga foydalanuvchisining emailini foydalanuvchi darajasidagi siyosat
   orqali bering (`userEmail`, qarang:
   [docs/shadow-ai.md](docs/shadow-ai.md#who-uses-the-browser-useremail)).
   Shunda topilma unga necha kishi kirganini ko‘rsatadi; tasdiqlovchilar,
   auditorlar va muvofiqlik xodimlari raqamni bosib kim, necha marta va
   oxirgi marta qachon kirganini ko‘radi.

---

## 9. Tarmoq kashfiyoti (aniq ulanish)

**AI → More → Network Discovery** (faqat admin).

Endpoint agenti kashfiyot yoqilgan holda ishlaganda, u tarmoq
xizmatlarini **passiv** ravishda topadi (DNS, shlyuz, Active Directory
va — tegishli ruxsatlar bilan — ARP orqali hostlar hamda DHCP
serverlar). Ular bu yerda faqat o‘qish uchun kuzatuvlar sifatida paydo
bo‘ladi.

**Hech narsa avtomatik ulanmaydi.** Aniqlangan xizmatga ulanish uchun
(masalan, Active Directory’dan foydalanuvchilarni o‘qish) **Connect**
tugmasini bosing va aynan shu xizmat uchun faqat o‘qish huquqli hisob
ma’lumotlarini kiriting. Agar xizmat turi uchun hali konnektor bo‘lmasa,
platforma ulanganday ko‘rsatmaydi, balki buni aniq aytadi. Keraksiz
xizmatlarni **Ignore** qilishingiz ham mumkin.

---

## 10. Bildirishnomalar

**Settings (⚙) → Notifications**. **Email** yoki **webhook**
kanallarini qo‘shing va har birini o‘zingizga kerakli hodisalarga obuna
qiling (`incident_created`, `shadow_ai_reported`, `shadow_ai_blocked_domain`, `kill_switch`,
`egress_sensor_offline`, `alert` - server monitoringi ogohlantirishlari -
va boshqalar). Agar
serverda email (SMTP) sozlanmagan bo‘lsa, email kanallari jimgina
o‘tkazib yuboriladi; webhooklar doim ishlaydi.

---

## 11. Audit va hisobot

**Evidence → Audit Log**. Platforma orqali qilingan har bir
o‘zgarish — kim, nimani, qaysi obyektga, qachon qilgani — filtrlash va
ko‘rib chiqish mumkin bo‘lgan faqat qo‘shiladigan jurnalga yoziladi.

Jurnalni sezdirmasdan o‘zgartirib bo‘lmaydi (batafsil: `docs/audit-proofs.md`):

- **Yaxlitlik** paneli: zanjirdagi yozuvlar soni, oxirgi imzolangan nazorat
  nuqtasi va uning imzosi brauzeringizda tasdiqlanganmi. **Nazorat nuqtasini
  yuklab oling** va faylni Provenzadan tashqarida saqlang (auditorda,
  repozitoriyda) — keyingi jurnallar uni davom ettirishini isbotlash mumkin.
- Qatordagi **Tekshirish** shu yozuvni brauzeringizda tekshiradi: xeshi,
  imzolangan jurnaldagi o‘rni va imzo. **Isbotni yuklab olish** har kim
  oflayn tekshira oladigan fayl beradi:
  `python tools/provenza_audit.py verify proof.json --fingerprint <audit kaliti>`.
- Adminlar: **Hozir imzolash** nazorat nuqtasini darhol imzolaydi (aks holda
  har 5 daqiqada); **Butun jurnalni tekshirish** butun zanjirni qayta
  hisoblaydi va o‘zgartirilgan yoki o‘chirilgan yozuvlarni ko‘rsatadi.
- **Audit kaliti**: uni brauzeringizda bir marta mahkamlang; kalit almashgach
  sahifa eski kalit yangisiga topshirganini ko‘rsatadi. Kalitni almashtirish
  uchun admin uni taklif qiladi, yangi barmoq izi Provenzadan tashqarida
  e’lon qilinadi, yetarli adminlar e’lon qilingan barmoq izini kiritib
  tasdiqlaydi va e’lon muddatidan (standart 24 soat) keyin eski kalit
  topshiradi. Undan oldin istalgan admin bekor qila oladi.

**Audit Log → Evidence** agent amaliga *kim ruxsat berganini* ko‘rsatadi
(batafsil: `docs/proof-of-authority.md`):

- Amal kvitansiyasini oching va **Vakolat isbotini yuklab olish**ni bosing:
  bitta faylda administratorlar passkey bilan imzolagan siyosat relizi,
  undagi agent huquqlari va kaliti, topshiriq bosqichlari, agentning o‘z
  imzosi va tasdiqlovchining passkey’i bor.
  `python tools/provenza_audit.py authority authority-41.json` har bir
  bo‘g‘inni tekshiradi va qaysilari isbotlanmaganini aytadi (masalan,
  imzolangan siyosat relizi amalda bo‘lmagan).
- **Agentning to‘liqlik hisoboti**: bitta agentning davr ichidagi barcha
  amallari va ularning hammasi ekanligi isboti.
  `python tools/provenza_audit.py completeness <fayl>` uni tekshiradi.
- **Insondan vazifa.** Agent sahifasida **Insondan vazifa → Vazifa berish**:
  agent nima qilishi kerakligi, buning uchun qaysi vositalaridan
  foydalanishi mumkinligi va qancha muddatga. Uni seans kalitingiz bilan
  imzolaysiz (administratorlar va tasdiqlovchilar). Agent chaqiruvlarida
  vazifani ko‘rsatadi; undan tashqaridagi chaqiruv rad etiladi, vakolat
  isboti esa vazifa bergan insondan boshlanadi. **Agent identifikatsiyasi →
  Insondan vazifani talab qilish** vazifa ko‘rsatmagan chaqiruvlarni rad
  etadi.

---

## 12. Runtime: egress sensorlari

Gateways → **Runtime** (faqat admin). Egress sensori Linux xostida
ishlaydi va har bir ish yuklamasi (cgroup bo‘yicha tanlangan agent
jarayonlari) qayerga ulana olishini yadro darajasida belgilaydi.

1. **Register sensor** kalit va xost uchun bir qatorli o‘rnatish
   buyrug‘ini beradi; sensorning o‘zini server tarqatadi, shuning uchun
   xostga yig‘ish vositalari kerak emas.
2. **Ish yuklamalarini** belgilang: qaysi jarayonlar, ruxsat etilgan
   manzillar va rejim - **observe** (faqat yozish), **alert** yoki
   **enforce** (bloklash).
3. Sensor qatorida oxirgi heartbeat, ulangan hooklar va ogohlantirishlar
   ko‘rinadi; qatorni ochib, imzolangan buyruq bilan **Dump state**,
   **Restart** yoki **Detach** qilish mumkin - buyruqni seansingiz
   imzolaydi ([batafsil](docs/sensor-commands.md)).
   Xostning yuklash qatorida BPF LSM bo‘lmasa, **Prepare BPF LSM…** uni
   keyingi yuklanish uchun yoqadi (passkey bilan imzolanadi); sahifa
   tayyorligini aytganda xostni o‘zingiz qayta yuklang.
4. **Har bir agentning o‘z ish yuklamasi bor** (`agent-<id>`, observe
   rejimi). Agent sahifasida (**Network**) **Attach to a service or
   container…** xost sensori topgan xizmat va konteynerlarni ko‘rsatadi:
   agent qaysi biri sifatida ishlasa, o‘shani tanlang. Shundan so‘ng
   sahifada u qayerga ulanayotgani ko‘rinadi, **Allow the checked and
   enforce** esa shuni uning ruxsat ro‘yxatiga aylantiradi - qolganini
   yadro rad etadi ([batafsil](docs/egress-lockdown.md#the-agents-network)).

Har bir sensorga imzolangan siyosat pinini bering (`install.sh --policy-pin <SHA-256>`,
qiymat **Signed policy** ostida ko‘rsatiladi). Shunda sensor relizlarni
o‘zi tekshiradi: faqat administrator imzolagan buyruqlarni bajaradi
(tarixda 🔏), har bir ish yuklamasini uning imzolangan versiyasi
doirasida ushlaydi (server uni darhol qattiqlashtira oladi, yumshatish
keyingi relizni kutadi), `provenza-sensor --proxy run` bilan ishga
tushirilgan egress proksi xostida esa proksini faqat u imzolangan siyosat
sozlamalaridagi *egress proksi binar fayllari* ro‘yxatidagi binarni
*egress proksi konfiguratsiyalari* ro‘yxatidagi konfiguratsiya bilan
(`sha256sum proxy.json`) ishlatganda tashqariga chiqaradi. Ochilgan qatorda sensor tekshirgan reliz
va har bir proksining holati ko‘rinadi
([batafsil](sensor/README.md#the-signed-policy)).

Sozlamalar sensorlar siyosatni qanchalik tez-tez olishini (30-300 s) va
heartbeat yuborishini (30-120 s) belgilaydi. Ketma-ket uchta heartbeatni
o‘tkazib yuborgan sensor oflayn hisoblanadi, lekin 5 daqiqadan oldin
emas; bundan xabar topish uchun kanalni `egress_sensor_offline`ga obuna
qiling.

---

## 13. O‘rnatmani kuzatish

Settings → **Observability** server operatori - uni boshqaradigan
tashkilot administratorlari uchun. U "hammasi ishlayaptimi" degan
savolga javob beradi: API, ma’lumotlar bazasi va navbat, fon vazifalari,
egress sensorlari, audit dalillari va saqlash muddati - har biri joyida
bo‘lmasa nima qilish kerakligi bilan, so‘ng trendlar va eng band
endpointlar. Grafana va uning ortidagi ogohlantirish qoidalari
[monitoring](docs/monitoring.md) hujjatida tasvirlangan.

---

## 14. SIEM va OpenTelemetry eksporti

Settings → **SIEM & OpenTelemetry** (faqat admin) ikki qismdan iborat.

**OpenTelemetry** har bir PVP qarorini (siyosat tekshiruvlari, yozib
olingan harakatlar, LLM murojaatlari, delegatsiyalar va hodisalar) hamda
egress sensori agentlar xostlarida ko‘rgan va qilgan ishlarni
OpenTelemetry kollektoringizga log yozuvlari sifatida taxminan bir daqiqa
ichida yuboradi. Har bir yozib olingan harakat o‘z imzolangan dalilining
SHA-256 xeshini ko‘rsatadi, shuning uchun auditor trace’dan kvitansiyaga
o‘ta oladi. Kollektorning OTLP/HTTP manzilini va, agar u kalit talab
qilsa, bitta sarlavhani kiriting; biror narsa saqlanishidan oldin kollektor
sinov yozuvini oladi. Yozuvlarda faqat metama’lumotlar bo‘ladi:
argumentlar, promptlar va javoblar hech qachon yuborilmaydi. `traceparent`
yuboradigan agent qarorlarni o‘z trace’i ichida ko‘radi. Eksport yoqilgan
paytdan boshlanadi. Qarang: [OpenTelemetry eksporti](docs/opentelemetry.md).

**SIEM kalitlari** — SIEM yoki SOAR egress sensori hodisalarini
(qoidabuzarliklar va ruxsat etilgan ulanishlar) olishi uchun faqat o‘qish
kalitlari. Kalit bir marta ko‘rsatiladi; kerak bo‘lmay qolganda o‘sha yerda
bekor qiling. Sahifa yuboriladigan so‘rovni ko‘rsatadi; qarang:
[SIEM eksporti](docs/siem-export.md).

---

## 15. Maslahatlar

- **Domenlar katalogini dolzarb saqlang** — aynan u xom telemetriyani
  mazmunli "allowed / blocked / unknown" signallariga aylantiradi.
- **Har bir kollektor joylashtiruvi uchun bitta telemetriya manbasi** —
  shunda bitta agent yoki kengaytma tarqatuvini boshqalarga ta’sir
  qilmasdan bekor qila olasiz.
- **Sightings’ni muntazam ko‘rib chiqing** va ularni sanksiyalang
  (Register) yoki Dismiss qiling, shunda "Active" bo‘limi faqat hali
  e’tibor talab qiladiganlarni aks ettiradi.
- **Eng kam imtiyoz** — endpoint agentiga `CAP_NET_RAW`ni faqat ARP/DHCP
  kashfiyotini xohlasangiz bering; qolgan hammasi busiz ham ishlaydi.
