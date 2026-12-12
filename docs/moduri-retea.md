# Moduri de rețea

`mdweb` funcționează în două moduri, alese cu `MDWEB_MODE` din `.env`.

## 1. Proxy explicit (`MDWEB_MODE=proxy`), cu o placă de rețea: **implicit**

Serverul e doar încă un calculator în rețea. Router-ul sau firewall-ul existent rămâne gateway-ul, iar browserele folosesc proxy-ul.

**Configurarea clienților:**
- GPO (recomandat în AD): setare de proxy sau URL de PAC;
- WPAD prin DNS (`wpad.<domeniu>`, servit de mdweb) sau prin DHCP;
- manual, pentru stații care nu sunt în domeniu.

**Ca să nu poată fi ocolit**, pe firewall-ul firmei:
- permite ieșirea pe porturile 80/443 doar de la serverul mdweb;
- permite DNS spre exterior doar de la serverul mdweb;
- blochează DoH/DoT cunoscute.

| Avantaje | Dezavantaje |
|---|---|
| Nu atinge rutarea existentă | Se poate ocoli dacă firewall-ul nu e configurat |
| Autentificare Kerberos nativă, cu rapoarte pe utilizator | Aplicațiile care ignoră proxy-ul nu sunt filtrate |
| Dacă serverul cade, se revine ușor la acces direct | Necesită configurarea clienților (GPO/PAC) |

## 2. Gateway transparent (`MDWEB_MODE=gateway`), cu două plăci de rețea: **opțional**

Serverul stă între LAN și WAN și tot traficul trece prin el.

- `MDWEB_LAN_IF` (de ex. `eth1`): spre utilizatori. Serverul e gateway și DNS pentru LAN, opțional și DHCP prin Technitium.
- `MDWEB_WAN_IF` (de ex. `eth0`): spre router sau ISP, cu NAT.
- `nftables` redirecționează forțat portul 53 către Technitium și porturile 80/443 către Squid (`intercept` / `ssl-bump` transparent) și blochează DoH/DoT.

**Identificarea utilizatorilor:** Kerberos nu funcționează transparent, așa că regulile merg pe IP sau subrețea. Opțional, o pagină de login AD (captive portal) asociază temporar IP-ul cu utilizatorul.

| Avantaje | Dezavantaje |
|---|---|
| Nu poate fi ocolit | Punct critic: dacă serverul cade, LAN-ul rămâne fără Internet (soluție: HA) |
| Nu necesită configurare pe clienți (telefoane, IoT, oaspeți) | Identificarea pe utilizator e mai slabă (IP sau captive portal) |
| Filtrează și aplicațiile care nu știu de proxy | Unele aplicații cu certificate fixate (pinning) trebuie excluse |

## Trecerea de la un mod la altul

Modul se poate schimba ulterior, fără reinstalare: se modifică `MDWEB_MODE` (și interfețele, pentru `gateway`), apoi se repornește cu `docker compose --profile gateway up -d`. Containerul `gateway` aplică regulile `nftables` doar în modul `gateway`.
