# mdweb

**Gateway web open source**: filtrare de conținut, antivirus prin ICAP și filtrare DNS, administrate dintr-o singură interfață web.

> Stare: **etapa 1 (MVP), netestată încă pe server**. Proxy cu inspecție HTTPS, antivirus ClamAV, DNS filtrat și interfață de administrare minimă. Vezi [planul](docs/roadmap.md).

## Ce face

| Strat | Componentă | Rol |
|---|---|---|
| DNS | [Technitium DNS Server](https://technitium.com/dns/) | Blochează domenii de malware, phishing, reclame și categorii, înainte de orice conexiune |
| Proxy | [Squid](https://www.squid-cache.org/) | Proxy web cu inspecție HTTPS (SSL-Bump) și autentificare Active Directory |
| ICAP 1 | `mdweb-filter` (scris în acest proiect) | Filtrare de conținut: categorii URL, analiza paginilor, tipuri de fișiere, reguli pe grupuri și ore |
| ICAP 2 | c-icap + SquidClamav + ClamAV | Scanare antivirus a descărcărilor |
| ICAP 3 | orice antivirus comercial cu ICAP (opțional) | Kaspersky Scan Engine, ESET, OPSWAT MetaDefender, Sophos etc. |
| Administrare | `mdweb-admin` (scris în acest proiect) | Interfață web și API: politici, grupuri AD, liste, servicii ICAP, loguri și rapoarte |

Detalii în [docs/arhitectura.md](docs/arhitectura.md).

## Moduri de funcționare

- **Proxy explicit, cu o placă de rețea** (implicit): serverul e un calculator obișnuit în rețea, iar browserele folosesc proxy-ul prin GPO, PAC sau WPAD. Autentificarea Kerberos din AD funcționează nativ.
- **Gateway transparent, cu două plăci de rețea** (opțional, se activează ulterior): serverul stă între LAN și WAN, iar traficul DNS și web e redirecționat forțat. Utilizatorii se identifică după IP sau printr-o pagină de login AD.

Diferențele sunt explicate în [docs/moduri-retea.md](docs/moduri-retea.md).

## Dimensionare

Același cod, trei profiluri de resurse, alese cu `MDWEB_PROFILE` din `.env`:

| Profil | Utilizatori | Unde |
|---|---|---|
| `small` | până la ~10 | [config/profiles/small.env](config/profiles/small.env) |
| `medium` | ~50–200 | [config/profiles/medium.env](config/profiles/medium.env) |
| `large` | ~1000 | [config/profiles/large.env](config/profiles/large.env) |

## Pornire rapidă

```bash
git clone https://github.com/mendark123/mdweb.git
cd mdweb
cp .env.example .env      # completează setările (parole, rețele, IP-uri)
docker compose up -d --build
```

Apoi deschide `https://IP-server:8443`, descarcă certificatul CA și instalează-l pe clienți.

Ghid complet, cu teste: [docs/instalare-almalinux.md](docs/instalare-almalinux.md). Cerințe: Linux cu Docker Engine și Compose v2 (testat pentru AlmaLinux 10).

## Notă legală pentru utilizarea în firme

Inspecția HTTPS a traficului angajaților implică prelucrare de date personale (GDPR). Înainte de producție este nevoie de o politică internă scrisă și de informarea utilizatorilor. Site-urile de bancă, sănătate și alte categorii sensibile trebuie excluse din inspecție (`splice`). Această notă nu este un aviz juridic.

## Licență

[GPL-3.0](LICENSE).
