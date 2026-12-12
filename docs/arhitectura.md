# Arhitectura

```
                       ┌──────────────────────── server mdweb ────────────────────────┐
                       │                                                              │
 Clienți ── DNS :53 ───┼──► Technitium DNS ──► forwarder (DoH/DoT)                    │
    │                  │        ▲                                                      │
    │                  │        │ API                                                  │
    └── web :3128 ─────┼──► Squid ── ICAP ──► 1. mdweb-filter   (conținut)            │
       (sau transparent│      │              2. c-icap + ClamAV (antivirus)           │
        în mod gateway)│      │              3. AV comercial     (opțional)           │
                       │      ▼                                                       │
                       │   Internet          mdweb-admin ── configurează tot ──┘      │
                       │                       │                                      │
                       │                       └── citește logurile Squid/ICAP/DNS    │
                       └──────────────────────────────────────────────────────────────┘
```

## Fluxul unei cereri web

1. Clientul întreabă DNS-ul (Technitium). Dacă domeniul e blocat, primește o adresă care duce la pagina de blocare.
2. Cererea HTTP/HTTPS ajunge la Squid. În modul proxy, utilizatorul e autentificat prin Kerberos (AD). În modul gateway, e identificat după IP.
3. Pentru HTTPS, Squid decide prin *peek-and-splice*: site-urile sensibile trec neinspectate (`splice`), restul sunt decriptate (`bump`) cu CA-ul intern al firmei.
4. **REQMOD**: cererea trece prin `mdweb-filter`, care verifică URL-ul, categoria, grupul utilizatorului și ora.
5. **RESPMOD**: răspunsul trece, în ordine, prin `mdweb-filter` (analiza conținutului, tipul fișierului), apoi prin antivirus (ClamAV și, opțional, unul comercial). Ordinea e definită de `adaptation_service_chain` în Squid.
6. Dacă un serviciu blochează, utilizatorul vede pagina de blocare `mdweb`, cu motivul afișat.

## Componente

### Technitium DNS
- Folosește imaginea oficială `technitium/dns-server`.
- Este configurat de `mdweb-admin` prin API-ul HTTP: liste de blocare, domenii permise și blocate, reguli pe subrețele.
- Consola proprie (portul 5380) rămâne disponibilă pentru setări avansate și e expusă doar pe rețeaua de management.

### Squid
- Imagine construită în proiect (`services/squid`), cu suport OpenSSL pentru SSL-Bump.
- Autentificare: Kerberos (`negotiate_kerberos_auth`), cu LDAP ca rezervă; grupurile sunt citite din AD.
- Configurarea e generată de `mdweb-admin` din șabloane. Nu se editează manual.

### mdweb-filter (ICAP, Go)
- Server ICAP propriu (RFC 3507), pentru REQMOD și RESPMOD.
- Reguli: categorii de URL (liste publice, de ex. UT1 Toulouse), liste proprii, tipuri MIME și extensii, analiza HTML cu scor pe cuvinte și fraze, Safe Search forțat, reguli orare, politici pe grupuri AD.

### Antivirus
- `c-icap` + `SquidClamav` ca serviciu ICAP, cu `clamd` din imaginea oficială `clamav/clamav`.
- Orice antivirus comercial care oferă server ICAP poate fi adăugat în lanț din `mdweb-admin`.

### mdweb-admin
- Backend și API, plus interfață web.
- Autentificare a administratorilor prin AD/LDAP, cu roluri: admin, helpdesk, doar citire. Jurnal de audit.
- Generează configurările pentru Squid, `mdweb-filter`, c-icap și Technitium, apoi reîncarcă serviciile fără întreruperi.
- Centralizează logurile și oferă căutare și rapoarte pe utilizator, categorie și amenințare.

## Scalare

- **Până la ~200 de utilizatori:** totul pe un singur server.
- **~1000 de utilizatori:** Squid cu mai mulți workeri (SMP), mai multe instanțe `clamd`, iar `mdweb-filter` e stateless și se poate replica. Opțional, mai multe noduri Squid în spatele unui PAC cu failover, cu configurarea distribuită de `mdweb-admin`. Technitium are clustering nativ.
