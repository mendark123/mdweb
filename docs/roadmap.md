# Plan de dezvoltare

## Etapa 0: schelet ✅
- [x] Structura proiectului, licența GPL-3.0, documentația
- [x] `docker-compose.yml` cu toate serviciile declarate
- [x] Profiluri de dimensionare (`small`, `medium`, `large`)

## Etapa 1: MVP (scrisă, în testare pe server)
- [x] Imagine Squid cu SSL-Bump, generare CA internă, peek-and-splice, liste de excepții
- [x] Reîncărcare automată a Squid la schimbarea politicilor (fără acces la socket-ul Docker)
- [x] Imagine c-icap + SquidClamav, legată de `clamd`
- [x] Lanț ICAP configurabil: ClamAV + antivirus comercial opțional
- [x] Technitium cu liste de blocare implicite (malware, reclame) și sincronizare prin API
- [x] `mdweb-admin` minim: login local, domenii blocate, excepții HTTPS, loguri, descărcare CA
- [x] Pagină de blocare în proxy
- [ ] Test complet pe AlmaLinux 10
- [ ] Pagină de blocare și pentru DNS (azi DNS-ul răspunde cu 0.0.0.0/NXDOMAIN)
- [ ] Pagină de virus detectat în română

## Etapa 2: filtrul de conținut (`mdweb-filter`)
- [ ] Server ICAP în Go (REQMOD/RESPMOD, preview, 204)
- [ ] Categorii URL (UT1 Toulouse) și liste proprii
- [ ] Blocare pe tip MIME și extensie
- [ ] Politici pe grupuri și reguli orare

## Etapa 3: Active Directory
- [ ] Kerberos în Squid (keytab, `negotiate_kerberos_auth`), LDAP ca rezervă
- [ ] Grupuri AD în politici
- [ ] Login AD pentru administratori, cu roluri

## Etapa 4: analiza conținutului
- [ ] Analiza HTML cu scor pe cuvinte și fraze
- [ ] Safe Search forțat (Google, Bing, YouTube restricționat)

## Etapa 5: mod gateway (2 plăci de rețea)
- [ ] Container `gateway`: nftables, NAT, redirect DNS/HTTP/HTTPS, blocare DoH/DoT
- [ ] Squid în mod `intercept` și SSL-Bump transparent
- [ ] Captive portal cu login AD

## Etapa 6: producție
- [ ] Rapoarte și alertare
- [ ] Antivirus comercial în lanțul ICAP, configurabil din interfață
- [ ] Backup și restaurare a configurației
- [ ] Mai multe noduri (high availability), testare pentru ~1000 de utilizatori
