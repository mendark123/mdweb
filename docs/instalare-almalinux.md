# Instalare și testare pe AlmaLinux 10

Ghid pentru un server de test, în modul **proxy explicit** (o placă de rețea).

## 1. Cerințe

- AlmaLinux 10, cu acces la Internet (pentru descărcarea imaginilor și a semnăturilor antivirus).
- Resurse după profil: `small` 4 GB RAM / 2 vCPU, `medium` 8 GB / 4 vCPU, `large` 32 GB / 8–16 vCPU.
- IP static pe server.

## 2. Docker

AlmaLinux vine cu Podman. `mdweb` folosește Docker Engine cu Compose v2:

```bash
sudo dnf remove -y podman buildah runc 2>/dev/null || true
sudo dnf -y install dnf-plugins-core git
sudo dnf config-manager --add-repo https://download.docker.com/linux/rhel/docker-ce.repo
sudo dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
docker compose version
```

SELinux poate rămâne în modul `enforcing`: `mdweb` folosește doar volume Docker cu nume, fără directoare montate de pe host și fără acces la socket-ul Docker.

## 3. Portul 53

Technitium are nevoie de portul 53. Verifică dacă e liber:

```bash
sudo ss -lntup | grep ':53 '
```

Dacă îl ocupă alt serviciu (de ex. `dnsmasq` sau `systemd-resolved`), oprește-l sau setează `MDWEB_LISTEN_IP` la un IP pe care nu ascultă.

## 4. Instalare

```bash
git clone https://github.com/mendark123/mdweb.git
cd mdweb
cp .env.example .env
vi .env
```

În `.env`, minimum:

| Variabilă | Ce pui |
|---|---|
| `MDWEB_PROFILE` | `small`, `medium` sau `large` |
| `MDWEB_LISTEN_IP` | IP-ul serverului (sau `0.0.0.0`) |
| `MDWEB_MGMT_IP` | IP-ul pe care ajungi la interfața de administrare. `127.0.0.1` înseamnă doar local; pentru test pune IP-ul serverului |
| `MDWEB_ALLOWED_NETS` | rețeaua clienților, de ex. `192.168.10.0/24` |
| `MDWEB_ADMIN_PASSWORD`, `MDWEB_DNS_ADMIN_PASSWORD` | parole lungi, diferite |
| `MDWEB_CA_ORG` | numele firmei (apare în certificatul CA) |

Pornire:

```bash
docker compose up -d --build
docker compose ps
docker compose logs -f squid icap-av
```

Prima pornire durează câteva minute: se construiesc imaginile, iar ClamAV descarcă semnăturile.

## 5. Firewall pe server

Docker își deschide singur porturile publicate. Pe serverul de test, `firewalld` poate rămâne cu setările implicite. Porturi folosite:

| Port | Rol | Cine are acces |
|---|---|---|
| 3128/tcp | proxy | clienții din LAN |
| 53/udp+tcp | DNS | clienții din LAN |
| 8443/tcp | interfața de administrare | doar adminii |
| 5380/tcp | consola Technitium | doar adminii |

## 6. Firewall-ul rețelei (mdshield)

Ca proxy-ul să nu poată fi ocolit, pe firewall-ul rețelei:

1. permite ieșirea pe 80/443 spre Internet **doar** de la IP-ul serverului mdweb;
2. permite DNS (53) spre Internet **doar** de la serverul mdweb;
3. blochează DNS-over-TLS (853/tcp) și, dacă se poate, serviciile DoH cunoscute;
4. dă clienților prin DHCP, ca DNS, IP-ul serverului mdweb.

Pentru început, testează fără regulile 1–3 și adaugă-le după ce totul merge.

## 7. Teste

Înlocuiește `IP` cu IP-ul serverului.

**Interfața de administrare:** deschide `https://IP:8443`. Certificatul e autosemnat, deci acceptă avertismentul. Din **Panou** descarcă `mdweb-ca.crt`.

**HTTP prin proxy:**
```bash
curl -I -x http://IP:3128 http://example.com
```

**HTTPS inspectat** (cu CA-ul descărcat):
```bash
curl -I -x http://IP:3128 --cacert mdweb-ca.crt https://example.com
# Emitentul certificatului trebuie să fie "mdweb Proxy CA":
curl -v -x http://IP:3128 --cacert mdweb-ca.crt https://example.com 2>&1 | grep -i issuer
```

**Antivirus**, cu fișierul de test EICAR (inofensiv, recunoscut de toate antivirusurile):
```bash
curl -x http://IP:3128 --cacert mdweb-ca.crt https://secure.eicar.org/eicar.com.txt
# Trebuie să primești pagina de virus detectat, nu conținutul fișierului.
docker compose logs icap-av | tail
```

**Domeniu blocat:** în interfață, la **Domenii blocate**, adaugă de ex. `example.org`. După ~5 secunde:
```bash
curl -s -x http://IP:3128 http://example.org | grep -o "Acces blocat"
dig @IP example.org     # blocat și în DNS (răspuns 0.0.0.0 sau NXDOMAIN)
```

**Excepție HTTPS:** pentru un domeniu din **Excepții HTTPS** (de ex. `bcr.ro`), emitentul certificatului trebuie să fie cel original, nu mdweb.

**Pe un calculator Windows:** importă `mdweb-ca.crt` în *Trusted Root Certification Authorities*, setează proxy-ul `IP:3128` și navighează normal.

## 8. Diagnoză

```bash
docker compose logs squid        # erori de configurare, reîncărcări
docker compose exec squid squid -k parse -f /etc/squid/squid.conf
docker compose exec squid cat /etc/squid/squid.conf
docker compose logs icap-av      # cale SquidClamav, conexiune clamd
docker compose logs admin        # sincronizare Technitium
```

Dacă imaginea `icap-av` nu se construiește, trimite ieșirea lui `docker compose build icap-av`. E partea cea mai sensibilă la versiunile de pachete.

## 9. Resetare completă

```bash
docker compose down -v   # șterge și volumele: CA, cache, setări
```

Atenție: un CA nou trebuie reinstalat pe toți clienții.
