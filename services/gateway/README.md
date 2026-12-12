# gateway

Containerul pentru modul cu două plăci de rețea (etapa 5). Pornește doar cu `docker compose --profile gateway up -d` și rulează în rețeaua host-ului, cu `NET_ADMIN`.

- activează rutarea și NAT între `MDWEB_LAN_IF` și `MDWEB_WAN_IF`
- redirecționează portul 53 către DNS și porturile 80/443 către Squid (transparent)
- blochează DoH/DoT cunoscute

În acest mod, Squid trebuie să vadă adresa de destinație originală, deci va rula tot în rețeaua host-ului (detaliile vin în etapa 5).
