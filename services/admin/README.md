# admin (mdweb-admin)

Interfața web și API-ul de administrare (etapa 1).

- generează configurările pentru Squid, mdweb-filter, c-icap și Technitium (prin API-ul lui)
- reîncarcă serviciile după schimbări
- loguri, rapoarte, login AD pentru administratori (etapa 3)

**Securitate:** nu are acces la socket-ul Docker. Scrie fișierele de politici în volumul `generated-config`, iar containerul `squid` le detectează și se reîncarcă singur (la ~5 secunde). Interfața e expusă doar pe `MDWEB_MGMT_IP`.

Dezvoltare și teste: `go test ./...` (doar biblioteca standard Go, fără dependențe externe).
