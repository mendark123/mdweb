# admin (mdweb-admin)

Interfața web și API-ul de administrare (etapa 1).

- generează configurările pentru Squid, mdweb-filter, c-icap și Technitium (prin API-ul lui)
- reîncarcă serviciile după schimbări
- loguri, rapoarte, login AD pentru administratori (etapa 3)

**Securitate:** containerul are acces la socket-ul Docker ca să poată reîncărca serviciile, ceea ce înseamnă acces de root pe server. Interfața e expusă doar pe `MDWEB_MGMT_IP`. Într-o etapă ulterioară, accesul la Docker va trece printr-un proxy de socket cu drepturi limitate.
