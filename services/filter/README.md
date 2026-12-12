# filter (mdweb-filter)

Serverul ICAP propriu pentru filtrarea de conținut, scris în Go (etapa 2).

- REQMOD: URL, categorie, grup utilizator, reguli orare
- RESPMOD: tip MIME și extensie, analiza HTML (etapa 4)

Stateless: citește politicile din `/etc/mdweb/filter/` și se poate replica pentru încărcări mari.
