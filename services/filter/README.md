# filter (mdweb-filter)

The project's own ICAP server for content filtering, written in Go (stage 2).

- REQMOD: URL, category, user group, time-based rules
- RESPMOD: MIME type and extension, HTML analysis (stage 4)

Stateless: reads its policies from `/etc/mdweb/filter/` and can be replicated under heavy load.
