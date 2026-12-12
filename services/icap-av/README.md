# icap-av

Serviciul antivirus ICAP (etapa 1): `c-icap` + `SquidClamav`, conectat la `clamd` din containerul `clamav`.

Dimensionarea (`CICAP_*`, `AV_MAX_SCAN_SIZE_MB`) vine din profilul ales în `config/profiles/`.
