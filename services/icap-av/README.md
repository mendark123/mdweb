# icap-av

The ICAP antivirus service: `c-icap` + `SquidClamav` (built from source), connected to `clamd` in the `clamav` container.

Sizing (`CICAP_*`, `AV_MAX_SCAN_SIZE_MB`) comes from the profile selected in `config/profiles/`.
