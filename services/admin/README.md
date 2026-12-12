# admin (mdweb-admin)

The web UI and management API.

- writes the policy files for Squid and pushes the blocked domains to Technitium through its API
- logs, CA certificate download; AD login for administrators comes in stage 3

**Security:** it has no access to the Docker socket. It writes policy files into the `generated-config` volume, and the `squid` container detects the change and reconfigures itself (within ~5 seconds). The UI is published only on `MDWEB_MGMT_IP`.

Development and tests: `go test ./...` (Go standard library only, no external dependencies).
