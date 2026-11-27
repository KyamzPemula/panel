# RoxyLabs Ptero

Personal server panel for managing Node.js and Python processes on Railway or a Linux VPS. The source code can be published for others to download and self-host; this deployment is intended for private personal use.

## Current project status

This build adds a persistent JSON account store and admin endpoints for manually creating/disabling users, listing user totals, and issuing/revoking CAPI keys. User passwords are stored as SHA-256 digests in the data volume; use long unique passwords and protect the volume. Account and key management endpoints are backend-only in this build; the dashboard UI has not yet been wired to them. Server-level ownership enforcement, separate API-key scopes, and full VPS agent support are not implemented. The process runner executes commands inside the same service/container; memory and CPU selections are metadata, not resource isolation. Do not expose this experimental build publicly.

## Railway

1. Deploy this repository as a Railway service.
2. Set `SESSION_SECRET` to a random value of at least 32 characters.
3. Set `PANEL_USERNAME=kyamzdevs@roxy.id`.
4. Set `PANEL_PASSWORD_HASH` to a valid scrypt hash (format `scrypt$<salt-hex>$<hash-hex>`).
5. Attach a persistent volume and set `DATA_DIR=/data`.
6. Set `NODE_ENV=production` and expose the service port.

Do not commit `.env` or real credentials. The admin password must be configured by the deployer; this repository does not contain a usable default password.

## VPS

Run on a Linux host with Node.js 22+, install dependencies with `npm install`, configure the same environment variables, and start with `npm start`. Use a process manager and persistent storage. Treat this as a personal experimental panel. Keep it private; do not expose it publicly until server ownership checks, safer password hashing, API scopes, and process isolation are implemented and audited.

## Open source

You may publish and distribute the source under a license you choose. Add a license file before presenting the repository as formally licensed open source.
