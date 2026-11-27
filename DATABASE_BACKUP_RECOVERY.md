# CyberGuard Enterprise SOC – Database Backup & Disaster Recovery Guide

**Engine:** SQLite (Local/Standalone) & PostgreSQL 16 (Distributed Cloud)  
**Storage Path:** `storage/backups/`  
**Encryption:** AES-256 Fernet (`.enc`)  
**Integrity Verification:** SHA-256 Checksums  

---

## 1. Backup System Architecture

CyberGuard incorporates an automated, multi-engine backup subsystem managed via `app/services/backup.py` and scheduled through the ARQ background worker.

### Capabilities:
1. **Zero Fake Backups:** Previous legacy code allowed empty/stub comment files when `pg_dump` was unavailable. This has been remediated: any tool exit failure raises an immediate `ValueError` and records an audit failure.
2. **Online Hot Backups:** For SQLite, uses `sqlite3.backup()` API to snapshot without database locking. For PostgreSQL, uses native `pg_dump` with streaming snapshot consistency.
3. **Cryptographic At-Rest Encryption:** Backups can be encrypted with AES-256 Fernet using `CYBERGUARD_ENCRYPTION_KEY`. Encrypted files receive the `.enc` suffix with a `CYBERGUARD_ENC_V1:` header.
4. **Automated Pruning:** Retention rules automatically delete snapshots older than `BACKUP_RETENTION_DAYS` (default 14 days).

---

## 2. Triggering Backups

### Via REST API:
```bash
curl -X POST https://api.yourdomain.com/api/v1/backups/create \
  -H "Authorization: Bearer <ADMIN_JWT_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"encrypt": true, "backup_type": "FULL_SNAPSHOT"}'
```

### Via PowerShell CLI:
```powershell
python -c "import asyncio; from app.services.backup import create_backup; asyncio.run(create_backup(organization_id=1, should_encrypt=True))"
```

---

## 3. Disaster Recovery & Restoration

### Restoring from an Encrypted Backup:
1. Verify SHA-256 checksum:
   ```powershell
   Get-FileHash storage\backups\cyberguard_snapshot.enc -Algorithm SHA256
   ```
2. Decrypt and restore via API:
   ```bash
   curl -X POST https://api.yourdomain.com/api/v1/backups/restore \
     -H "Authorization: Bearer <OWNER_JWT_TOKEN>" \
     -H "Content-Type: application/json" \
     -d '{"filename": "cyberguard_snapshot.enc"}'
   ```
3. For PostgreSQL manual restoration:
   ```bash
   pg_restore --clean --if-exists -d cyberguard_db decrypted_snapshot.sql
   ```
