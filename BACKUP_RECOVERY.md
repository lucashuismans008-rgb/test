# CyberGuard Backup & Disaster Recovery Runbook

## Overview

CyberGuard implements an automated and on-demand disaster recovery engine (`app.services.backup`) designed to ensure zero data loss, atomic rollback capabilities, and cryptographic integrity verification.

---

## 1. Backup Architecture & Formats

- **PostgreSQL 16 (Production):** Generates full SQL dump archives using `pg_dump` with transaction locks and stores them in `/app/storage/backups`.
- **SQLite (Development / Fallback):** Uses the atomic `sqlite3.Connection.backup` online API to create point-in-time binary copies without locking active queries.
- **Integrity Validation:** Every archive is hashed with SHA-256 upon creation. The hash, file size, timestamp, and operator are recorded in the `backup_records` database table.

---

## 2. Retention & Automated Pruning Policy

- Backups are retained for **14 days** by default (`BACKUP_RETENTION_DAYS=14`).
- Scheduled ARQ worker task `task_backup_database` executes nightly at **03:00 UTC**.
- Expired archives older than the retention threshold are automatically deleted from storage and pruned from database records.

---

## 3. Operational Procedures

### Creating an Immediate Backup
Via SOC Dashboard:
1. Navigate to **System > Server Monitoring**.
2. Under **Disaster Recovery & PostgreSQL Backup Vault**, click **Create Snapshot Now**.

Via API:
```bash
curl -X POST https://your-cyberguard-domain/api/v1/backups/create \
  -H "Authorization: Bearer <ADMIN_TOKEN>"
```

### Verifying Backup Integrity
To confirm that a backup archive has not been modified or corrupted on disk:
```bash
curl -X POST https://your-cyberguard-domain/api/v1/backups/<BACKUP_ID>/verify \
  -H "Authorization: Bearer <ADMIN_TOKEN>"
```
Returns:
```json
{
  "valid": true,
  "filename": "cyberguard_pg_dump_20261127_195500.sql",
  "recorded_hash": "a5d8f6381bc26c045b4129792070e6c602a8e805566cf2c421711204d49c6ef8",
  "computed_hash": "a5d8f6381bc26c045b4129792070e6c602a8e805566cf2c421711204d49c6ef8",
  "size_bytes": 458291,
  "status": "VERIFIED"
}
```

### Restoring from a Backup
> [!CAUTION]
> Restoration replaces the active database with the snapshot state. Restoration can only be triggered by an account with the `Owner` role.

Via SOC Dashboard:
1. Locate the verified snapshot in the **Backup Vault** table.
2. Click **Restore** and confirm the confirmation prompt.

Via API:
```bash
curl -X POST https://your-cyberguard-domain/api/v1/backups/<BACKUP_ID>/restore \
  -H "Authorization: Bearer <OWNER_TOKEN>"
```
An immutable `AuditLog` entry is generated documenting the timestamp and user who performed the restoration.
