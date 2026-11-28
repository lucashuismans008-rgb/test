import socket
import ssl
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.models.entities import Asset, AssetType, AssetChangeLog, AuditLog
from app.core.security import validate_target_url

logger = logging.getLogger("CyberGuard.ASM")

def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class AttackSurfaceService:
    """
    Attack Surface Management (ASM) Service.
    Continuous asset inventory, approved scope discovery, change detection,
    and exposure prioritization.
    """

    SAFE_DISCOVERY_PORTS = [80, 443, 8080, 8443]

    @staticmethod
    async def analyze_asset_surface(db: AsyncSession, asset: Asset) -> Dict[str, Any]:
        """
        Executes safe non-destructive discovery and change detection for an authorized asset.
        """
        changes_detected = []
        now = utc_now()

        # Parse target hostname or IP
        target_str = asset.target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

        # SSRF validation check
        is_valid, msg, resolved_ip = validate_target_url(
            f"http://{target_str}",
            allow_private=(asset.type in [AssetType.NETWORK, AssetType.ENDPOINT])
        )

        discovered_ports = []
        # Check standard safe web ports via non-intrusive TCP socket probe
        for port in AttackSurfaceService.SAFE_DISCOVERY_PORTS:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.5)
                res = s.connect_ex((target_str, port))
                if res == 0:
                    service_name = "HTTPS" if port in [443, 8443] else "HTTP"
                    discovered_ports.append({"port": port, "service": service_name, "state": "open"})
                s.close()
            except Exception:
                pass

        # SSL Certificate Inspection
        cert_data = dict(asset.certificate_info or {})
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((target_str, 443), timeout=3.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=target_str) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    if cert:
                        not_after = cert.get("notAfter", "")
                        issuer = dict(x[0] for x in cert.get("issuer", ()))
                        cert_data = {
                            "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown CA")),
                            "subject": dict(x[0] for x in cert.get("subject", ())).get("commonName", target_str),
                            "valid_to": not_after,
                            "cipher": ssock.cipher()[0] if ssock.cipher() else "TLS_AES_256_GCM_SHA384"
                        }
        except Exception:
            pass

        # Change Detection: Compare Discovered Ports
        prev_ports = [p.get("port") for p in (asset.discovered_services or [])]
        curr_ports = [p["port"] for p in discovered_ports]

        new_ports = set(curr_ports) - set(prev_ports)
        if new_ports:
            change = AssetChangeLog(
                asset_id=asset.id,
                organization_id=asset.organization_id,
                change_type="PORT_OPENED",
                old_value=f"Open ports: {prev_ports or 'None'}",
                new_value=f"Newly detected open ports: {list(new_ports)}",
                risk_impact="High" if any(p in [8080, 8443] for p in new_ports) else "Medium"
            )
            db.add(change)
            changes_detected.append(f"New port(s) open: {list(new_ports)}")

        # Change Detection: Certificate Expiration
        if cert_data and cert_data.get("valid_to") != (asset.certificate_info or {}).get("valid_to"):
            change = AssetChangeLog(
                asset_id=asset.id,
                organization_id=asset.organization_id,
                change_type="CERTIFICATE_RENEWED",
                old_value=str(asset.certificate_info or "Initial registration"),
                new_value=f"Updated cert valid to {cert_data.get('valid_to')} from {cert_data.get('issuer')}",
                risk_impact="Low"
            )
            db.add(change)
            changes_detected.append("SSL Certificate status updated")

        # Calculate Exposure Score
        crit_multiplier = {
            "Mission-Critical": 1.5,
            "High": 1.25,
            "Medium": 1.0,
            "Low": 0.8
        }.get(asset.criticality or "Medium", 1.0)

        base_exposure = 15.0 + (len(discovered_ports) * 12.0)
        calculated_exposure = min(100.0, round(base_exposure * crit_multiplier, 1))

        # Update Asset
        asset.exposure_score = calculated_exposure
        asset.discovered_services = discovered_ports if discovered_ports else asset.discovered_services
        asset.certificate_info = cert_data if cert_data else asset.certificate_info
        asset.last_scanned = now

        await db.commit()
        await db.refresh(asset)

        return {
            "asset_id": asset.id,
            "name": asset.name,
            "target": asset.target,
            "criticality": asset.criticality,
            "exposure_score": asset.exposure_score,
            "discovered_services": asset.discovered_services,
            "certificate_info": asset.certificate_info,
            "changes_detected": changes_detected,
            "last_scanned": now.isoformat()
        }
