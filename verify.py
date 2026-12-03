import json
import os
import re
import sys
from pathlib import Path

import psycopg2
from cryptography import x509
from cryptography.hazmat.primitives import hashes

STATE = Path("/var/lib/pmys-radius")
GROUPS = {1: "MGMT", 2: "PERSONEL", 3: "MISAFIR", 4: "IOT", 5: "KARAN"}


def connect():
    configuration = json.loads((STATE / "database.json").read_text())
    return psycopg2.connect(**configuration, connect_timeout=3)


def valid_device(row):
    return bool(row and row[3] == "valid" and row[1] != "revoked_cert")


def normalize_mac(value):
    return re.sub(r"[^a-f0-9]", "", value.lower())


def certificate_allowed(filename):
    path = Path(filename).resolve()
    if path.parent != (STATE / "tmp").resolve():
        return False
    certificate = x509.load_pem_x509_certificate(path.read_bytes())
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    with connect() as connection, connection.cursor() as cursor:
        cursor.execute(
            "SELECT mac_address,status,role,certificate_revocation_status FROM users WHERE certificate_thumbprint = %s",
            (fingerprint,),
        )
        return valid_device(cursor.fetchone())


def vlan_attributes(serial, calling_station):
    serial = serial.strip('"').replace(":", "").removeprefix("0x")
    if not re.fullmatch(r"[a-fA-F0-9]{1,64}", serial):
        return None
    mac = normalize_mac(calling_station)
    if len(mac) != 12:
        return None
    with connect() as connection, connection.cursor() as cursor:
        cursor.execute(
            "SELECT mac_address,status,role,certificate_revocation_status FROM users WHERE certificate_serial_number = %s",
            (str(int(serial, 16)),),
        )
        row = cursor.fetchone()
        if not valid_device(row) or normalize_mac(row[0]) != mac:
            return None
        role = (
            5 if row[1] in {"threat_detected", "integrity_compromised", "quarantined"} else row[2]
        )
        group = GROUPS.get(role, "KARAN")
        cursor.execute(
            "SELECT value FROM radgroupreply WHERE groupname = %s AND attribute = 'Tunnel-Private-Group-Id' ORDER BY id LIMIT 1",
            (group,),
        )
        vlan = cursor.fetchone()
        if not vlan or not str(vlan[0]).isdigit() or not 1 <= int(vlan[0]) <= 4094:
            return None
        return [
            "Tunnel-Type := VLAN",
            "Tunnel-Medium-Type := IEEE-802",
            f'Tunnel-Private-Group-Id := "{int(vlan[0])}"',
        ]


def main():
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "certificate":
            return 0 if certificate_allowed(sys.argv[2]) else 1
        if len(sys.argv) == 2 and sys.argv[1] == "vlan":
            attributes = vlan_attributes(
                os.environ.get("TLS_CLIENT_CERT_SERIAL", ""),
                os.environ.get("CALLING_STATION_ID", ""),
            )
            if attributes:
                print(",\n".join(attributes))
                return 0
    except Exception:
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
