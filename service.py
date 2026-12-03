import hashlib
import hmac
import ipaddress
import json
import os
import pwd
import re
import signal
import subprocess
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psycopg2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

STATE = Path("/var/lib/pmys-radius")
CERTS = Path(os.environ.get("FREE_RADIUS_CERTS_DIR", "/radius-certs"))
CONFIG = Path("/etc/freeradius/3.0")
TOKEN = os.environ["PMYS_INTERNAL_TOKEN"]
if len(TOKEN) < 16:
    raise RuntimeError("PMYS_INTERNAL_TOKEN tanımlanmalıdır.")
LOCK = threading.RLock()
PROCESS = None
LAST_SIGNATURE = None
NAS_COUNT = 0
ERROR = "initializing"
STOP = threading.Event()


def database_config():
    return {
        "host": os.environ.get("POSTGRES_HOST", "postgres"),
        "port": int(os.environ.get("POSTGRES_PORT", "5432")),
        "dbname": os.environ.get("POSTGRES_DB", "pmys_aeks"),
        "user": os.environ.get("POSTGRES_USER", "pmys"),
        "password": os.environ["POSTGRES_PASSWORD"],
    }


def write(path, content, mode=0o640):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    temporary.write_bytes(content if isinstance(content, bytes) else content.encode())
    os.chmod(temporary, mode)
    identity = pwd.getpwnam("freerad")
    os.chown(temporary, identity.pw_uid, identity.pw_gid)
    temporary.replace(path)


def initialize_pki():
    identity = pwd.getpwnam("freerad")
    for directory in (
        STATE,
        STATE / "tmp",
        STATE / "accounting",
        Path("/run/freeradius"),
        CERTS,
    ):
        directory.mkdir(parents=True, exist_ok=True)
        os.chown(directory, identity.pw_uid, identity.pw_gid)
    os.chmod(STATE / "tmp", 0o700)
    write(STATE / "database.json", json.dumps(database_config()))
    if not (STATE / "server.key").exists():
        hostname = os.environ.get("PMYS_RADIUS_SERVER_NAME", "pmys-radius")
        if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", hostname):
            raise ValueError("RADIUS sunucusunun adı geçersiz.")
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        authority_serial = x509.random_serial_number()
        issuer = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, f"PMYS RADIUS Root {authority_serial:x}")]
        )
        current = datetime.utcnow()
        ca = (
            x509.CertificateBuilder()
            .subject_name(issuer)
            .issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(authority_serial)
            .not_valid_before(current - timedelta(minutes=5))
            .not_valid_after(current + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        server = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(current - timedelta(minutes=5))
            .not_valid_after(current + timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        write(STATE / "ca.pem", ca.public_bytes(serialization.Encoding.PEM), 0o644)
        write(STATE / "server.pem", server.public_bytes(serialization.Encoding.PEM), 0o644)
        write(
            STATE / "server.key",
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        write(
            STATE / "ca.key",
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
    if not (STATE / "local-secret").exists():
        write(STATE / "local-secret", os.urandom(32).hex())


def configuration_data():
    with (
        psycopg2.connect(**database_config(), connect_timeout=3) as connection,
        connection.cursor() as cursor,
    ):
        cursor.execute(
            "SELECT ap_ip, switch_ip, firewall_ip, shared_secret_key FROM admin_user_info ORDER BY id"
        )
        rows = cursor.fetchall()
        cursor.execute(
            "SELECT ca_certificate_pem FROM users WHERE certificate_revocation_status = 'valid' AND ca_certificate_pem IS NOT NULL ORDER BY id"
        )
        registered_authorities = cursor.fetchall()
    clients = {}
    for row in rows:
        secret = row[3]
        if not secret:
            continue
        if not isinstance(secret, str) or any(
            character in secret for character in ("\n", "\r", "\x00")
        ):
            raise ValueError("NAS paylaşılan anahtarında geçersiz karakter var.")
        for address in row[:3]:
            if address:
                parsed = ipaddress.ip_address(address)
                if parsed.is_unspecified or parsed.is_multicast:
                    raise ValueError("NAS adresi geçersiz.")
                clients[str(parsed)] = secret
    certificates = [(path.name, path.read_bytes()) for path in sorted(CERTS.glob("*_ca.pem"))]
    certificates.extend(
        (f"registered-{index}", row[0].encode())
        for index, row in enumerate(registered_authorities)
        if row[0]
    )
    certificates = sorted(
        {hashlib.sha256(content).hexdigest(): content for _, content in certificates}.items()
    )
    for _, content in certificates:
        certificate = x509.load_pem_x509_certificate(content)
        if not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError(
                "Güvenilen istemci sertifikası bir sertifika yetkilisine ait olmalıdır."
            )
    return clients, certificates


def render(clients, certificates):
    local = (STATE / "local-secret").read_text()
    definitions = [
        f'client pmys_health {{\n ipaddr = 127.0.0.1\n secret = "{local}"\n require_message_authenticator = yes\n}}'
    ]
    for index, (address, secret) in enumerate(sorted(clients.items())):
        definitions.append(
            f"client pmys_nas_{index} {{\n ipaddr = {address}\n secret = {json.dumps(secret)}\n require_message_authenticator = yes\n}}"
        )
    write(CONFIG / "clients.conf", "\n".join(definitions) + "\n")
    write(
        STATE / "trust.pem",
        (STATE / "ca.pem").read_bytes()
        + b"\n"
        + b"\n".join(content for _, content in certificates),
        0o644,
    )
    write(
        CONFIG / "mods-enabled" / "eap",
        """eap {
 default_eap_type = tls
 timer_expire = 60
 ignore_unknown_eap_types = no
 tls-config tls-common {
  private_key_file = /var/lib/pmys-radius/server.key
  certificate_file = /var/lib/pmys-radius/server.pem
  ca_file = /var/lib/pmys-radius/trust.pem
  tls_min_version = "1.2"
  tls_max_version = "1.2"
  cipher_list = "DEFAULT"
  cache {
   enable = no
  }
  verify {
   tmpdir = /var/lib/pmys-radius/tmp
   client = "/usr/bin/python3 /app/verify.py certificate %{TLS-Client-Cert-Filename}"
  }
 }
 tls {
  tls = tls-common
 }
}
""",
    )
    write(
        CONFIG / "mods-enabled" / "pmys_vlan",
        """exec pmys_vlan {
 wait = yes
 program = "/usr/bin/python3 /app/verify.py vlan"
 input_pairs = request
 output_pairs = reply
 shell_escape = yes
 timeout = 5
}
""",
    )
    write(
        CONFIG / "mods-enabled" / "pmys_accounting",
        """detail pmys_accounting {
 filename = /var/lib/pmys-radius/accounting/detail-%Y%m%d
 permissions = 0600
}
""",
    )
    write(
        CONFIG / "sites-enabled" / "pmys",
        """server pmys {
 listen { type = auth
  ipaddr = *
  port = 1812
 }
 listen { type = acct
  ipaddr = *
  port = 1813
 }
 authorize {
  if (!&EAP-Message) {
   reject
  }
  eap
 }
 authenticate {
  eap
 }
 accounting {
  pmys_accounting
 }
 post-auth {
  pmys_vlan
  if (!ok && !updated) {
   reject
  }
  Post-Auth-Type REJECT {
  }
 }
}
""",
    )


def refresh(force=False):
    global PROCESS, LAST_SIGNATURE, NAS_COUNT, ERROR
    with LOCK:
        try:
            clients, certificates = configuration_data()
            signature = hashlib.sha256(
                json.dumps(clients, sort_keys=True).encode()
                + b"".join(content for _, content in certificates)
            ).hexdigest()
            if (
                not force
                and signature == LAST_SIGNATURE
                and PROCESS is not None
                and PROCESS.poll() is None
            ):
                ERROR = ""
                return
            LAST_SIGNATURE = None
            render(clients, certificates)
            checked = subprocess.run(
                ["freeradius", "-XC"], capture_output=True, text=True, timeout=20
            )
            write(STATE / "config-check.log", checked.stdout + checked.stderr, 0o600)
            if checked.returncode:
                raise RuntimeError("FreeRADIUS yapılandırması doğrulanamadı.")
            if PROCESS is not None and PROCESS.poll() is None:
                PROCESS.terminate()
                try:
                    PROCESS.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    PROCESS.kill()
                    PROCESS.wait(timeout=5)
            PROCESS = subprocess.Popen(["freeradius", "-f", "-l", "stdout"])
            time.sleep(0.5)
            if PROCESS.poll() is not None:
                raise RuntimeError("FreeRADIUS başlatılamadı.")
            NAS_COUNT = len(clients)
            LAST_SIGNATURE = signature
            ERROR = ""
        except Exception as error:
            ERROR = (
                str(error)
                if isinstance(error, (ValueError, RuntimeError))
                else type(error).__name__
            )
            raise


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def respond(self, code, payload):
        content = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        if self.path == "/ca":
            if not hmac.compare_digest(self.headers.get("X-PMYS-Internal", ""), TOKEN):
                self.respond(403, {"error": "forbidden"})
                return
            self.respond(
                200,
                {
                    "certificate": (STATE / "ca.pem").read_text(),
                    "server_name": os.environ.get("PMYS_RADIUS_SERVER_NAME", "pmys-radius"),
                },
            )
            return
        if self.path != "/health":
            self.respond(404, {"error": "not_found"})
            return
        running = PROCESS is not None and PROCESS.poll() is None and not ERROR
        self.respond(
            200 if running else 503,
            {
                "running": running,
                "configured": NAS_COUNT > 0,
                "nas_count": NAS_COUNT,
                "error": ERROR,
            },
        )

    def do_POST(self):
        if self.path != "/reload" or not hmac.compare_digest(
            self.headers.get("X-PMYS-Internal", ""), TOKEN
        ):
            self.respond(403, {"error": "forbidden"})
            return
        try:
            refresh(force=True)
            self.respond(200, {"running": True, "configured": NAS_COUNT > 0})
        except Exception:
            self.respond(503, {"error": "RADIUS yapılandırması uygulanamadı."})


def monitor():
    while not STOP.is_set():
        try:
            refresh()
        except Exception:
            pass
        STOP.wait(15)


def shutdown(signum, frame):
    STOP.set()
    if PROCESS is not None and PROCESS.poll() is None:
        PROCESS.terminate()
        try:
            PROCESS.wait(timeout=5)
        except subprocess.TimeoutExpired:
            PROCESS.kill()
    raise SystemExit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    initialize_pki()
    threading.Thread(target=monitor, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", 8081), Handler)
    server.serve_forever()
