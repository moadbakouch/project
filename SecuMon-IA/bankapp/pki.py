"""PKI de TEST generee en Python (equivalent portable de scripts/generate_pki.sh) :
CA racine SecuMon-IA, certificat serveur de la passerelle, un certificat client par
terminal, et une fausse CA + un terminal pirate pour les scenarios d'attaque.
ECDSA P-256. Ne jamais utiliser en production.
"""

from __future__ import annotations

import ipaddress
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROGUE_TERMINAL = "TPE-9999"


def _name(cn: str, org: str = "SecuMon-IA", country: str = "MA", ou: str | None = None) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, country),
             x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)]
    if ou:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def _write(path: Path, key, cert) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    key_file = path.with_suffix(".key")
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    key_file.chmod(0o600)
    path.with_suffix(".crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _authority(subject: x509.Name):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=True, crl_sign=True,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def _leaf(subject: x509.Name, ca_key, ca_cert, usage, san: list | None = None):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                            key_encipherment=False, data_encipherment=False,
                                            key_agreement=False, key_cert_sign=False,
                                            crl_sign=False, encipher_only=False,
                                            decipher_only=False), critical=True)
               .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                   ca_key.public_key()), critical=False))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return key, builder.sign(ca_key, hashes.SHA256())


def generate(pki_dir: str | Path, terminals: list[str]) -> Path:
    """Genere toute la PKI de demonstration dans `pki_dir` (ecrase l'existant)."""
    pki = Path(pki_dir)
    ca_key, ca_cert = _authority(_name("SecuMon-IA Root CA"))
    _write(pki / "ca" / "ca", ca_key, ca_cert)

    key, cert = _leaf(_name("gateway.secumon.local"), ca_key, ca_cert,
                      ExtendedKeyUsageOID.SERVER_AUTH,
                      [x509.DNSName("localhost"), x509.DNSName("gateway.secumon.local"),
                       x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    _write(pki / "gateway" / "gateway", key, cert)

    for terminal_id in terminals:
        key, cert = _leaf(_name(terminal_id, ou="Terminals"), ca_key, ca_cert,
                          ExtendedKeyUsageOID.CLIENT_AUTH)
        _write(pki / "terminals" / terminal_id, key, cert)

    rogue_key, rogue_cert = _authority(_name("Rogue CA", org="Attacker", country="XX"))
    _write(pki / "rogue" / "rogue-ca", rogue_key, rogue_cert)
    key, cert = _leaf(_name(ROGUE_TERMINAL, org="Attacker", country="XX"), rogue_key, rogue_cert,
                      ExtendedKeyUsageOID.CLIENT_AUTH)
    _write(pki / "rogue" / ROGUE_TERMINAL, key, cert)
    (pki / "terminals.txt").write_text("\n".join(sorted(terminals)) + "\n")
    return pki


def ensure(pki_dir: str | Path, terminals: list[str]) -> Path:
    """Reutilise la PKI si elle couvre deja tous les terminaux, sinon la regenere."""
    pki = Path(pki_dir)
    marker = pki / "terminals.txt"
    if marker.exists() and marker.read_text().split() == sorted(terminals) and all(
            (pki / "terminals" / f"{t}.crt").exists() for t in terminals):
        cert = x509.load_pem_x509_certificate((pki / "gateway" / "gateway.crt").read_bytes())
        if cert.not_valid_after_utc - datetime.now(timezone.utc) > timedelta(days=7):
            return pki
    return generate(pki, terminals)


# --- revocation ------------------------------------------------------------------------------
REVOCATION_REASONS = {
    "key_compromise": x509.ReasonFlags.key_compromise,                # terminal vole, cle exposee
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,  # terminal retire du parc
    "superseded": x509.ReasonFlags.superseded,                        # remplace par un nouveau certificat
}
STOLEN_PREFIX = "volé-"     # copie d'un certificat revoque, gardee pour le laboratoire d'attaques


class RevocationList:
    """Liste de revocation (CRL X.509) tenue par l'autorite SecuMon-IA.

    La quarantaine coupe un terminal tout de suite mais ne vit que dans la passerelle. La
    revocation, elle, est signee par l'autorite : tout serveur qui charge la liste refuse le
    certificat des la poignee de main TLS, sans rien connaitre du terminal."""

    def __init__(self, pki_dir: str | Path):
        self.pki = Path(pki_dir)
        self._ca_key = serialization.load_pem_private_key(
            (self.pki / "ca" / "ca.key").read_bytes(), password=None)
        self._ca_cert = x509.load_pem_x509_certificate((self.pki / "ca" / "ca.crt").read_bytes())
        self.path = self.pki / "ca" / "ca.crl"
        self.number = 0
        self.updated: datetime | None = None
        self.revoked: dict[int, dict] = {}       # numero de serie -> entree
        self.publish()

    def certificate(self, terminal_id: str) -> x509.Certificate:
        return x509.load_pem_x509_certificate(
            (self.pki / "terminals" / f"{terminal_id}.crt").read_bytes())

    def describe(self, terminal_id: str) -> dict:
        cert = self.certificate(terminal_id)
        entry = self.revoked.get(cert.serial_number)
        return {"serial": f"{cert.serial_number:X}"[-16:],
                "not_after": cert.not_valid_after_utc.date().isoformat(),
                "revoked": entry is not None, "revocation": entry}

    def is_revoked(self, terminal_id: str) -> bool:
        return self.certificate(terminal_id).serial_number in self.revoked

    def publish(self) -> Path:
        """Signe et ecrit une nouvelle liste (numero croissant) avec tous les numeros revoques."""
        self.number += 1
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateRevocationListBuilder().issuer_name(self._ca_cert.subject)
                   .last_update(now - timedelta(minutes=1)).next_update(now + timedelta(days=7))
                   .add_extension(x509.CRLNumber(self.number), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                       self._ca_key.public_key()), critical=False))
        for serial, entry in self.revoked.items():
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(serial)
                .revocation_date(datetime.fromisoformat(entry["since"]))
                .add_extension(x509.CRLReason(REVOCATION_REASONS[entry["reason"]]), critical=False)
                .build())
        crl = builder.sign(self._ca_key, hashes.SHA256())
        self.path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
        self.updated = now
        return self.path

    def revoke(self, terminal_id: str, reason: str = "key_compromise", by: str = "soc") -> dict:
        if reason not in REVOCATION_REASONS:
            raise ValueError(f"motif de revocation inconnu : {reason}")
        cert = self.certificate(terminal_id)
        if cert.serial_number in self.revoked:
            return self.revoked[cert.serial_number]
        entry = {"terminal": terminal_id, "serial": f"{cert.serial_number:X}"[-16:],
                 "reason": reason, "by": by,
                 "since": datetime.now(timezone.utc).replace(microsecond=0).isoformat()}
        self.revoked[cert.serial_number] = entry
        self.publish()
        return entry

    def keep_stolen_copy(self, terminal_id: str) -> str:
        """Garde le certificat et la cle actuels (ce que possede le voleur du terminal)."""
        target = self.pki / "revoked"
        target.mkdir(parents=True, exist_ok=True)
        for suffix in (".crt", ".key"):
            shutil.copyfile(self.pki / "terminals" / f"{terminal_id}{suffix}",
                            target / f"{terminal_id}{suffix}")
        return STOLEN_PREFIX + terminal_id

    def reissue(self, terminal_id: str, by: str = "soc") -> dict:
        """Nouveau certificat (nouvelle paire de cles, nouveau numero de serie) pour le terminal.
        L'ancien est revoque s'il ne l'etait pas deja : un seul certificat valide par terminal."""
        if not self.is_revoked(terminal_id):
            self.revoke(terminal_id, "superseded", by)
        key, cert = _leaf(_name(terminal_id, ou="Terminals"), self._ca_key, self._ca_cert,
                          ExtendedKeyUsageOID.CLIENT_AUTH)
        _write(self.pki / "terminals" / terminal_id, key, cert)
        return self.describe(terminal_id)
