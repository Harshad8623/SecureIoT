"""Generate short-lived certificates for a disposable local lab only."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import ipaddress
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def provision(root, names=('sensor-1','sensor-2','unregistered')):
    root = Path(root); root.mkdir(mode=0o700, parents=True, exist_ok=False)
    now = datetime.now(timezone.utc)
    def issue(name, issuer=None, issuer_key=None, server=False):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
        ca = issuer is None
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject if ca else issuer.subject)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=7))
             .add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),critical=True))
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((key if ca else issuer_key).public_key()),critical=False)
        b = b.add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=False,decipher_only=False),critical=True)
        if not ca:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
        if server:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False)
        cert = b.sign(key if ca else issuer_key,hashes.SHA256())
        (root/f'{name}.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        path = root/f'{name}.key'
        with path.open('xb') as f:
            path.chmod(0o600)
            f.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        return key, cert
    key, ca = issue('ca')
    issue('server',ca,key,True)
    for name in names:
        if not name.replace('-','').isalnum() or name in {'ca','server'}:
            raise ValueError('Invalid device name')
        issue(name,ca,key)
