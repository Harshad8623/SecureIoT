import hashlib
import math
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature


def fingerprint(cert_der):
    return hashlib.sha256(cert_der).hexdigest()


class Store:
    def __init__(self, path):
        self.path = str(path)
        with self.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, active INTEGER NOT NULL DEFAULT 1, last_seq INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS readings(id INTEGER PRIMARY KEY, device TEXT NOT NULL, seq INTEGER NOT NULL, temperature REAL NOT NULL, humidity REAL NOT NULL, alert INTEGER NOT NULL, time TEXT NOT NULL, UNIQUE(device,seq));''')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def enroll(self, device, cert_der):
        with self.connect() as db:
            db.execute('INSERT INTO devices(id,fingerprint) VALUES (?,?)', (device,fingerprint(cert_der)))

    def revoke(self, device):
        with self.connect() as db:
            db.execute('UPDATE devices SET active=0 WHERE id=?', (device,))

    def ingest(self, cert_der, payload):
        if not isinstance(payload, dict) or set(payload) != {'seq','temperature','humidity'}:
            raise ValueError('Expected seq, temperature and humidity')
        seq, temp, humidity = (payload[k] for k in ('seq','temperature','humidity'))
        if type(seq) is not int or not 1 <= seq < 2**63:
            raise ValueError('Invalid sequence')
        for val, lo, hi in ((temp,-80,100),(humidity,0,100)):
            if type(val) not in (int,float) or not lo <= val <= hi or not math.isfinite(val):
                raise ValueError('Invalid measurement')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            device = db.execute('SELECT * FROM devices WHERE fingerprint=? AND active=1',(fingerprint(cert_der),)).fetchone()
            if device is None:
                raise PermissionError('Device not enrolled or revoked')
            if seq <= device['last_seq']:
                raise ValueError('Duplicate or out-of-order sequence')
            alert = int(temp > 45 or humidity > 90)
            db.execute('INSERT INTO readings(device,seq,temperature,humidity,alert,time) VALUES (?,?,?,?,?,?)',
                       (device['id'],seq,temp,humidity,alert,datetime.now(timezone.utc).isoformat()))
            db.execute('UPDATE devices SET last_seq=? WHERE id=?',(seq,device['id']))
        return {'device':device['id'],'seq':seq,'alert':bool(alert)}

    def overview(self):
        with self.connect() as db:
            return {'devices':[dict(r) for r in db.execute('SELECT id,active,last_seq FROM devices ORDER BY id')],
                    'readings':[dict(r) for r in db.execute('SELECT * FROM readings ORDER BY id DESC LIMIT 100')]}


def sign_firmware(private_key, firmware):
    return private_key.sign(firmware)


def verify_firmware(public_key, firmware, signature):
    try:
        public_key.verify(signature, firmware)
        return True
    except InvalidSignature:
        return False
