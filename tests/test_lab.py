import ssl
import threading
import pytest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from secureiot.core import Store, sign_firmware, verify_firmware
from secureiot.pki import provision
from secureiot.gateway import server,send
from secureiot.dashboard import create_app


@pytest.fixture
def lab(tmp_path):
    pki=tmp_path/'pki'; provision(pki)
    store=Store(tmp_path/'events.sqlite')
    store.enroll('sensor-1',ssl.PEM_cert_to_DER_cert((pki/'sensor-1.pem').read_text()))
    httpd=server(store,pki,0); thread=threading.Thread(target=httpd.serve_forever,daemon=True); thread.start()
    try: yield store,pki,httpd.server_port
    finally: httpd.shutdown(); httpd.server_close(); thread.join()


def payload(seq=1,temp=24): return {'seq':seq,'temperature':temp,'humidity':50}


def test_enrolled(lab):
    _,pki,port=lab
    assert send(pki,'sensor-1',port,payload())[0]==201


def test_unregistered(lab):
    _,pki,port=lab
    assert send(pki,'unregistered',port,payload())[0]==403


def test_missing_certificate(lab):
    _,pki,port=lab
    with pytest.raises((ssl.SSLError,ConnectionResetError)): send(pki,None,port,payload())


def test_replay(lab):
    _,pki,port=lab
    assert send(pki,'sensor-1',port,payload(2))[0]==201
    assert send(pki,'sensor-1',port,payload(2))[0]==400
    assert send(pki,'sensor-1',port,payload(1))[0]==400


def test_revocation(lab):
    store,pki,port=lab; store.revoke('sensor-1')
    assert send(pki,'sensor-1',port,payload())[0]==403


def test_validation(lab):
    _,pki,port=lab
    assert send(pki,'sensor-1',port,payload(temp=101))[0]==400


def test_alert_and_dashboard(lab):
    store,pki,port=lab
    assert send(pki,'sensor-1',port,payload(temp=50))[1]['alert']
    c=TestClient(create_app(store.path))
    assert c.get('/').status_code==200
    assert c.get('/api/status').json()['readings'][0]['alert']==1


def test_firmware_signature():
    key=Ed25519PrivateKey.generate(); data=b'simulated firmware'; sig=sign_firmware(key,data)
    assert verify_firmware(key.public_key(),data,sig)
    assert not verify_firmware(key.public_key(),data+b'changed',sig)
    assert not verify_firmware(Ed25519PrivateKey.generate().public_key(),data,sig)
