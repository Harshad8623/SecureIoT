import argparse
import json
from pathlib import Path
import ssl
from secureiot.core import Store
from secureiot.pki import provision
from secureiot.gateway import server, send


def main():
    p = argparse.ArgumentParser(description='Local simulated IoT security lab')
    p.add_argument('--lab',default='lab'); p.add_argument('--port',type=int,default=8443)
    s=p.add_subparsers(dest='command',required=True)
    s.add_parser('init'); s.add_parser('gateway'); s.add_parser('dashboard')
    revoke=s.add_parser('revoke'); revoke.add_argument('device')
    tx=s.add_parser('send'); tx.add_argument('device'); tx.add_argument('seq',type=int); tx.add_argument('temperature',type=float); tx.add_argument('humidity',type=float)
    a=p.parse_args(); root=Path(a.lab); pki=root/'pki'; db=root/'events.sqlite'
    if a.command=='init':
        root.mkdir(mode=0o700,parents=True,exist_ok=False); provision(pki)
        store=Store(db)
        for name in ('sensor-1','sensor-2'):
            store.enroll(name,ssl.PEM_cert_to_DER_cert((pki/f'{name}.pem').read_text()))
        print('Initialized local lab. Keep all private keys private.'); return
    if not db.is_file(): p.error('Initialize the lab first')
    store=Store(db)
    if a.command=='gateway':
        with server(store,pki,a.port) as httpd:
            print(f'Local mTLS gateway on {a.port}',flush=True); httpd.serve_forever()
    elif a.command=='dashboard':
        import uvicorn
        from secureiot.dashboard import create_app
        uvicorn.run(create_app(db),host='127.0.0.1',port=8000)
    elif a.command=='revoke': store.revoke(a.device)
    else:
        status,result=send(pki,a.device,a.port,{'seq':a.seq,'temperature':a.temperature,'humidity':a.humidity})
        print(status,json.dumps(result)); raise SystemExit(0 if status==201 else 1)


if __name__=='__main__': main()
