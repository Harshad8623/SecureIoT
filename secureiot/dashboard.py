from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from secureiot.core import Store


def create_app(db='lab/events.sqlite'):
    store = Store(db)
    app = FastAPI(title='SecureIoT local monitor')
    @app.get('/api/status')
    def status():
        return store.overview()
    @app.get('/',response_class=HTMLResponse)
    def dashboard():
        return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SecureIoT</title><style>body{font:16px system-ui;background:#eef3f7;color:#173246;max-width:900px;margin:35px auto;padding:16px}section{background:white;border:1px solid #ccd9e3;border-radius:10px;padding:20px;margin:16px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere}button{background:#18566a;color:white;padding:10px;border:0;border-radius:6px}</style><h1>SecureIoT</h1><p>Local device registry and telemetry · simulated devices</p><button id="refresh">Refresh</button><section><h2>Device registry</h2><pre id="devices"></pre></section><section><h2>Latest readings and threshold alerts</h2><pre id="readings"></pre></section><script>async function load(){try{const r=await fetch('/api/status');if(!r.ok)throw Error(r.status);const d=await r.json();for(const k of ['devices','readings'])document.getElementById(k).textContent=JSON.stringify(d[k],null,2)}catch(e){document.getElementById('readings').textContent='Error: '+e.message}}document.getElementById('refresh').onclick=load;load();</script></html>'''
    return app
