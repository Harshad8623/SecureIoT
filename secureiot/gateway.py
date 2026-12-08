"""Loopback HTTPS gateway: TLS verifies the peer; registry authorizes it."""
import http.client
import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def server(store, pki, port=8443):
    pki = Path(pki)
    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, data):
            body = json.dumps(data).encode()
            self.send_response(status); self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)

        def do_POST(self):
            if self.path != '/telemetry':
                self.reply(404,{'error':'Unknown endpoint'}); return
            try:
                length = int(self.headers.get('Content-Length','0'))
                if not 0 < length <= 4096:
                    raise ValueError('Invalid body length')
                payload = json.loads(self.rfile.read(length))
                result = store.ingest(self.connection.getpeercert(binary_form=True),payload)
                self.reply(201,result)
            except PermissionError as exc:
                self.reply(403,{'error':str(exc)})
            except (ValueError,UnicodeError,OverflowError) as exc:
                self.reply(400,{'error':str(exc)})

    httpd = ThreadingHTTPServer(('127.0.0.1',port),Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pki/'server.pem',pki/'server.key'); ctx.load_verify_locations(pki/'ca.pem')
    ctx.verify_mode = ssl.CERT_REQUIRED
    httpd.socket = ctx.wrap_socket(httpd.socket,server_side=True)
    return httpd


def send(pki, device, port, payload):
    pki = Path(pki)
    ctx = ssl.create_default_context(cafile=str(pki/'ca.pem')); ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    if device is not None:
        ctx.load_cert_chain(pki/f'{device}.pem',pki/f'{device}.key')
    connection = http.client.HTTPSConnection('localhost',port,context=ctx,timeout=5)
    try:
        connection.request('POST','/telemetry',json.dumps(payload),{'Content-Type':'application/json'})
        response=connection.getresponse(); return response.status,json.loads(response.read())
    finally:
        connection.close()
