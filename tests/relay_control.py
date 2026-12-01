#!/usr/bin/env python3
"""Exercise the real RPCN TLS listener using temporary data and synthetic identities."""
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
ROOT=Path(__file__).resolve().parents[1]

def exact(s,n):
    data=b''
    while len(data)<n:
        chunk=s.recv(n-len(data))
        if not chunk: raise EOFError()
        data+=chunk
    return data

def packet(s):
    header=exact(s,15)
    kind,command,length,request=struct.unpack('<BHIQ',header)
    assert 15<=length<=8192
    return kind,command,request,exact(s,length-15)

def main():
    for enabled in (False,True):
        with tempfile.TemporaryDirectory(prefix='rpcn-control-') as directory:
            tmp=Path(directory)
            for cfg in ROOT.glob('*.cfg'): shutil.copy2(cfg,tmp/cfg.name)
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(tmp/'key.pem'),'-out',str(tmp/'cert.pem'),'-subj','/CN=localhost','-days','1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            with socket.socket() as s:
                s.bind(('127.0.0.1',0));port=s.getsockname()[1]
            config=(ROOT/'rpcn.cfg').read_text().replace('Host=0.0.0.0','Host=127.0.0.2').replace('HostIPv6=::','HostIPv6=invalid').replace('Port=31313',f'Port={port}')
            if enabled: config+='\nrelay_udp_bind=127.0.0.2:0\nrelay_udp_public_host=relay.example\nrelay_udp_public_port=3659\n'
            (tmp/'rpcn.cfg').write_text(config)
            with (tmp/'server.log').open('w+') as log:
                proc=subprocess.Popen([str(ROOT/'target/debug/rpcn')],cwd=tmp,stdout=log,stderr=log)
                try:
                    deadline=time.monotonic()+10
                    while True:
                        try:
                            with socket.create_connection(('127.0.0.2',port),timeout=.2): break
                        except OSError:
                            if proc.poll() is not None or time.monotonic()>deadline:
                                log.seek(0);raise AssertionError(log.read())
                            time.sleep(.05)
                    for offer in (False,True):
                        ctx=ssl.create_default_context(cafile=str(tmp/'cert.pem'))
                        if offer: ctx.set_alpn_protocols(['rpcn-relay/1'])
                        with ctx.wrap_socket(socket.create_connection(('127.0.0.2',port),timeout=2),server_hostname='localhost') as s:
                            negotiated=enabled and offer
                            assert s.selected_alpn_protocol()==('rpcn-relay/1' if negotiated else None)
                            assert packet(s)==(3,0,0,struct.pack('<I',34)+(b'RLY1\x01\x00\x01\x00' if negotiated else b''))
                            body=b'NPUB30154_00'+struct.pack('<Q',1)
                            s.sendall(struct.pack('<BHIQ',0,0x7000,15+len(body),1)+body)
                            assert packet(s)==(1,0x7000,1,b'\x01')
                finally:
                    proc.terminate()
                    try: proc.wait(timeout=5)
                    except subprocess.TimeoutExpired: proc.kill();proc.wait()
    print('PASS: real stock/extension TLS negotiation and unauthenticated allocation rejection')
if __name__=='__main__': main()
