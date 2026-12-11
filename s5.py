import socket,select,threading,struct
BIND=('127.0.0.1',1080)
def pipe(a,b):
    try:
        while True:
            r,_,_=select.select([a,b],[],[],120)
            if not r: break
            for s in r:
                d=s.recv(65536)
                if not d: return
                (b if s is a else a).sendall(d)
    except Exception: pass
    finally:
        for x in (a,b):
            try: x.close()
            except: pass
def handle(c):
    try:
        c.settimeout(30); g=c.recv(262)
        if not g or g[0]!=5: c.close(); return
        c.sendall(b'\x05\x00'); r=c.recv(262)
        if len(r)<7 or r[1]!=1: c.close(); return
        atyp=r[3]
        if atyp==1: host=socket.inet_ntoa(r[4:8]); port=struct.unpack('!H',r[8:10])[0]
        elif atyp==3:
            ln=r[4]; host=r[5:5+ln].decode('utf-8','replace'); port=struct.unpack('!H',r[5+ln:7+ln])[0]
        elif atyp==4: host=socket.inet_ntop(socket.AF_INET6,r[4:20]); port=struct.unpack('!H',r[20:22])[0]
        else: c.close(); return
        c.settimeout(None)
        try: u=socket.create_connection((host,port),timeout=25)
        except Exception: c.sendall(b'\x05\x05\x00\x01'+b'\x00'*6); c.close(); return
        c.sendall(b'\x05\x00\x00\x01'+b'\x00'*6); pipe(c,u)
    except Exception:
        try: c.close()
        except: pass
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(BIND); s.listen(128)
print('SOCKS5 up',BIND,flush=True)
while True:
    c,_=s.accept(); threading.Thread(target=handle,args=(c,),daemon=True).start()
