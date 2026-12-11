import socket, ssl, time, sys
IP='57.128.124.17'
CTX=ssl.create_default_context(); CTX.check_hostname=False; CTX.verify_mode=ssl.CERT_NONE
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'
def req(host,path,timeout=25):
    h={'Host':host,'User-Agent':UA,'Accept':'*/*','Accept-Encoding':'identity','Connection':'close'}
    raw='GET %s HTTP/1.1\r\n'%path+''.join('%s: %s\r\n'%(k,v) for k,v in h.items())+'\r\n'
    t0=time.time()
    try:
        so=socket.create_connection((IP,443),timeout=timeout); ss=CTX.wrap_socket(so,server_hostname=host)
        ss.sendall(raw.encode()); buf=b''
        while True:
            try: c=ss.recv(65536)
            except socket.timeout: break
            if not c: break
            buf+=c
            if len(buf)>2000000: break
        ss.close()
    except Exception as e:
        return (-1,0,'EXC:%s'%e,time.time()-t0)
    dt=time.time()-t0
    txt=buf.decode('utf-8','replace'); hd,_,bod=txt.partition('\r\n\r\n')
    lines=hd.split('\r\n'); parts=lines[0].split()
    code=int(parts[1]) if len(parts)>1 and parts[1].isdigit() else 0
    loc=''
    for l in lines[1:]:
        if l.lower().startswith('location:'): loc=l.split(':',1)[1].strip()
    return (code,len(bod),('LOC:'+loc) if loc else '',dt,bod)
def main():
    host=sys.argv[1]
    paths=[l.strip() for l in open('paths.txt') if l.strip()]
    print('HOST',host,flush=True)
    for p in paths:
        r=req(host,p)
        if len(r)==5:
            code,ln,extra,dt,bod=r
            prev=bod[:160].decode('utf-8','replace').replace('\n',' ').replace('\r',' ')
            print('R %-4s %-8s %-60s %.2fs | %s'%(code,ln,extra,dt,prev),flush=True)
        else:
            code,ln,extra,dt=r
            print('R %-4s %-8s %-60s %.2fs'%(code,ln,extra,dt),flush=True)
        time.sleep(0.4)
main()
