#!/usr/bin/env python3
import sys, json, time, ssl, socket, re
from urllib.parse import quote
IP='57.128.124.17'; PROD='subsonic.com'
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'
ERR=re.compile(r'(SQLSTATE|You have an error|mysqli|SQL syntax|Fatal error|Uncaught|Doctrine|PDOException|Duplicate entry|doesn.t exist|XPATH syntax|Warning:)',re.I)
def http(meth,path,body=None,hdrs=None,timeout=25):
    t0=time.time(); data=body.encode() if isinstance(body,str) else (body or b'')
    h={'Host':PROD,'User-Agent':UA,'Accept':'text/html,application/json,*/*','Accept-Encoding':'identity','Connection':'close'}
    if body is not None:
        h['Content-Type']='application/x-www-form-urlencoded'; h['Content-Length']=str(len(data))
    for k,v in (hdrs or {}).items(): h[k]=v
    req=('%s %s HTTP/1.1\r\n'%(meth,path))+''.join('%s: %s\r\n'%(k,v) for k,v in h.items())+'\r\n'
    code=-1; loc=''; txt=''; err=''
    try:
        sock=socket.create_connection((IP,443),timeout=timeout)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        ctx.set_alpn_protocols(['http/1.1'])
        s=ctx.wrap_socket(sock,server_hostname=PROD); s.sendall(req.encode()+data)
        buf=b''
        while True:
            ch=s.recv(65536)
            if not ch: break
            buf+=ch
            if len(buf)>3300000: break
        s.close()
        head,_,rest=buf.partition(b'\r\n\r\n'); lines=head.decode('latin-1').split('\r\n')
        mm=re.match(r'HTTP/\d\.\d (\d+)',lines[0] if lines else ''); code=int(mm.group(1)) if mm else -1
        hl='\n'.join(lines).lower()
        for ln in lines[1:]:
            if ln.lower().startswith('location:'): loc=ln.split(':',1)[1].strip()
        if 'transfer-encoding: chunked' in hl:
            out=b''; p=rest
            while True:
                i=p.find(b'\r\n')
                if i<0: break
                try: n=int(p[:i].split(b';')[0],16)
                except: break
                if n==0: break
                out+=p[i+2:i+2+n]; p=p[i+2+n+2:]
            rest=out
        txt=rest.decode('utf-8','replace')
    except Exception as e: err=str(e)[:80]
    return code,txt,time.time()-t0,loc,err

def show(label,code,txt,el,loc='',err='',maxlen=1500):
    marks=sorted(set(x.group(0)[:26] for x in ERR.finditer(txt)))[:5]
    print(json.dumps({'L':label,'code':code,'len':len(txt),'sec':round(el,2),'loc':loc[:90],'marks':marks,'err':err}))
    if txt: print('---BODY['+label+']---'); print(txt[:maxlen].replace('\r',''))
    print('---END['+label+']---')

code,txt,el,loc,err=http('GET','/fr/7-chaises-gaming')
show('prodpage',code,txt,el,loc,err,maxlen=0)
# locate customization form section
i=txt.lower().find('customization')
if i>=0:
    seg=txt[max(0,i-2500):i+4000]
    print('===CUSTOM_SEG===')
    print(seg.replace('\r',''))
    print('===END_CUSTOM===')
    # form actions
    for m in re.finditer(r'<form[^>]*>',txt,re.I):
        if 'custom' in m.group(0).lower() or 'cart' in m.group(0).lower(): print('FORM:',m.group(0)[:300])
    for m in re.finditer(r'<input[^>]*(customiz|upload|file)[^>]*>',txt,re.I): print('INP:',m.group(0)[:300])

code,txt,el,loc,err=http('GET','/index.php?fc=module&module=phcompatlogos&controller=render&ajax=1&ids=890')
show('phcompat',code,txt,el,loc,err,maxlen=800)
code,txt,el,loc,err=http('GET','/module/productcomments/CommentGrade?id_products[]=890')
show('pcGrade',code,txt,el,loc,err,maxlen=800)
code,txt,el,loc,err=http('GET',"/module/productcomments/CommentGrade?id_products[]=890'")
show('pcGrade_q',code,txt,el,loc,err,maxlen=400)
print('=== END d ===')
