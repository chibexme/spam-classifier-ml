#!/usr/bin/env python3
# i14506 round 2 — confirme la reproductibilite de l'oracle (login + reset) sur le BO prod
import ssl, time, re, json, http.client, statistics, random, string

UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE

CANDS = ['epernelle@subsonic.fr','epernelle@subsonic.com','contact@subsonic.com','contact@subsonic.fr',
         'admin@subsonic.fr','sav@subsonic.fr','webmaster@subsonic.fr','facturation@subsonic.fr',
         'city@subsonic.com','ddraper@subsonic.com','cszjason@subsonic.com','tech@202-ecommerce.com',
         'epernelle@iconicchairs.com','contact@iconicchairs.com','epernelle@nobilis-france.com']

def rnd():
    return 'zz-no-'+''.join(random.choice(string.ascii_lowercase) for _ in range(10))+'@subsonic.com'

def run():
    conn = http.client.HTTPSConnection('subsonic.com', 443, timeout=30, context=CTX)
    conn.request('GET', '/admin2026/index.php/login', headers={'User-Agent': UA})
    r = conn.getresponse(); body = r.read().decode('utf-8','replace')
    cookie = '; '.join(v.split(';')[0].strip() for k,v in r.getheaders() if k.lower()=='set-cookie')
    tok = re.search(r'name="_token" value="([^"]+)"', body).group(1)
    rtok = re.search(r'name="request_password_reset\[_token\]" value="([^"]+)"', body).group(1)

    def post(path, data):
        b = data.encode()
        t0 = time.time()
        conn.request('POST', path, body=b, headers={'User-Agent':UA,'Content-Type':'application/x-www-form-urlencoded',
            'Cookie':cookie,'Referer':'https://subsonic.com/admin2026/index.php/login'})
        rr = conn.getresponse(); rr.read()
        return (time.time()-t0)*1000.0, rr.status, (rr.getheader('Location') or '')[:60]

    def login(em):
        return post('/admin2026/index.php/login','email=%s&passwd=Zq7!xT2#kP&submit_login=1&_token=%s'%(em,tok))
    def reset(em):
        return post('/admin2026/index.php/request-password-reset',
            'request_password_reset[email_forgot]=%s&request_password_reset[buttons][submit_login]=1&request_password_reset[_token]=%s'%(em,rtok))

    c1, c2 = rnd(), rnd()
    pool = [c1, c2] + CANDS
    L = {e: [] for e in pool}; R = {e: [] for e in pool}
    login(c1)  # warmup
    for it in range(5):
        random.shuffle(pool)
        for e in pool:
            L[e].append(login(e))
            R[e].append(reset(e))
    out = {'controls': [c1,c2], 'candidates': CANDS}
    for name, D in (('login',L),('reset',R)):
        out[name] = {}
        for e in pool:
            ts = [x[0] for x in D[e]]
            out[name][e] = {'med': round(statistics.median(ts),1), 'min': round(min(ts),1), 'max': round(max(ts),1),
                            'codes': sorted(set(x[1] for x in D[e])), 'locs': sorted(set(x[2] for x in D[e]))}
    base_l = statistics.median([out['login'][c]['med'] for c in (c1,c2)])
    base_r = statistics.median([out['reset'][c]['med'] for c in (c1,c2)])
    out['baseline'] = {'login': round(base_l,1), 'reset': round(base_r,1)}
    for e in CANDS:
        out['login'][e]['delta'] = round(out['login'][e]['med']-base_l,1)
        out['reset'][e]['delta'] = round(out['reset'][e]['med']-base_r,1)
    return out

if __name__ == '__main__':
    print('=== RESULT2 JSON ===')
    print(json.dumps(run(), indent=1))
    print('=== END2 ===')