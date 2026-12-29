"""توليد مستقل عن المحرك مع تثبيت المحتوى والتصنيفات."""
import base64, hashlib, json, random, string, sys
from pathlib import Path

root = Path(sys.argv[1])
rng = random.Random(9138827)
letters = string.ascii_letters + string.digits
labels = {}
digest = hashlib.sha256()

def token(n, alphabet=letters):
    return ''.join(rng.choices(alphabet,k=n))

for i in range(1000):
    h = token(32,'0123456789abcdef')
    basic = base64.b64encode(('user'+str(i)+':'+token(5+i%22)).encode()).decode()
    for k,pos,neg in [
        ('mailgun','key-'+h,'key-'+h[:21]),
        ('shopify',rng.choice(['shpat_','shpca_','shppa_'])+h,'shop_id='+h),
        ('twilio','TWILIO_AUTH_TOKEN='+h,'account_sid=AC'+h),
        ('square','sq0csp-'+token(43,letters+'_-'),'location_id='+token(13)),
        ('basic','Authorization: Basic '+basic,'Basic '+base64.b64encode(token(9).encode()).decode()),
        ('github','ghp_'+token(36),'object_id='+token(32+i%19)),
        ('bearer','Authorization: Bearer '+token(8+i%47),'display caption bearer '+token(8+i%6)),
        ('linear','lin_api_'+token(40),'public_nonce='+token(37)),
        ('stripe','sk_live_'+token(30),'checksum='+h+h),
        ('aws','AKIA'+token(16,string.ascii_uppercase+string.digits),'request_id='+token(44))
    ]:
        for truth,value in enumerate([neg,pos]):
            group='fresh'+str(i%4)
            rows=labels.setdefault(group,{})
            name='f%05d.'%len(rows)+rng.choice(['txt','env','py','js','yaml'])
            path=root/group/name
            path.parent.mkdir(exist_ok=True,parents=True)
            wire=(' '*rng.randrange(4)+value+'\n').encode()
            path.write_bytes(wire)
            digest.update(group.encode()+name.encode()+wire)
            rows[name]=[k,truth,1,1]
wire=json.dumps(labels,sort_keys=True).encode()
(root/'labels.json').write_bytes(wire)
print(digest.hexdigest(),hashlib.sha256(wire).hexdigest())
for i in range(32):
    p=root/'project'/('src%03d.txt'%i)
    p.parent.mkdir(exist_ok=True)
    p.write_bytes((b'normal source line'.ljust(63)+b'\n')*16383+('ghp_'+token(36)).ljust(63).encode()+b'\n')
