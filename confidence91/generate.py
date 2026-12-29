"""عينة اصطناعية جديدة تتضمن أزواجاً متشابهة لا يمكن فصلها بالاسم وحده."""
import hashlib,json,random,string,sys,base64
from pathlib import Path

rng=random.Random(319071)
root=Path(sys.argv[1])
alphabet=string.ascii_letters+string.digits
def token(n,chars=alphabet):
    return ''.join(rng.choices(chars,k=n))

labels={}
for i in range(1000):
    field=rng.choice(['job_id','object_id','public_nonce'])
    length=rng.randrange(32,73)
    h=token(32,'0123456789abcdef')
    rows=[
        ('opaque',field+'='+token(length),field+'='+token(length)),
        ('github',field+'=ghp_'+token(36),'sha256='+h+h),
        ('shopify','shpat_'+h,'shop_id='+h),
        ('twilio','TWILIO_AUTH_TOKEN='+h,'account_sid=AC'+h),
        ('basic','Authorization: Basic '+base64.b64encode(('u:'+token(i%18+4)).encode()).decode(),'Basic '+token(7)),
        ('bearer','Authorization: Bearer '+token(10+i%32),'public label bearer '+token(11)),
        ('password','password="'+token(i%20+8)+'"','password=process.env.PASSWORD'),
        ('stripe','sk_live_'+token(36),'checksum='+h),
        ('aws','AKIA'+token(16,string.ascii_uppercase+string.digits),'account_id='+str(100000000000+i)),
        ('encoded',field+'='+base64.b64encode(('glpat-'+token(28)).encode()).decode(),'build_id='+token(36))]
    rng.shuffle(rows)
    for category,pos,neg in rows:
        for truth,value in enumerate([neg,pos]):
            group='blind'+str(i%4)
            mapping=labels.setdefault(group,{})
            name='b%05d.'%len(mapping)+rng.choice(['env','ini','txt','js','yaml'])
            p=root/group/name
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes((' '*rng.randrange(4)+value+'\n').encode())
            mapping[name]=[category,truth,1,1]
wire=json.dumps(labels,sort_keys=True).encode()
(root/'labels.json').write_bytes(wire)
digest=hashlib.sha256()
for g in sorted(labels):
    for name in sorted(labels[g]):
        digest.update(g.encode()+name.encode()+(root/g/name).read_bytes())
print(digest.hexdigest(),hashlib.sha256(wire).hexdigest())
