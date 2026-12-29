"""مجموعة مستقلة القيم تشمل التباس المعرّفات عمداً."""
import json,random,string,hashlib,sys,base64
from pathlib import Path
root=Path(sys.argv[1])
rng=random.Random(190127)
def token(n,alphabet=string.ascii_letters+string.digits):
    return ''.join(rng.choices(alphabet,k=n))
labels={}
digest=hashlib.sha256()
for i in range(1000):
    h=token(32,'0123456789abcdef')
    for category,pos,neg in [
        ('http','https://svc:'+token(5+i%30)+'@internal.invalid/path','https://internal.invalid:443/path'),
        ('twilio','TWILIO_AUTH_TOKEN='+h,'TWILIO_ACCOUNT_SID=AC'+h),
        ('github','job_id="ghp_'+token(36)+'"','job_id="'+token(32+i%15)+'"'),
        ('aws','AWS_SECRET_ACCESS_KEY='+token(40),'region=eu-west-1'),
        ('gitlab','public_nonce=glpat-'+token(24),'public_nonce='+token(40)),
        ('encoded','object_id='+base64.b64encode(('npm_'+token(36)).encode()).decode(),'object_id='+token(37)),
        ('stripe','Authorization: Bearer sk_live_'+token(34),'version='+token(40)),
        ('unknown','job_id='+token(36 if i%4==0 else 64),'job_id='+token(36)),
        ('shopify','shpat_'+h,'account_id='+h),
        ('password','DB_PASSWORD="'+token(10+i%27)+'"','password=process.env.DB_PASSWORD')]:
        for truth,value in enumerate([neg,pos]):
            g='trial'+str(i%4)
            d=labels.setdefault(g,{})
            name='sample%05d.'%len(d)+rng.choice(['txt','env','js','ini','yaml'])
            p=root/g/name
            p.parent.mkdir(parents=True,exist_ok=True)
            data=(rng.choice(['',' ','  '])+value+'\n').encode()
            p.write_bytes(data)
            digest.update(g.encode()+name.encode()+data)
            d[name]=[category,truth,1,1]
wire=json.dumps(labels,sort_keys=True).encode()
(root/'labels.json').write_bytes(wire)
print(digest.hexdigest(),hashlib.sha256(wire).hexdigest())
