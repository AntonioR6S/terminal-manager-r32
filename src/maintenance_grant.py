"""Offline grant verification, not a deployed authorization service.
Replay reservation must be durable and root-owned in the future broker.
"""
import hashlib,re,subprocess,tempfile
from pathlib import Path
from maintenance_policy import canonical,plan_digest,validate_plan,Denied
HEX64=re.compile(r'[0-9a-f]{64}\Z')
HEX128=re.compile(r'[0-9a-f]{128}\Z')
BOOT=re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
from host_profile import current
HISTORICAL_PUBLIC_SHA=current()['signer_sha256']

def check_grant(grant,plan,nonce,boot_id,now):
    fields={'schema','action','plan_sha256','nonce','boot_id','issued_at','expires_at'}
    if type(grant) is not dict or set(grant)!=fields: raise Denied('INVALID_GRANT')
    a=validate_plan(plan)
    if a.apply is None: raise Denied('READ_ONLY_ACTION')
    if type(nonce) is not str or not HEX64.fullmatch(nonce) or type(boot_id) is not str or not BOOT.fullmatch(boot_id): raise Denied('INVALID_CHALLENGE')
    if grant['schema']!='tmr32-a5-effect-v1' or grant['action']!=plan['action'] or grant['plan_sha256']!=plan_digest(plan) or grant['nonce']!=nonce or grant['boot_id']!=boot_id: raise Denied('GRANT_BINDING')
    i,e=grant['issued_at'],grant['expires_at']
    if any(type(x) is not int for x in (i,e,now)) or not i<=now<=e or not 1<=e-i<=300: raise Denied('GRANT_EXPIRED_OR_INVALID')
    return canonical(grant)

def verify(grant,signature,plan,nonce,boot_id,now,public_key,*,expected_public_sha=HISTORICAL_PUBLIC_SHA):
    raw=check_grant(grant,plan,nonce,boot_id,now)
    if type(public_key) is not bytes or not 0<len(public_key)<=512 or hashlib.sha256(public_key).hexdigest()!=expected_public_sha: raise Denied('PUBLIC_KEY_PIN')
    if type(signature) is not str or not HEX128.fullmatch(signature): raise Denied('INVALID_SIGNATURE')
    with tempfile.TemporaryDirectory(prefix='tmr32-a5-verify-') as d:
        p=Path(d)
        (p/'pub').write_bytes(public_key);(p/'grant').write_bytes(raw);(p/'sig').write_bytes(bytes.fromhex(signature))
        r=subprocess.run(['/usr/bin/openssl','pkeyutl','-verify','-pubin','-inkey',str(p/'pub'),'-rawin','-in',str(p/'grant'),'-sigfile',str(p/'sig')],env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,check=False)
        if r.returncode!=0: raise Denied('SIGNATURE_INVALID')
    return {'verified':True,'nonce':nonce,'plan_sha256':grant['plan_sha256']}
