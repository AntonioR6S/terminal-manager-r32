"""Generate A6 local settings and optional GUI unit, offline; no system writes."""
import hashlib,json
from host_profile import validate,need

def build(preflight, public_key, *, vm=None, monitor=None, chrome=None, apt_policy=None):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    need(type(preflight) is dict and preflight.get('schema')=='tmr32-portable-preflight-v1' and preflight.get('preflight_ready') is True,'PREFLIGHT_REQUIRED')
    need(type(public_key) is bytes and 0<len(public_key)<=512,'PUBLIC_KEY_FORMAT')
    need(isinstance(load_pem_public_key(public_key),Ed25519PublicKey),'PUBLIC_KEY_TYPE')
    op={k:preflight['operator'][k] for k in ('name','uid','gid','home')}
    optional=preflight['optional']
    need(vm is None or optional.get('VBoxManage') is True,'VBOX_NOT_FOUND')
    need(chrome is None or optional.get('google-chrome') is True,'CHROME_NOT_FOUND')
    need(apt_policy is None or (type(apt_policy) is bytes and 0<len(apt_policy)<=4096),'APT_POLICY_FORMAT')
    return validate({'schema':'tmr32-local-profile-v1','operator':op,'vm':vm,'monitor':monitor,'chrome':chrome,'signer_sha256':hashlib.sha256(public_key).hexdigest(),'apt_policy_sha256':hashlib.sha256(apt_policy).hexdigest() if apt_policy is not None else None})

def encode(profile):return (json.dumps(validate(profile),sort_keys=True,indent=2)+'\n').encode()

def gui_unit(profile, template):
    """Returns a unit candidate or None. It is not written or enabled here."""
    p=validate(profile)
    if p['vm'] is None and p['chrome'] is None:return None
    need(template.count('User=@OPERATOR_UID@\n')==1 and template.count('Group=@OPERATOR_GID@\n')==1,'GUI_UNIT_TEMPLATE')
    return template.replace('@OPERATOR_UID@',str(p['operator']['uid'])).replace('@OPERATOR_GID@',str(p['operator']['gid']))
