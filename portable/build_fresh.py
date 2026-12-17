#!/usr/bin/python3
"""Assemble fresh-host core and fixed unit files. No system changes or credentials.
Intentionally does not pretend a new host has the historical R3.2 authority.
"""
import argparse, ast, hashlib, json, shutil, sys, subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
sys.path.insert(0,str(ROOT))
from host_profile import validate
from profile_builder import encode
# Keep the portable source tree independent of historical G111/C archives.
A6_FILES=('broker.py','chrome_contract.py','diagnostic_contract.py','gui_agent.py',
          'gui_client.py','maintenance_grant.py','maintenance_policy.py','mcp_adapter.py',
          'migration_actions.py','profile_contract.py','host_profile.py','standing_policy.py','operator_approval.py','smart_summary.py')
# Optional effects use only the operator-selected local signed profile.
PROVIDERS=('system_resources','system_info','diagnostic_hardware','hardware_health','hardware_safe','diagnostic_processes','performance_diagnostics','performance_safe','network_extended_diagnostics','diagnostic_services','services_safe','system_errors')
UNIT_NAMES=('tmr32-a5-maintenance.service','tmr32-a5-maintenance.socket')
def require(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def manifest(root):return {p.relative_to(root).as_posix():sha(p.read_bytes()) for p in sorted(root.rglob('*')) if p.is_file()}
def build(out,profile,key):
    out=Path(out);profile=validate(profile)
    require(profile['apt_policy_sha256'] is None,'APT_POLICY_NOT_IMPLEMENTED')
    require(type(key) is bytes and sha(key)==profile['signer_sha256'],'KEY_PIN')
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    require(isinstance(load_pem_public_key(key),Ed25519PublicKey),'ED25519_REQUIRED')
    require(not out.exists(),'OUTPUT_EXISTS');out.mkdir()
    broker=out/'broker';front=out/'frontend';units=out/'units'
    for d in (broker,front,units):d.mkdir()
    for n in A6_FILES:shutil.copyfile(ROOT/'src'/n,broker/n)
    shutil.copyfile(ROOT/'portable/local_policy.py',broker/'local_policy.py')
    shutil.copyfile(ROOT/'portable/providers/system_errors.py',broker/'system_errors.py')
    (broker/'host-settings.json').write_bytes(encode(profile));(broker/'deployment-public.pem').write_bytes(key)
    shutil.copyfile(ROOT/'portable/frontend.py',front/'frontend.py')
    shutil.copyfile(ROOT/'recipe/registry.py',front/'registry.py')
    shutil.copyfile(ROOT/'src/mcp_adapter.py',front/'mcp_adapter.py')
    for n in ('transport.py','configure_transport.py','mcp-frontend'):shutil.copyfile(ROOT/'portable'/n,front/n)
    shutil.copyfile(ROOT/'portable/tmr32-portable.service',units/'tmr32-portable.service')
    provider_root=ROOT/'providers' if (ROOT/'providers').is_dir() else ROOT/'recovered/c_fix3/source/ingress'
    unit_root=ROOT/'units' if (ROOT/'units').is_dir() else ROOT/'recovered/a6/src/units.example'
    for n in PROVIDERS:
        # These two reviewed providers use the portable service aliases.
        source=ROOT/'portable/providers' if n in ('diagnostic_services','services_safe','system_errors') else provider_root
        shutil.copyfile(source/(n+'.py'),front/(n+'.py'))
    for n in UNIT_NAMES:shutil.copyfile(unit_root/n,units/n)
    template=(ROOT/'portable/tmr32-a6-gui.service').read_text()
    unit=template.replace('@OPERATOR_UID@',str(profile['operator']['uid'])).replace('@OPERATOR_GID@',str(profile['operator']['gid']))
    (units/'tmr32-a6-gui.service').write_text(unit)
    for n in ('tmr32-a6-gui.socket','tmr32-portable-history.service','tmr32-portable-history.timer'):shutil.copyfile(ROOT/'portable'/n,units/n)
    # Reuse broker's existing socket identity and fixed paths, but no old account IDs.
    # The optional GUI agent runs as the locally selected operator, separately
    # from the root broker; the optional transport runs only as tmr32diag.
    for p in out.rglob('*.py'):ast.parse(p.read_text(),filename=str(p))
    meta={'schema':'tmr32-fresh-core-v1','deployable':False,'files':manifest(out),'install_targets':{'broker':'/opt/tmr32-g112a6-fix2','frontend':'/opt/tmr32-portable','units':'/etc/systemd/system'},'service_account':'tmr32diag','state':{'/var/lib/tmr32-a5-maintenance':'root:root 0700','/var/lib/tmr32-delegated':'tmr32diag:tmr32diag 0700'},'policy_default':'maintenance and recipes revoked','transport':'optional local configuration; disabled by default','optional_integrations':{n:profile[n] is not None for n in ('vm','monitor','chrome')},'history':'local timer staged, disabled by default'}
    (out/'FRESH_MANIFEST.json').write_text(json.dumps(meta,sort_keys=True,indent=2)+'\n')
    return meta

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('out');p.add_argument('profile');p.add_argument('public_key');a=p.parse_args();print(json.dumps(build(a.out,json.loads(Path(a.profile).read_text()),Path(a.public_key).read_bytes()),indent=2))
if __name__=='__main__':main()
