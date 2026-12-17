import unittest
from types import SimpleNamespace
from build_fresh import ROOT
from portable_preflight import supported_os, profile

MINT = dict(ID='linuxmint', VERSION_ID='22.3', VERSION_CODENAME='zena', UBUNTU_CODENAME='noble', ID_LIKE='ubuntu debian')
class MintPreflight(unittest.TestCase):
    def test_exact_mint_and_ubuntu(self):
        self.assertTrue(supported_os(MINT))
        self.assertTrue(supported_os({'ID':'ubuntu'}))
    def test_other_distributions_not_admitted(self):
        for fields in ({'ID':'debian'}, {'ID':'pop'}, {'ID':'linuxmint'}, {'ID':'linuxmint','VERSION_ID':'27','UBUNTU_CODENAME':'resolute'}, {**MINT,'UBUNTU_CODENAME':'jammy'}, {**MINT,'VERSION_ID':'22.2'}, {**MINT,'VERSION_CODENAME':'other'}, {**MINT,'ID_LIKE':'debian'}):
            with self.subTest(fields=fields): self.assertFalse(supported_os(fields))
    def test_preflight_dependencies_arch_systemd(self):
        def check(**changes):
            args=dict(release=MINT,machine='x86_64',systemd=True,user=SimpleNamespace(pw_uid=1000,pw_gid=1000,pw_name='tester',pw_dir='/home/tester'),which=lambda n:'/usr/bin/'+n,unit_loaded=lambda n:False)
            args.update(changes)
            return profile(**args)['preflight_ready']
        self.assertTrue(check())
        self.assertFalse(check(machine='aarch64'))
        self.assertFalse(check(systemd=False))
        self.assertFalse(check(which=lambda n:None if n=='apt-get' else '/usr/bin/'+n))
