"""Exercise the exact embedded bot; no real router or Telegram access."""
import ast
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import time
import types
import unittest
from unittest.mock import Mock, patch, call

INSTALLER = Path(__file__).resolve().parents[1] / 'openwrt/install-zapret-bot.sh'
SCRIPT = INSTALLER.read_text()
SOURCE = SCRIPT.split("<<'PYTHON_BOT'\n", 1)[1].split('\nPYTHON_BOT\n', 1)[0]
b = types.ModuleType('embedded_hybrid_bot')
exec(compile(SOURCE, str(INSTALLER), 'exec'), b.__dict__)
C = dict(token='123:secret', admin=42, **{'global': '@global[0]'}, shunt='shunt1',
         vps='vps1', ru_rule='Russia', yt_rule='YouTube', tg_rule='Telegram', node_option='node', udp_option='')
Z = 'MODE_FILTER=none\nNFQWS2_PORTS_UDP=\nNFQWS2_PORTS_TCP=80,443\nNFQWS2_ENABLE=1\nNFQWS2_OPT="\n--old-profile\n"\nOTHER=keep\n'


def uci_text(mode='1', enabled='1'):
    return f"""passwall2.@global[0]=global
passwall2.@global[0].enabled='{enabled}'
passwall2.@global[0].node='shunt1'
passwall2.@global[0].localhost_proxy='1'
passwall2.@global[0].client_proxy='1'
passwall2.@global[0].socks_enabled='0'
passwall2.shunt1=nodes
passwall2.shunt1.protocol='_shunt'
passwall2.shunt1.default_node='_direct'
passwall2.shunt1.Russia='_direct'
passwall2.shunt1.YouTube='{'_direct' if mode == '1' else 'vps1'}'
passwall2.shunt1.Telegram='vps1'
passwall2.shunt1.Blocked='vps1'
passwall2.vps1=nodes
passwall2.vps1.protocol='vless'
passwall2.vps1.password='DO_NOT_PRINT_VPS_SECRET'
passwall2.virtual1=nodes
passwall2.virtual1.protocol='_balancing'
passwall2.Russia=shunt_rules
passwall2.Russia.domain_list='domain:ru'
passwall2.YouTube=shunt_rules
passwall2.YouTube.domain_list='domain:youtube.com geosite:youtube'
passwall2.Telegram=shunt_rules
passwall2.Telegram.domain_list='domain:telegram.org'
passwall2.Blocked=shunt_rules
passwall2.Blocked.domain_list='example.com'
"""


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in b.FILES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('original ' + name)
        (self.root / 'tmp').mkdir()
        for attr, value in {'ROOT': str(self.root), 'CONFIG': str(self.root / 'etc/zapret_bot/config.json'),
                            'ZCONFIG': str(self.root / 'opt/zapret2/config'), 'PWCONFIG': str(self.root / 'etc/config/passwall2'),
                            'EXCLUDE': str(self.root / 'opt/zapret2/ipset/zapret-hosts-user-exclude.txt'),
                            'WORK': str(self.root / 'tmp/restore_check'), 'BACKUP': str(self.root / 'tmp/zapret_bot_backup'), 'LOCK': str(self.root / 'tmp/bot.lock'), 'LEASES': str(self.root / 'tmp/dhcp.leases'),
                            'ETHERS': str(self.root / 'etc/ethers'), 'FIREWALL': str(self.root / 'etc/config/firewall')}.items():
            p = patch.object(b, attr, value)
            p.start(); self.addCleanup(p.stop)
        Path(b.CONFIG).write_text(json.dumps(C))
        Path(b.ZCONFIG).write_text(b.strategy_config(Z, 0))
        Path(b.EXCLUDE).write_text('\n'.join(b.REQUIRED) + '\n')
        self.control = b.Controller(C.copy())

    def private(self):
        b.private_dir(b.WORK)

    def archive(self, entries, raw=None):
        self.private()
        path = Path(b.WORK) / 'upload.tar.gz'
        if raw is None:
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode='w', format=tarfile.USTAR_FORMAT) as t:
                for name, data, kind in entries:
                    info = tarfile.TarInfo(name)
                    info.type = kind
                    info.size = len(data) if kind == tarfile.REGTYPE else 0
                    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                        info.linkname = '/etc/shadow'
                    t.addfile(info, io.BytesIO(data) if info.size else None)
            raw = out.getvalue()
        path.write_bytes(gzip.compress(raw))
        return str(path)


class StructureTests(unittest.TestCase):
    def test_shells_and_python_compile(self):
        subprocess.run(['sh', '-n', str(INSTALLER)], check=True)
        init = SCRIPT.split("<<'INIT_SCRIPT'\n", 1)[1].split('\nINIT_SCRIPT\n', 1)[0]
        subprocess.run(['sh', '-n'], input=init, text=True, check=True)
        compile(SOURCE, '<embedded>', 'exec')

    def test_only_two_modes_four_safe_strategies(self):
        self.assertEqual(set(b.MODES), {'1', '2'})
        self.assertEqual([name for name, _ in b.STRATEGIES], ['TTL 3', 'TTL 4', 'TTL 2', 'AutoTTL -1'])
        for _, value in b.STRATEGIES:
            self.assertNotIn('split', value)
            self.assertNotIn('tcp_ts', value)
        self.assertNotIn('shell=True', SOURCE)
        self.assertNotIn('extractall', SOURCE)
        self.assertNotIn('threading', SOURCE)

    def test_passwall_service_guard(self):
        with patch.object(b, 'run') as run:
            for verb in ('stop', 'disable', 'start', 'enable'):
                with self.assertRaises(b.Failure):
                    b.service(b.PW, verb)
            run.assert_not_called()
            b.service(b.PW, 'restart')
            run.assert_called_once_with([b.PW, 'restart'], timeout=90)

    def test_snapshot_before_packages_and_never_in_discover(self):
        position = SCRIPT.index('\nmake_snapshot\n')
        self.assertLess(position, SCRIPT.index('    opkg update'))
        self.assertLess(position, SCRIPT.index('    apk update'))
        self.assertLess(SCRIPT.index('        discover_passwall2\n        exit'), position)
        self.assertIn('/etc/zapret_bot/pre_install_snapshot', SCRIPT)

    def test_config_validation(self):
        b.validate_settings(C)
        for key, value in [('admin', True), ('shunt', '../x'), ('vps', 'x;reboot'), ('node_option', 'enabled'),
                           ('udp_option', 'command'), ('tg_rule', 'YouTube'), ('token', 'bad')]:
            with self.subTest(key=key), self.assertRaises(b.Failure):
                b.validate_settings(dict(C, **{key: value}))

    def test_embedded_imports_match_explicit_allowlist(self):
        allowed = {'json', 'os', 're', 'shutil', 'subprocess', 'tarfile', 'time', 'urllib.request', 'urllib.error'}
        for node in ast.walk(ast.parse(SOURCE)):
            if isinstance(node, ast.Import):
                self.assertTrue({a.name for a in node.names} <= allowed)
            if isinstance(node, ast.ImportFrom):
                self.assertIn(node.module, allowed)

    def test_standalone_rollback_contains_same_checked_shell_functions(self):
        first = SCRIPT.index('SNAPSHOT=')
        last = SCRIPT.index('write_rollback_script() {', first)
        standalone = '#!/bin/sh\nset -eu\numask 077\n' + SCRIPT[first:last] + '\nrollback_snapshot\n'
        subprocess.run(['sh', '-n'], input=standalone, text=True, check=True)
        self.assertIn('/root/rollback-pre-bot.sh /etc/zapret_bot/', SCRIPT)
        self.assertIn('⏪ Откат до установки', SOURCE)

    def test_no_duplicate_methods(self):
        for cls in (n for n in ast.walk(ast.parse(SOURCE)) if isinstance(n, ast.ClassDef)):
            names = [n.name for n in cls.body if isinstance(n, ast.FunctionDef)]
            self.assertEqual(len(names), len(set(names)))


class PolicyTests(Sandbox):
    def test_probe_rule_restrictions_and_commented_domain_fail_closed(self):
        for key, value in [('source', '192.168.1.0/24'), ('port', '80'), ('network', 'udp'), ('protocol', 'http'), ('inbound', 'socks')]:
            with self.subTest(key=key), self.assertRaises(b.Failure):
                b.policy(C, b.UCI(uci_text() + "passwall2.YouTube.%s='%s'\n" % (key, value)))
        with self.assertRaises(b.Failure):
            b.policy(C, b.UCI(uci_text().replace('domain:youtube.com geosite:youtube', '# domain:youtube.com')))

    def test_multiline_list_and_escaped_quotes_parse_without_forged_sections(self):
        text = uci_text().replace("domain:youtube.com geosite:youtube", "geosite:youtube\ndomain:youtube.com")
        text += "passwall2.vps1.remarks='owner'\\''s VPS'\n"
        text += "passwall2.Russia.ip_list='geoip:ru' '192.0.2.0/24'\n"
        u = b.UCI(text)
        b.policy(C, u)
        self.assertEqual(u.get('vps1.remarks'), "owner's VPS")
        self.assertIn('192.0.2.0/24', u.get('Russia.ip_list'))
        forged = uci_text(enabled='0') + "passwall2.vps1.remarks='line\npasswall2.@global[0].enabled=1'\n"
        with self.assertRaises(b.Failure):
            b.policy(C, b.UCI(forged))

    def test_single_uci_read_and_safe_live(self):
        with patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, uci_text())) as run:
            _, selected = b.safe_live(C)
            self.assertEqual(selected[:3], ['Russia', 'YouTube', 'Telegram'])
            run.assert_called_once_with(['uci', '-q', 'show', 'passwall2'])

    def test_disabled_wrong_telegram_acl_order_and_missing_direct_domains_rejected(self):
        cases = [uci_text(enabled='0'), uci_text().replace("shunt1.Telegram='vps1'", "shunt1.Telegram='_direct'"),
                 uci_text() + "passwall2.@acl_rule[0]=acl_rule\npasswall2.@acl_rule[0].enabled='1'\n",
                 uci_text().replace('domain:youtube.com', 'only-geosite'),
                 uci_text().replace('domain:telegram.org', 'only-geosite'),
                 uci_text().replace('domain:ru', 'only-geosite')]
        for text in cases:
            with self.subTest(text=text), patch.object(b.UCI, 'load', return_value=b.UCI(text)), self.assertRaises(b.Failure):
                b.safe_live(C)

    def test_modes_never_disable_passwall_only_batch_and_restart(self):
        for mode in ('1', '2'):
            other = '2' if mode == '1' else '1'
            with patch.object(b, 'safe_live', return_value=(b.UCI(uci_text(other)), ['Russia', 'YouTube', 'Telegram', 'Blocked'])), \
                 patch.object(b, 'no_pending_uci'), patch.object(b, 'run') as run, \
                 patch.object(b, 'service') as service, patch.object(self.control, 'start_zapret') as zap:
                self.control.apply_mode(mode)
                batch = run.call_args.kwargs['data']
                self.assertIn('set passwall2.shunt1.YouTube=' + ('_direct' if mode == '1' else 'vps1'), batch)
                self.assertIn('set passwall2.shunt1.Telegram=vps1', batch)
                self.assertIn('set passwall2.shunt1.Blocked=vps1', batch)
                self.assertIn('set passwall2.shunt1.Russia=_direct', batch)
                self.assertIn('set passwall2.shunt1.default_node=_direct', batch)
                self.assertNotIn('.enabled=', batch)
                service.assert_called_once_with(b.PW, 'restart')
                self.assertEqual(zap.call_count, 1 if mode == '1' else 0)

    def test_noop_route_does_not_restart_vps(self):
        with patch.object(b, 'safe_live', return_value=(b.UCI(uci_text()), ['Russia', 'YouTube', 'Telegram', 'Blocked'])), \
             patch.object(b, 'no_pending_uci'), patch.object(b, 'service') as service, patch.object(self.control, 'start_zapret'):
            self.control.apply_mode('1')
            service.assert_not_called()

    def test_bad_modes_and_unsaved_changes_cannot_apply(self):
        for mode in ('3', '4', 'direct', 'stop'):
            with self.assertRaises(b.Failure):
                self.control.apply_mode(mode)
        with patch.object(b, 'safe_live', return_value=(b.UCI(uci_text()), [])), \
             patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, 'pending')):
            with self.assertRaises(b.Failure):
                self.control.apply_mode('2')

    def test_mode_error_restores_original_enabled_config(self):
        Path(b.PWCONFIG).write_text('original enabled config')
        with patch.object(b, 'safe_live', return_value=(b.UCI(uci_text('2')), ['Russia', 'YouTube', 'Telegram'])), \
             patch.object(b, 'no_pending_uci'), patch.object(b, 'run'), \
             patch.object(b, 'service', side_effect=[b.Failure('fail'), None]) as service:
            with self.assertRaises(b.Failure):
                self.control.apply_mode('1')
        self.assertEqual(Path(b.PWCONFIG).read_text(), 'original enabled config')
        self.assertTrue(all(c.args == (b.PW, 'restart') for c in service.call_args_list))

    def test_probe_fail_closed_on_vps_route_and_no_redirects(self):
        with patch.object(b, 'safe_live', return_value=(b.UCI(uci_text('2')), [])), patch.object(b, 'run') as run:
            with self.assertRaises(b.Failure):
                b.probe(C, 'www.youtube.com')
            run.assert_not_called()
        with patch.object(b, 'safe_live', return_value=(b.UCI(uci_text()), [])), \
             patch.object(b, 'check_direct_firewall'), patch.object(b, 'verify_direct_element'), patch.object(b, 'probe_address', return_value='142.250.1.1'), \
             patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, '200|0.5|123')) as run:
            self.assertTrue(b.probe(C, 'www.youtube.com')[0])
            args = run.call_args.args[0]
            self.assertNotIn('-L', args)
            self.assertNotIn('-k', args)
            self.assertIn('--noproxy', args)
            self.assertIn('4', args)
            run.return_value.stdout = '302|0.1|1'
            self.assertFalse(b.probe(C, 'www.youtube.com')[0])

    def nft_rules(self):
        return {'nftables': [
            {'set': {'name': 'psw2_direct', 'type': 'ipv4_addr', 'flags': ['interval', 'timeout']}},
            {'chain': {'name': 'mangle_output', 'hook': 'output'}}, {'chain': {'name': 'nat_output', 'hook': 'output'}},
            {'rule': {'chain': 'mangle_output', 'expr': [
                {'match': {'op': '!=', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}}, 'right': '@psw2_direct'}},
                {'jump': {'target': 'PSW2_OUTPUT_MANGLE'}}]}},
            {'rule': {'chain': 'nat_output', 'expr': [
                {'match': {'op': '==', 'left': {'payload': {'protocol': 'udp', 'field': 'dport'}}, 'right': 53}},
                {'redirect': {'port': 15353}}]}}]}

    def test_active_firewall_not_uci_alone_required_for_direct(self):
        rules = self.nft_rules()
        with patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps(rules))):
            b.check_direct_firewall()
        rules['nftables'][3]['rule']['expr'].pop(0)
        with patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps(rules))), self.assertRaises(b.Failure):
            b.check_direct_firewall()

    def test_missing_or_unknown_firewall_blocks_curl_even_with_hybrid_uci(self):
        with patch.object(b, 'safe_live', return_value=(b.UCI(uci_text()), [])), \
             patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, '{}')) as runner:
            with self.assertRaises(b.Failure):
                b.probe(C, 'www.youtube.com')
            self.assertTrue(all(c.args[0][0] != 'curl' for c in runner.call_args_list))

    def test_direct_probe_pins_ip_disables_curlrc_and_cleans_only_owned_element(self):
        for existing in (True, False):
            for fail in (False, True):
                calls = []
                def command(args, **kwargs):
                    calls.append(args)
                    if args[:3] == ['nft', 'get', 'element']:
                        return subprocess.CompletedProcess([], 0 if existing or len(calls) > 1 else 1, '')
                    if args[0] == 'curl':
                        if fail:
                            raise b.Failure('timeout')
                        return subprocess.CompletedProcess([], 0, '200|0.2|123')
                    return subprocess.CompletedProcess([], 0, '')
                with self.subTest(existing=existing, fail=fail), \
                     patch.object(b, 'safe_live', return_value=(b.UCI(uci_text()), [])), \
                     patch.object(b, 'check_direct_firewall'), patch.object(b, 'verify_direct_element'), patch.object(b, 'probe_address', return_value='142.250.1.1'), \
                     patch.object(b, 'run', side_effect=command):
                    if fail:
                        with self.assertRaises(b.Failure):
                            b.probe(C, 'www.youtube.com')
                    else:
                        self.assertTrue(b.probe(C, 'www.youtube.com')[0])
                curl = next(c for c in calls if c[0] == 'curl')
                self.assertEqual(curl[:2], ['curl', '-q'])
                self.assertIn('www.youtube.com:443:142.250.1.1', curl)
                self.assertEqual(any(c[:3] == ['nft', 'delete', 'element'] for c in calls), not existing)
                if not existing:
                    self.assertIn('15s', next(c for c in calls if c[:3] == ['nft', 'create', 'element']))

    def test_direct_element_must_outlive_the_entire_curl(self):
        for remaining in (2000, 12000):
            obj = {'nftables': [{'element': {'elem': [{'elem': {'val': '142.250.1.1', 'timeout': 15000, 'expires': remaining}}]}}]}
            with patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, json.dumps(obj))):
                if remaining < 8000:
                    with self.assertRaises(b.Failure):
                        b.verify_direct_element('142.250.1.1')
                else:
                    b.verify_direct_element('142.250.1.1')

    def test_busybox_nslookup_ignores_dns_server_and_fakeip(self):
        text = 'Server: 127.0.0.1\nAddress: 127.0.0.1#53\nName: www.youtube.com\nAddress 1: 198.18.1.1\nAddress 2: 142.250.1.1\n'
        with patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, text)):
            self.assertEqual(b.probe_address('www.youtube.com'), '142.250.1.1')
        with patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, text.replace('142.250.1.1', '192.168.1.1'))), self.assertRaises(b.Failure):
            b.probe_address('www.youtube.com')

    def test_status_has_no_curl(self):
        with patch.object(b.UCI, 'load', return_value=b.UCI(uci_text())), \
             patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, '')) as run:
            self.assertIn('Гибрид', self.control.status())
            self.assertTrue(all(c.args[0][0] != 'curl' for c in run.call_args_list))


class StrategyTests(Sandbox):
    def test_strategy_profiles_and_exclusions_idempotent(self):
        for i, (_, strategy) in enumerate(b.STRATEGIES):
            new = b.strategy_config(Z, i)
            self.assertEqual(b.strategy_index(new), i)
            self.assertIn('--lua-desync=' + strategy, new)
            self.assertIn('OTHER=keep', new)
        Path(b.EXCLUDE).write_text('custom.example\nru\n')
        b.ensure_exclusions(); b.ensure_exclusions()
        entries = Path(b.EXCLUDE).read_text().splitlines()
        for domain in b.REQUIRED:
            self.assertEqual(entries.count(domain), 1)
        self.assertIn('telegram.org', entries)
        self.assertIn('custom.example', entries)

    def test_unsupported_config_rejected(self):
        for text in (Z + 'NFQWS2_OPT="x"\n', Z.replace('none', 'hostlist'), Z.replace('NFQWS2_PORTS_UDP=', 'NFQWS2_PORTS_UDP=443')):
            with self.assertRaises(b.Failure):
                b.strategy_config(text, 0)

    def test_autotune_keeps_passwall_on_first_success(self):
        with patch.object(self.control, 'apply_mode') as mode, patch.object(self.control, 'set_strategy') as strategy, \
             patch.object(b.time, 'sleep') as sleep, patch.object(b, 'probe', side_effect=[(False, '403'), (True, '200')]):
            ok, report = self.control.autotune(Mock())
            self.assertTrue(ok)
            mode.assert_called_once_with('1')
            self.assertEqual(strategy.call_args_list, [call(0), call(1)])
            self.assertEqual(sleep.call_args_list, [call(2), call(2)])
            self.assertIn('TTL 4', report)

    def test_autotune_all_fail_restore_config(self):
        original = Path(b.ZCONFIG).read_text()
        with patch.object(self.control, 'apply_mode'), patch.object(self.control, 'set_strategy') as strategy, \
             patch.object(b.time, 'sleep'), patch.object(b, 'probe', return_value=(False, '403')), patch.object(b, 'service') as service:
            self.assertFalse(self.control.autotune(Mock())[0])
            self.assertEqual(strategy.call_count, 4)
            service.assert_called_with(b.ZAP, 'restart')
        self.assertEqual(Path(b.ZCONFIG).read_text(), original)


class ArchiveTests(Sandbox):
    def test_restore_and_backup_refuse_parent_symlinks(self):
        target = self.root / 'etc/config'
        moved = self.root / 'etc/config-real'
        target.rename(moved)
        target.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(b.Failure):
            b.live('etc/config/dhcp')
        with self.assertRaises(b.Failure):
            b.atomic_copy(str(target / 'dhcp'), b.CONFIG)

    def test_atomic_copy_preserves_existing_mode(self):
        source = self.root / 'source'
        target = self.root / 'target'
        source.write_text('new')
        target.write_text('old')
        target.chmod(0o640)
        b.atomic_copy(str(target), str(source))
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_atomic_copy_refuses_planted_temporary_symlink(self):
        victim = self.root / 'victim'
        victim.write_text('untouched')
        dest = self.root / 'dest'
        Path(str(dest) + '.bot-new').symlink_to(victim)
        with self.assertRaises(FileExistsError):
            b.atomic_copy(str(dest), b.CONFIG)
        self.assertEqual(victim.read_text(), 'untouched')

    def test_pax_header_rejected_before_tarfile_parser(self):
        info = tarfile.TarInfo('metadata')
        info.type = tarfile.XHDTYPE
        info.size = 1024
        raw = info.tobuf(format=tarfile.USTAR_FORMAT) + b'x' * 1024 + b'\0' * 1024
        path = self.archive([], raw=raw)
        with patch.object(tarfile, 'open') as parser:
            with self.assertRaises(b.Failure):
                b.unpack_checked(path)
            parser.assert_not_called()

    def test_backup_is_real_compact_tar_and_roundtrips(self):
        path = b.make_backup()
        with tarfile.open(path) as t:
            self.assertEqual(set(t.getnames()), set(b.FILES))
        self.private()
        upload = Path(b.WORK) / 'upload.tar.gz'
        shutil.copyfile(path, upload)
        names = b.unpack_checked(str(upload))
        self.assertEqual(set(names), set(b.FILES))
        self.assertFalse(upload.exists())
        self.assertFalse((Path(b.WORK) / 'checked.tar').exists())

    def test_reject_traversal_absolute_unknown_duplicates_and_special_files(self):
        cases = [[(n, b'x', tarfile.REGTYPE)] for n in ('../etc/shadow', '/etc/config/passwall2', 'etc/config/../shadow', 'etc/config/other', 'etc/zapret_bot/evil.py')]
        cases += [[('etc/config/dhcp', b'', kind)] for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.DIRTYPE, tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME)]
        cases += [[('etc/config/dhcp', b'a', tarfile.REGTYPE), ('etc/config/dhcp', b'b', tarfile.REGTYPE)]]
        for entries in cases:
            with self.subTest(entries=entries):
                b.clean(b.WORK)
                path = self.archive(entries)
                with self.assertRaises(b.Failure):
                    b.unpack_checked(path)

    def test_bomb_and_oversized_archive_bounded(self):
        path = self.archive([], raw=b'\0' * 16384)
        with patch.object(b, 'EXPANDED_LIMIT', 8192), self.assertRaises(b.Failure):
            b.unpack_checked(path)
        self.assertFalse((Path(b.WORK) / 'checked.tar').exists())
        with patch.object(b, 'LIMIT', 1), self.assertRaises(b.Failure):
            b.unpack_checked(path)

    def test_pax_rejected_before_tarfile_parser(self):
        path = self.archive([('etc/config/dhcp', b'', tarfile.XHDTYPE)])
        with patch.object(tarfile, 'open') as parser, self.assertRaises(b.Failure):
            b.unpack_checked(path)
        parser.assert_not_called()

    def test_truncated_or_concatenated_gzip_rejected(self):
        path = self.archive([('etc/config/dhcp', b'x', tarfile.REGTYPE)])
        original = Path(path).read_bytes()
        for data in (original[:-5], original + gzip.compress(b'extra')):
            Path(path).write_bytes(data)
            with self.assertRaises(b.Failure):
                b.unpack_checked(path)

    def test_atomic_copy_and_private_directory_reject_symlinks(self):
        self.private()
        src = self.root / 'src'; src.write_text('new')
        target = self.root / 'target'; target.write_text('old')
        (self.root / 'target.bot-new').symlink_to(src)
        with self.assertRaises(FileExistsError):
            b.atomic_copy(str(target), str(src))
        self.assertEqual(target.read_text(), 'old')
        bad = self.root / 'bad'; bad.symlink_to(self.root / 'tmp', target_is_directory=True)
        with self.assertRaises(b.Failure):
            b.private_dir(str(bad))

    def test_restore_config_rejects_disabled_passwall_and_changed_identity(self):
        self.private()
        (Path(b.WORK) / 'data0').write_text('candidate')
        with patch.object(b.UCI, 'load', return_value=b.UCI(uci_text(enabled='0'))), self.assertRaises(b.Failure):
            b.validate_restore(C, ['etc/config/passwall2'])
        (Path(b.WORK) / 'data0').write_text(json.dumps(dict(C, admin=99)))
        with self.assertRaises(b.Failure):
            b.validate_restore(C, ['etc/zapret_bot/config.json'])

    def test_restore_does_not_accept_shell_changes_in_zapret(self):
        self.private()
        (Path(b.WORK) / 'data0').write_text(Path(b.ZCONFIG).read_text() + 'touch /tmp/evil\n')
        with patch.object(b.UCI, 'load', return_value=b.UCI(uci_text())), self.assertRaises(b.Failure):
            b.validate_restore(C, ['opt/zapret2/config'])

    def test_restore_files_restart_affected_services_and_rollback_failure(self):
        self.private()
        names = ['etc/config/dhcp', 'etc/config/passwall2']
        for i in range(2):
            (Path(b.WORK) / ('data' + str(i))).write_text('restored ' + str(i))
        old = (self.root / names[0]).read_text()
        with patch.object(b, 'safe_live'), patch.object(b, 'no_pending_uci'), patch.object(b, 'validate_restore', return_value=C), \
             patch.object(b, 'service', side_effect=[b.Failure('fail'), None, None]) as service:
            with self.assertRaises(b.Failure):
                b.restore_files(self.control, names)
        self.assertEqual((self.root / names[0]).read_text(), old)
        self.assertTrue(all(c.args[1] == 'restart' for c in service.call_args_list))
        # Retry uses a new staging directory, as the UI does after a failure.
        for i in range(2):
            (Path(b.WORK) / ('old' + str(i))).unlink()
        with patch.object(b, 'safe_live'), patch.object(b, 'no_pending_uci'), patch.object(b, 'validate_restore', return_value=C), patch.object(b, 'service') as service:
            self.assertIn('Восстановлены', b.restore_files(self.control, names))
            self.assertEqual(service.call_args_list, [call('/etc/init.d/dnsmasq', 'restart'), call(b.PW, 'restart')])
        self.assertEqual((self.root / names[0]).read_text(), 'restored 0')




class ReliabilityStatusTests(Sandbox):
    def setUp(self):
        super().setUp()
        for attr, name in (('PROC', 'proc'), ('OVERLAY', 'overlay'), ('SNAPSHOT', 'etc/zapret_bot/pre_install_snapshot'),
                           ('ROLLBACK', 'root/rollback-pre-bot.sh'), ('SYSUPGRADE', 'etc/sysupgrade.conf')):
            patcher = patch.object(b, attr, str(self.root / name))
            patcher.start()
            self.addCleanup(patcher.stop)
        Path(b.PROC).mkdir()
        self.usage = types.SimpleNamespace(f_blocks=100, f_bfree=19, f_bavail=18, f_frsize=1048576, f_bsize=1048576)

    def test_status_reports_procd_pid_strategy_route_boot_and_overlay_without_curl(self):
        pid = Path(b.PROC) / '111'
        pid.mkdir()
        (pid / 'cmdline').write_bytes(('/opt/zapret2/nfqws2\0--lua-desync=' + b.STRATEGIES[1][1] + '\0').encode())
        services = {'passwall2': {'instances': {'main': {'running': False}}},
                    'zapret2': {'instances': {'main': {'running': True, 'pid': 111}}}}
        def command(args, **kwargs):
            if args[0] == 'ubus':
                return subprocess.CompletedProcess(args, 0, json.dumps(services), '')
            self.assertEqual(args[1], 'enabled')
            return subprocess.CompletedProcess(args, 0 if args[0] == b.PW else 1, '', '')
        with patch.object(b.UCI, 'load', return_value=b.UCI(uci_text('2'))), \
             patch.object(b, 'run', side_effect=command) as runner, patch.object(b.os, 'statvfs', return_value=self.usage):
            text = self.control.status()
        for value in ('Passwall2', 'stopped (procd)', 'running (procd)', 'автозапуск: enabled', 'автозапуск: disabled',
                      'YouTube: VPS', 'TTL 4 (PID/cmdline)', 'свободно 18.0 МиБ', 'занято 81.0%', 'выше 80%'):
            self.assertIn(value, text)
        self.assertEqual(sum(c.args[0][0] == 'ubus' for c in runner.call_args_list), 1)
        self.assertFalse(any(c.args[0][0] in ('curl', 'ping', 'df') for c in runner.call_args_list))

    def test_status_fallback_does_not_treat_unsupported_running_or_bad_overlay_as_stopped(self):
        def command(args, **kwargs):
            if args[0] == 'ubus':
                return subprocess.CompletedProcess(args, 1, '', '')
            if args[1] == 'running':
                return subprocess.CompletedProcess(args, 1, 'Usage: /etc/init.d/example start|stop', '')
            return subprocess.CompletedProcess(args, 1, '', '')
        with patch.object(b.UCI, 'load', return_value=b.UCI(uci_text())), patch.object(b, 'run', side_effect=command), \
             patch.object(b.os, 'statvfs', side_effect=OSError('missing overlay')):
            text = self.control.status()
        self.assertIn('YouTube: _direct', text)
        self.assertIn('unknown (нет procd/подтверждённого running)', text)
        self.assertIn('/overlay: свободное место неизвестно', text)
        self.assertNotIn('stopped', text)

    def test_missing_pid_is_not_reported_running_and_config_failure_does_not_hide_services(self):
        snapshot = {'passwall2': {'instances': {'main': {'running': True, 'pid': 99999}}}}
        self.assertIn('unknown', b.runtime_state(b.PW, 'passwall2', snapshot)[0])
        with patch.object(b.UCI, 'load', side_effect=b.Failure('bad config')), \
             patch.object(b, 'procd_snapshot', return_value=snapshot), patch.object(b, 'init_flag', return_value=False), \
             patch.object(b.os, 'statvfs', return_value=self.usage):
            text = self.control.status()
        self.assertIn('UCI', text)
        self.assertIn('Passwall2', text)
        self.assertIn('Zapret2', text)
        self.assertIn('/overlay', text)

    def test_non_procd_fallback_requires_a_supported_running_action(self):
        init = self.root / 'fake-service'
        init.write_text('#!/bin/sh\nUSE_PROCD=1\n')
        with patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 1, '', '')):
            self.assertEqual(b.runtime_state(str(init), 'custom', None)[0], 'stopped (init running)')
        init.write_text('#!/bin/sh\necho unsupported\n')
        with patch.object(b, 'run') as runner:
            self.assertIn('unknown', b.runtime_state(str(init), 'custom', None)[0])
            runner.assert_not_called()

    def test_overlay_eighty_percent_threshold_is_strict(self):
        self.usage.f_bfree = 20
        with patch.object(b.os, 'statvfs', return_value=self.usage):
            self.assertNotIn('⚠️', b.overlay_status())
        self.usage.f_bfree = 19
        with patch.object(b.os, 'statvfs', return_value=self.usage):
            self.assertIn('⚠️', b.overlay_status())

    def test_backup_menu_reports_missing_incomplete_and_ready_recovery_files(self):
        bot = b.Bot(C.copy(), Mock(), self.control)
        text = bot.menu('backups')[0]
        self.assertIn('ОТСУТСТВУЕТ', text)
        self.assertIn('НЕ ГОТОВ', text)
        snapshot = Path(b.SNAPSHOT)
        (snapshot / 'files').mkdir(parents=True)
        self.assertIn('неполный', bot.menu('backups')[0])
        (snapshot / 'complete').write_text('v2')
        rollback = Path(b.ROLLBACK)
        rollback.parent.mkdir()
        rollback.write_text('#!/bin/sh\nexit 0\n')
        rollback.chmod(0o700)
        Path(b.SYSUPGRADE).write_text(b.ROLLBACK + '\n')
        real_stat = os.stat
        def root_owned(path, *args, **kwargs):
            actual = real_stat(path, *args, **kwargs)
            if str(path) == b.ROLLBACK:
                fields = list(actual)
                fields[4] = 0
                return os.stat_result(fields)
            return actual
        with patch.object(b.os, 'stat', side_effect=root_owned):
            text = bot.menu('backups')[0]
            self.assertIn('complete найден', text)
            self.assertIn('готов (root:700)', text)
            self.assertIn('sysupgrade: сохранён', text)
            rollback.chmod(0o755)
            self.assertIn('НЕ ГОТОВ', bot.menu('backups')[0])


class RestoreFirewallReliabilityTests(Sandbox):
    def setUp(self):
        super().setUp()
        self.private()
        self.names = ['etc/config/firewall', 'etc/config/passwall2', 'etc/config/dhcp']
        self.originals = {name: (self.root / name).read_bytes() for name in self.names}
        for i, name in enumerate(self.names):
            (Path(b.WORK) / ('data' + str(i))).write_bytes(('candidate ' + name).encode())
        self.events = []
        for name, value in (('safe_live', None), ('no_pending_uci', None), ('validate_restore', C), ('firewall_backend', 'fw4')):
            patcher = patch.object(b, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_failed_fw4_check_returns_all_originals_without_any_reload_or_service_restart(self):
        Path(b.FIREWALL).chmod(0o640)
        def command(args, **kwargs):
            self.events.append(args)
            self.assertEqual(args, ['fw4', 'check'])
            self.assertNotEqual(Path(b.FIREWALL).read_bytes(), self.originals['etc/config/firewall'])
            self.assertEqual((Path(b.WORK) / 'old0').read_bytes(), self.originals['etc/config/firewall'])
            raise b.Failure('syntax error')
        with patch.object(b, 'run', side_effect=command), patch.object(b, 'service') as service:
            with self.assertRaisesRegex(b.Failure, 'fw4 check отклонил архив'):
                b.restore_files(self.control, self.names)
            service.assert_not_called()
        self.assertEqual(self.events, [['fw4', 'check']])
        for name, original in self.originals.items():
            self.assertEqual((self.root / name).read_bytes(), original)
        self.assertEqual(Path(b.FIREWALL).stat().st_mode & 0o777, 0o640)

    def test_success_checks_then_reloads_firewall_before_restarting_other_services(self):
        def command(args, **kwargs):
            self.events.append(args)
            return subprocess.CompletedProcess(args, 0, '', '')
        with patch.object(b, 'run', side_effect=command), \
             patch.object(b, 'service', side_effect=lambda path, verb: self.events.append([path, verb])):
            b.restore_files(self.control, self.names)
        self.assertEqual(self.events, [['fw4', 'check'], ['fw4', 'reload'],
            ['/etc/init.d/dnsmasq', 'restart'], [b.PW, 'restart'], [b.ZAP, 'restart']])

    def test_failed_reload_restores_files_and_checks_original_before_recovery_reload(self):
        reloads = 0
        def command(args, **kwargs):
            nonlocal reloads
            self.events.append(args)
            if args == ['fw4', 'reload']:
                reloads += 1
                if reloads == 1:
                    raise b.Failure('failed reload')
            if reloads:
                self.assertEqual(Path(b.FIREWALL).read_bytes(), self.originals['etc/config/firewall'])
            return subprocess.CompletedProcess(args, 0, '', '')
        with patch.object(b, 'run', side_effect=command), patch.object(b, 'service') as service:
            with self.assertRaises(b.Failure):
                b.restore_files(self.control, self.names)
            service.assert_not_called()
        self.assertEqual(self.events, [['fw4', 'check'], ['fw4', 'reload'], ['fw4', 'check'], ['fw4', 'reload']])

    def test_no_fw4_uses_reload_not_restart_and_reports_absent_check(self):
        with patch.object(b, 'firewall_backend', return_value=None), \
             patch.object(b, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as runner, \
             patch.object(b, 'service'):
            text = b.restore_files(self.control, self.names)
        runner.assert_called_once_with(['/etc/init.d/firewall', 'reload'], timeout=30)
        self.assertIn('без fw4 check', text)


class InstallerUpdateTests(Sandbox):
    def setUp(self):
        super().setUp()
        # Full installer execution, with every router path relocated and router commands mocked.
        (self.root / 'root').mkdir()
        init = self.root / 'etc/init.d'
        init.mkdir()
        (self.root / 'etc/rc.common').write_text('#!/bin/sh\necho "zapret_bot ${2-}" >> "$INSTALL_LOG"\nexit 0\n')
        for name in ('passwall2', 'zapret2'):
            script = init / name
            script.write_text('#!/bin/sh\necho "' + name + ' $*" >> "$INSTALL_LOG"\nexit 0\n')
            script.chmod(0o755)
        bindir = self.root / 'bin'
        bindir.mkdir()
        commands = {
            'id': '#!/bin/sh\necho 0\n',
            'opkg': '#!/bin/sh\necho "opkg $*" >> "$INSTALL_LOG"\ncase "$1" in list-installed) echo python3-light-initial ;; info) echo "Package: python3-ssl" ;; esac\n',
            'uci': '#!/usr/bin/env python3\nimport os,sys\na=sys.argv[1:]\nif a == ["-q","show","passwall2"]:\n print(open(os.environ["INSTALL_UCI"]).read())\nelif a[:1] != ["changes"]:\n raise SystemExit(2)\n',
        }
        for name, content in commands.items():
            script = bindir / name
            script.write_text(content)
            script.chmod(0o755)
        fixture = self.root / 'uci.fixture'
        fixture.write_text(uci_text())
        self.env = dict(os.environ, PATH=str(bindir) + ':' + os.environ['PATH'],
                        INSTALL_UCI=str(fixture), INSTALL_LOG=str(self.root / 'install.log'))
        self.installer = self.root / 'install.sh'
        self.relocated = SCRIPT
        for path in ('/etc/zapret_bot', '/etc/config', '/etc/init.d', '/etc/rc.d', '/etc/rc.common', '/etc/sysupgrade.conf', '/opt/zapret2', '/root/'):
            replacement = str(self.root) + path
            self.relocated = self.relocated.replace(path, replacement)
        self.relocated = self.relocated.replace('"/$rel', '"' + str(self.root) + '/$rel')
        self.relocated = self.relocated.replace('chown root:root', 'true # sandbox ownership:')

    def install(self, configured=False):
        text = self.relocated
        if configured:
            replacements = {'REPLACE_WITH_BOTFATHER_TOKEN': C['token'], 'REPLACE_SHUNT_SECTION': C['shunt'],
                'REPLACE_VPS_SECTION': C['vps'], 'REPLACE_RU_RULE_SECTION': C['ru_rule'],
                'REPLACE_YOUTUBE_RULE_SECTION': C['yt_rule'], 'REPLACE_TELEGRAM_RULE_SECTION': C['tg_rule']}
            for old, new in replacements.items():
                text = text.replace(old, new)
            text = text.replace("TG_ADMIN_ID='123456789'", "TG_ADMIN_ID='42'")
        self.installer.write_text(text)
        return subprocess.run(['sh', str(self.installer)], env=self.env, capture_output=True, text=True, timeout=30)

    def snapshot_files(self):
        directory = self.root / 'etc/zapret_bot/pre_install_snapshot'
        return {str(p.relative_to(directory)): (p.read_bytes(), p.stat().st_mtime_ns) for p in directory.rglob('*') if p.is_file()}

    def test_repeat_preserves_exact_config_and_snapshot_with_default_placeholder_installer(self):
        Path(b.CONFIG).unlink()  # First install must create the credentials.
        first = self.install(configured=True)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        settings = dict(C, token='987:keep_existing_secret', admin=1234, local_setting='keep-me')
        Path(b.CONFIG).write_text(json.dumps(settings, indent=2) + '\n')
        config = Path(b.CONFIG).read_bytes()
        before = self.snapshot_files()
        (self.root / 'install.log').write_text('')
        network = {name: (self.root / name).read_bytes() for name in b.FILES if name != 'etc/zapret_bot/config.json' and name != 'etc/sysupgrade.conf'}
        bot = self.root / 'root/zapret_bot.py'
        bot.write_text('# old code to replace\n')
        second = self.install()  # Top-level token/section placeholders deliberately untouched.
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertEqual(Path(b.CONFIG).read_bytes(), config)
        self.assertEqual(self.snapshot_files(), before)
        for name, original in network.items():
            self.assertEqual((self.root / name).read_bytes(), original)
        self.assertIn('class Bot:', bot.read_text())
        self.assertNotIn('old code to replace', bot.read_text())
        self.assertNotIn(settings['token'], second.stdout + second.stderr)
        log = (self.root / 'install.log').read_text()
        self.assertNotIn('opkg ', log)
        self.assertNotIn('passwall2 stop', log)
        self.assertNotIn('passwall2 restart', log)
        self.assertNotIn('passwall2 disable', log)
        self.assertFalse(Path(str(Path(b.CONFIG).with_name('config.new'))).exists())

    def test_update_recreates_missing_rollback_repairs_permissions_and_sysupgrade_entry(self):
        first = self.install()
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        before = self.snapshot_files()
        rollback = self.root / 'root/rollback-pre-bot.sh'
        rollback.unlink()
        sysupgrade = self.root / 'etc/sysupgrade.conf'
        sysupgrade.write_text('\n'.join(line for line in sysupgrade.read_text().splitlines() if line != str(rollback)) + '\n')
        second = self.install()
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertEqual(rollback.stat().st_mode & 0o777, 0o700)
        self.assertEqual(sysupgrade.read_text().splitlines().count(str(rollback)), 1)
        self.assertEqual(self.snapshot_files(), before)
        rollback.chmod(0o755)
        third = self.install()
        self.assertEqual(third.returncode, 0, third.stdout + third.stderr)
        self.assertEqual(rollback.stat().st_mode & 0o777, 0o700)
        self.assertEqual(sysupgrade.read_text().splitlines().count(str(rollback)), 1)

    def test_invalid_existing_config_is_never_replaced_with_installer_variables(self):
        first = self.install()
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        Path(b.CONFIG).write_bytes(b'{invalid config preserved\n')
        bot = self.root / 'root/zapret_bot.py'
        old_code = bot.read_bytes()
        result = self.install(configured=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(Path(b.CONFIG).read_bytes(), b'{invalid config preserved\n')
        self.assertEqual(bot.read_bytes(), old_code)


class DevicesTests(Sandbox):
    MAC = '02:11:22:33:44:55'
    OTHER = '02:aa:bb:cc:dd:ee'

    def setUp(self):
        super().setUp()
        self.devices = b.Devices()
        self.devices.tools = {name: name for name in ('ip', 'ubus', 'iw', 'fw4', 'conntrack')}
        Path(b.LEASES).write_text('50000 ' + self.MAC + ' 192.168.1.20 Android-TV *\n')
        self.neigh = ('192.168.1.20 dev br-lan lladdr ' + self.MAC + ' REACHABLE\n' +
                      'fe80::123 dev br-lan lladdr ' + self.MAC + ' STALE\n' +
                      '203.0.113.1 dev eth1 lladdr 02:00:00:00:00:01 REACHABLE\n')
        self.clients = {self.MAC: {'assoc': True}}
        self.objects = 'hostapd.wlan0\n'
        self.firewall_text = "firewall.defaults=defaults\nfirewall.defaults.forward='REJECT'\n"
        self.dirty, self.running, self.fail = '', 0, None
        self.network = {'interface': [
            {'interface': 'lan', 'l3_device': 'br-lan', 'proto': 'static', 'route': []},
            {'interface': 'wan', 'l3_device': 'eth1', 'proto': 'dhcp',
             'route': [{'target': '0.0.0.0', 'mask': 0}]}]}
        self.runner = patch.object(b, 'run', side_effect=self.command).start()
        self.addCleanup(patch.stopall)
        self.clock = patch.object(b.time, 'time', return_value=10000).start()
        self.tick = patch.object(b.time, 'monotonic', return_value=100).start()
        patch.object(b, 'safe_live', return_value=(b.UCI(uci_text()), [])).start()

    def owned(self, mac=None):
        mac = mac or self.MAC
        text = ''
        for key, values in self.devices.rule_specs(mac).items():
            text += 'firewall.' + key + '=rule\n'
            text += ''.join("firewall." + key + '.' + k + "='" + v + "'\n" for k, v in values.items())
        return text

    def command(self, args, **kwargs):
        if self.fail == tuple(args):
            self.fail = None  # Permit best-effort rollback reload to succeed.
            raise b.Failure('mock failure')
        output, code = '', 0
        if args == ['uci', '-q', 'show', 'firewall']:
            output = self.firewall_text
        elif args == ['uci', 'changes', 'firewall']:
            output = self.dirty
        elif args == ['uci', 'batch']:
            Path(b.FIREWALL).write_text('committed by mock uci\n')
        elif args == ['uci', 'revert', 'firewall']:
            pass
        elif args == [b.PW, 'running']:
            code = self.running
        elif args == ['ip', 'neigh', 'show']:
            output = self.neigh
        elif args == ['ubus', '-S', 'list', 'hostapd.*']:
            output = self.objects
        elif args == ['ubus', '-S', 'call', 'network.interface', 'dump', '{}']:
            output = json.dumps(self.network)
        elif args[:5] == ['ubus', '-S', 'call', 'hostapd.wlan0', 'get_clients']:
            output = json.dumps({'clients': self.clients})
        elif args[:5] == ['ubus', '-S', 'call', 'hostapd.wlan0', 'del_client']:
            output = '{}'
        elif args in (['fw4', 'check'], ['fw4', 'reload']):
            pass
        elif args[0] == 'conntrack':
            code = 1  # No matching sessions is a normal conntrack exit status.
        elif args == ['iw', 'dev']:
            output = 'phy#0\n\tInterface wlan0\n'
        elif args == ['iw', 'dev', 'wlan0', 'station', 'dump']:
            output = 'Station ' + self.MAC + ' (on wlan0)\n'
        elif args == ['iw', 'dev', 'wlan0', 'station', 'del', self.MAC]:
            pass
        else:
            raise AssertionError('Unexpected router command: ' + repr(args))
        return subprocess.CompletedProcess(args, code, output, '')

    def mutation_calls(self):
        return [c for c in self.runner.call_args_list if c.args[0] in (['uci', 'batch'], ['fw4', 'reload']) or c.args[0][0] == 'conntrack' or 'del_client' in c.args[0]]

    def row(self):
        return self.devices.scan()[self.MAC]

    def test_parse_leases_neighbors_and_input_validation(self):
        leases = list(b.lease_records(['5000 AA:BB:CC:DD:EE:00 192.168.1.2 laptop *',
            '0 02:01:02:03:04:05 192.168.1.3 * *', 'bad line', '1 ff:ff:ff:ff:ff:ff 192.168.1.4 bad *',
            '1 02:01:02:03:04:05 999.1.1.1 bad *']))
        self.assertEqual(leases[0], ('aa:bb:cc:dd:ee:00', '192.168.1.2', 'laptop', 5000))
        self.assertEqual(leases[1][2], '')
        self.assertEqual(len(leases), 2)
        neighbors = list(b.neighbor_records([self.neigh.splitlines()[0],
            '192.168.1.2 dev br-lan INCOMPLETE', '192.168.1.3 dev br-lan lladdr ' + self.MAC + ' FAILED',
            'fe80::123 dev br-lan lladdr ' + self.MAC + ' STALE']))
        self.assertEqual(len(neighbors), 2)
        self.assertEqual(neighbors[1], (self.MAC, 'fe80::123', 'br-lan', 'STALE'))
        for ip in ('127.0.0.1', '0.0.0.0', '224.0.0.1', '01.2.3.4', '1.2.3.999', '1.2.3.4;reboot', ':123:456', 'fe80:::1'):
            self.assertIsNone(b.device_ip(ip), ip)
        for mac in ('ff:ff:ff:ff:ff:ff', '01:00:5e:00:00:01', '00:00:00:00:00:00', '02:11:22:33:44:55;reboot'):
            self.assertIsNone(b.device_mac(mac), mac)
        self.assertEqual(b.device_name('TV\u202e\x00\n'), 'TV')

    def test_inventory_name_ips_wifi_time_and_no_wan_neighbors(self):
        row = self.row()
        self.assertEqual(row['name'], 'Android-TV')
        self.assertEqual(row['ips'], {'192.168.1.20', 'fe80::123'})
        self.assertEqual(row['wifi'], {('wlan0', 'hostapd.wlan0')})
        self.assertNotIn('02:00:00:00:00:01', self.devices.rows)
        self.tick.return_value = 4900
        text = self.devices.describe(self.row())
        self.assertIn('с первой фиксации ботом ~1ч 20м', text)
        self.assertIn('аренда: ещё 11ч 6м', text)
        self.assertIn('Wi-Fi: wlan0', text)
        self.assertEqual(self.mutation_calls(), [])
        self.assertFalse(any(c.args[0][0] in ('ping', 'curl') for c in self.runner.call_args_list))

    def test_ethers_unknown_expired_and_permanent_leases(self):
        self.neigh, self.clients = '', {}
        Path(b.LEASES).write_text('9000 ' + self.MAC + ' 192.168.1.20 * *\n0 ' + self.OTHER + ' 192.168.1.30 * *\n')
        Path(b.ETHERS).write_text(self.MAC + ' Living-Room-TV\n' + self.OTHER + ' 192.168.1.30\n')
        rows = self.devices.scan()
        self.assertEqual(rows[self.MAC]['name'], 'Living-Room-TV')
        self.assertIsNone(rows[self.MAC]['first'])
        self.assertIn('аренда истекла', self.devices.describe(rows[self.MAC]))
        self.assertEqual(rows[self.OTHER]['name'], 'Неизвестное устройство')
        self.assertIn('срок аренды недоступен', self.devices.describe(rows[self.OTHER]))
        self.assertIn(self.OTHER, self.devices.seen)

    def test_missing_optional_tools_files_and_lan_type_not_falsely_wifi(self):
        Path(b.LEASES).unlink()
        self.devices.tools = dict(ip='ip', fw4='fw4')
        row = self.row()
        self.assertIn('LAN/ARP/ND: br-lan', self.devices.describe(row))
        self.assertIn('Wi-Fi не подтверждён', self.devices.describe(row))
        self.devices.tools = {}
        self.assertEqual(self.devices.scan(), {})
        self.assertTrue(self.devices.notices)

    def test_iw_fallback_only_when_hostapd_unavailable(self):
        self.row()
        self.assertFalse(any(c.args[0][0] == 'iw' for c in self.runner.call_args_list))
        self.objects = ''
        row = self.row()
        self.assertEqual(row['wifi'], {('wlan0', '')})
        self.assertTrue(any(c.args[0] == ['iw', 'dev', 'wlan0', 'station', 'dump'] for c in self.runner.call_args_list))

    def test_block_creates_persistent_all_zone_rule_flushes_only_target_and_deauths(self):
        expected = self.devices.identity(self.row())
        text = self.devices.change(C, self.MAC, True, expected)
        batch = next(c.kwargs['data'] for c in self.runner.call_args_list if c.args[0] == ['uci', 'batch'])
        key = 'firewall.bot_block_021122334455'
        for line in (key + '=rule', key + ".src='*'", key + ".dest='*'", key + ".src_mac='" + self.MAC + "'", key + ".family='any'", key + ".target='REJECT'", 'reorder ' + key + '=0', 'commit firewall'):
            self.assertIn(line, batch)
        self.assertNotIn('passwall2.', batch)
        self.assertIn('set ' + key + '_input=rule', batch)
        self.assertNotIn(key + '_input.dest=', batch)
        self.assertIn('reorder ' + key + '_input=0', batch)
        self.assertIn(call(['fw4', 'check'], timeout=15), self.runner.call_args_list)
        self.assertIn(call(['fw4', 'reload'], timeout=30), self.runner.call_args_list)
        flush = [c.args[0] for c in self.runner.call_args_list if c.args[0][0] == 'conntrack']
        self.assertEqual({a[-1] for a in flush}, {'192.168.1.20', 'fe80::123'})
        self.assertEqual(len(flush), 4)
        kick = next(c.args[0] for c in self.runner.call_args_list if 'del_client' in c.args[0])
        self.assertEqual(json.loads(kick[-1]), dict(addr=self.MAC, reason=5, deauth=True, ban_time=0))
        self.assertIn('L2-обмен', text)
        self.assertFalse(any(c.args[0] in ([b.PW, 'stop'], [b.PW, 'disable'], [b.PW, 'restart']) for c in self.runner.call_args_list))

    def test_unblock_offline_client_removes_only_owned_rule(self):
        self.neigh, self.clients = '', {}
        Path(b.LEASES).unlink()
        self.firewall_text += self.owned()
        row = self.row()
        self.assertTrue(row['blocked'])
        self.assertEqual(row['ips'], set())
        text = self.devices.change(C, self.MAC, False, self.devices.identity(row))
        batch = next(c.kwargs['data'] for c in self.runner.call_args_list if c.args[0] == ['uci', 'batch'])
        self.assertEqual(batch, 'delete firewall.bot_block_021122334455\ndelete firewall.bot_block_021122334455_input\ncommit firewall\n')
        self.assertNotIn('conntrack', str(self.mutation_calls()))
        self.assertIn('разблокирован', text)

    def test_name_collision_and_manually_edited_bot_rules_are_never_deleted(self):
        for rule in ("firewall.bot_block_021122334455=zone\n", self.owned().replace(".target='REJECT'", ".target='ACCEPT'"), self.owned() + "firewall.bot_block_021122334455.src_ip='192.168.1.25'\n"):
            self.firewall_text = rule
            row = self.row()
            self.assertTrue(row['conflict'])
            with self.assertRaises(b.Failure):
                self.devices.change(C, self.MAC, False, self.devices.identity(row))
        self.assertEqual(self.mutation_calls(), [])

    def test_changed_identity_pending_uci_or_stopped_passwall_prevent_mutation(self):
        expected = self.devices.identity(self.row())
        Path(b.LEASES).write_text('50000 ' + self.MAC + ' 192.168.1.21 renamed *\n')
        with self.assertRaises(b.Failure):
            self.devices.change(C, self.MAC, True, expected)
        expected = self.devices.identity(self.row())
        self.dirty = 'firewall.some_rule=rule'
        with self.assertRaises(b.Failure):
            self.devices.change(C, self.MAC, True, expected)
        self.dirty, self.running = '', 1
        with self.assertRaises(b.Failure):
            self.devices.change(C, self.MAC, True, expected)
        self.assertEqual(self.mutation_calls(), [])

    def test_fw4_check_reload_or_uci_failure_restores_original_and_does_not_kick(self):
        for command in (['uci', 'batch'], ['fw4', 'check'], ['fw4', 'reload']):
            original = Path(b.FIREWALL).read_text()
            Path(b.FIREWALL).chmod(0o640)
            expected = self.devices.identity(self.row())
            self.fail = tuple(command)
            self.runner.reset_mock()
            with self.assertRaises(b.Failure):
                self.devices.change(C, self.MAC, True, expected)
            self.assertEqual(Path(b.FIREWALL).read_text(), original)
            self.assertEqual(Path(b.FIREWALL).stat().st_mode & 0o777, 0o640)
            self.assertFalse(any(c.args[0][0] == 'conntrack' or 'del_client' in c.args[0] for c in self.runner.call_args_list))
            self.assertIn(call(['uci', 'revert', 'firewall'], check=False), self.runner.call_args_list)
            actions = [c.args[0] for c in self.runner.call_args_list if c.args[0][0] == 'fw4']
            self.assertEqual(actions, [['fw4', 'check'], ['fw4', 'reload'], ['fw4', 'check'], ['fw4', 'reload']] if command == ['fw4', 'reload'] else [['fw4', 'check']] if command == ['fw4', 'check'] else [])

    def test_failed_check_preserves_firewall_bytes_without_reload_even_with_crlf(self):
        original = b"# original CRLF\r\nconfig defaults\r\n"
        Path(b.FIREWALL).write_bytes(original)
        row = self.row()
        self.fail = ('fw4', 'check')
        self.runner.reset_mock()
        with self.assertRaisesRegex(b.Failure, 'reload не выполнялся'):
            self.devices.change(C, self.MAC, True, self.devices.identity(row))
        self.assertEqual(Path(b.FIREWALL).read_bytes(), original)
        self.assertFalse(any(c.args[0] == ['fw4', 'reload'] for c in self.runner.call_args_list))

    def test_conntrack_nonzero_for_ipv4_and_ipv6_is_reported_without_failing_action(self):
        row = self.row()
        original_command = self.command
        def command(args, **kwargs):
            if args[0] == 'conntrack':
                return subprocess.CompletedProcess(args, 3, '', 'unsupported')
            return original_command(args, **kwargs)
        self.runner.side_effect = command
        text = self.devices.change(C, self.MAC, True, self.devices.identity(row))
        self.assertIn('MAC заблокирован', text)
        self.assertIn('conntrack завершился ошибкой', text)
        families = {c.args[0][3] for c in self.runner.call_args_list if c.args[0][0] == 'conntrack'}
        self.assertEqual(families, {'ipv4', 'ipv6'})

    def test_no_conntrack_or_failed_wifi_kick_is_reported_without_losing_rule(self):
        self.devices.tools['conntrack'] = None
        expected = self.devices.identity(self.row())
        self.fail = ('ubus', '-S', 'call', 'hostapd.wlan0', 'del_client', json.dumps(dict(addr=self.MAC, reason=5, deauth=True, ban_time=0)))
        text = self.devices.change(C, self.MAC, True, expected)
        self.assertIn('Нет conntrack', text)
        self.assertIn(call(['iw', 'dev', 'wlan0', 'station', 'del', self.MAC], timeout=5, check=False), self.runner.call_args_list)

    def test_ambiguous_ip_does_not_flush_other_clients(self):
        Path(b.LEASES).write_text('50000 ' + self.MAC + ' 192.168.1.20 Android-TV *\n50000 ' + self.OTHER + ' 192.168.1.20 laptop *\n')
        expected = self.devices.identity(self.row())
        text = self.devices.change(C, self.MAC, True, expected)
        self.assertIn('неоднозначная', text)
        flush = [c.args[0][-1] for c in self.runner.call_args_list if c.args[0][0] == 'conntrack']
        self.assertNotIn('192.168.1.20', flush)
        self.assertIn('fe80::123', flush)

    def test_inventory_and_seen_cache_are_bounded_and_old_observations_expire(self):
        self.devices.seen = {'02:00:%02x:%02x:00:01' % (i // 256, i % 256): (1, 1) for i in range(900)}
        self.row()
        self.assertLessEqual(len(self.devices.seen), b.DEVICE_LIMIT * 2)
        self.tick.return_value = 90000
        row = self.row()
        self.assertEqual(row['first'], 90000)
        self.assertLessEqual(len(self.devices.seen), b.DEVICE_LIMIT * 2)

    def test_devices_ui_confirmation_one_shot_expiry_authorization_and_no_page_forks(self):
        api = Mock()
        api.call.return_value = {'message_id': 10}
        bot = b.Bot(C.copy(), api, self.control)
        bot.devices = self.devices
        def callback(data, uid=42, mid=10):
            return {'callback_query': {'id': 'q', 'from': {'id': uid}, 'data': data,
                'message': {'message_id': mid, 'chat': {'id': uid, 'type': 'private'}}}}
        bot.handle(callback('devices', uid=99))
        self.runner.assert_not_called()
        self.assertIn('📱 Устройства', str(bot.menu('home')))
        bot.handle(callback('devices'))
        self.assertIn('Android-TV', str(api.call.call_args))
        self.runner.reset_mock()
        bot.handle(callback('dev:page:0'))
        self.runner.assert_not_called()
        bot.handle(callback('dev:block:021122334455'))
        warning = str(api.call.call_args)
        for word in ('собственное устройство', 'Android-TV', '192.168.1.20', self.MAC, '60 секунд'):
            self.assertIn(word, warning)
        self.assertEqual(self.mutation_calls(), [])
        nonce = bot.pending[0]
        with patch.object(self.devices, 'change', return_value='done') as change:
            bot.handle(callback('confirm:' + nonce, mid=11))
            change.assert_not_called()
            self.assertIsNone(bot.device_confirm)
        bot.handle(callback('dev:block:021122334455'))
        nonce = bot.pending[0]
        with patch.object(self.devices, 'change', return_value='done') as change:
            bot.handle(callback('confirm:' + nonce))
            bot.handle(callback('confirm:' + nonce))
            change.assert_called_once()
            self.assertEqual(change.call_args.args[0:3], (C, self.MAC, True))
        self.row()
        bot.handle(callback('dev:block:021122334455'))
        nonce = bot.pending[0]
        self.tick.return_value += 61
        with patch.object(self.devices, 'change') as change:
            bot.handle(callback('confirm:' + nonce))
            change.assert_not_called()
        self.assertIsNone(bot.device_confirm)

    def test_confirmed_device_action_is_consumed_once_and_navigation_uses_edits(self):
        api = Mock()
        api.call.return_value = {'message_id': 10}
        bot = b.Bot(C.copy(), api, self.control)
        bot.devices = self.devices
        self.row()
        def callback(data):
            return {'callback_query': {'id': 'q', 'from': {'id': 42}, 'data': data,
                'message': {'message_id': 10, 'chat': {'id': 42, 'type': 'private'}}}}
        bot.handle(callback('dev:block:021122334455'))
        nonce = bot.pending[0]
        expected = bot.device_confirm[3]
        with patch.object(self.devices, 'change', return_value='blocked') as change:
            bot.handle(callback('confirm:' + nonce))
            change.assert_called_once_with(bot.c, self.MAC, True, expected)
            bot.handle(callback('confirm:' + nonce))
            self.assertEqual(change.call_count, 1)
        self.assertIsNone(bot.device_confirm)
        self.assertEqual(self.devices.rows, {})
        self.assertFalse(any(c.args[0] == 'sendMessage' for c in api.call.call_args_list))

    def test_expired_and_unknown_leases_do_not_claim_online_uptime(self):
        self.clients, self.neigh = {}, ''
        Path(b.LEASES).write_text('9000 ' + self.MAC + ' 192.168.1.20 * *\n0 ' + self.OTHER + ' 192.168.1.21\n')
        Path(b.ETHERS).write_text(self.MAC + ' living-room-tv\n')
        rows = self.devices.scan()
        self.assertEqual(rows[self.MAC]['name'], 'living-room-tv')
        self.assertEqual(rows[self.OTHER]['name'], 'Неизвестное устройство')
        self.assertIsNone(rows[self.MAC]['first'])
        self.assertIn('аренда истекла', self.devices.describe(rows[self.MAC]))
        self.assertIn('время активности неизвестно', self.devices.describe(rows[self.MAC]))
        self.assertIn('срок аренды недоступен', self.devices.describe(rows[self.OTHER]))

    def test_iw_fallback_and_unavailable_optional_tools_keep_inventory_readonly(self):
        self.devices.tools['ubus'] = None
        row = self.row()
        self.assertEqual(row['wifi'], {('wlan0', '')})
        self.assertIn('LAN-интерфейсы', ' '.join(self.devices.notices))
        self.devices.tools.update(ip=None, iw=None, fw4=None, conntrack=None)
        row = self.row()
        self.assertEqual(row['wifi'], set())
        self.assertEqual(row['ips'], {'192.168.1.20'})
        self.assertIn('ARP/ND недоступен', ' '.join(self.devices.notices))
        with self.assertRaises(b.Failure):
            self.devices.change(C, self.MAC, True, self.devices.identity(row))
        self.assertEqual(self.mutation_calls(), [])

    def test_blocked_clients_are_prioritized_and_inventory_limits_are_reported(self):
        offline = '02:99:88:77:66:55'
        self.firewall_text += self.owned(offline)
        with patch.object(b, 'DEVICE_LIMIT', 2):
            rows = self.devices.scan()
            self.assertEqual(len(rows), 2)
            self.assertIn(offline, rows)
            self.assertTrue(rows[offline]['blocked'])
            self.assertIn('ограничен', ' '.join(self.devices.notices))

    def test_partial_rule_pair_is_a_conflict_not_an_unrestricted_delete(self):
        self.firewall_text = self.owned().split('firewall.bot_block_021122334455_input=rule')[0]
        row = self.row()
        self.assertTrue(row['conflict'])
        self.assertFalse(row['blocked'])
        with self.assertRaises(b.Failure):
            self.devices.change(C, self.MAC, False, self.devices.identity(row))
        self.assertEqual(self.mutation_calls(), [])

    def test_wifi_kick_failure_reports_partial_result_after_firewall_success(self):
        row = self.row()
        self.devices.tools['iw'] = None
        self.fail = ('ubus', '-S', 'call', 'hostapd.wlan0', 'del_client', json.dumps(dict(addr=self.MAC, reason=5, deauth=True, ban_time=0)))
        text = self.devices.change(C, self.MAC, True, self.devices.identity(row))
        self.assertIn('Не удалось отключить Wi-Fi', text)
        self.assertIn('MAC заблокирован', text)
        self.assertIn(call(['fw4', 'reload'], timeout=30), self.runner.call_args_list)
        flush = [c for c in self.runner.call_args_list if c.args[0][0] == 'conntrack']
        self.assertTrue(all(c.kwargs.get('quiet') for c in flush))

    def test_only_wan_neighbor_without_lease_or_wifi_is_excluded(self):
        Path(b.LEASES).unlink()
        self.clients = {}
        self.neigh = '203.0.113.1 dev eth1 lladdr ' + self.OTHER + ' REACHABLE\n'
        self.assertEqual(self.devices.scan(), {})

    def test_list_pagination_payloads_and_text_are_bounded(self):
        row = self.row()
        for n in range(8):
            mac = '02:11:22:33:44:%02x' % n
            cloned = dict(row, mac=mac, name='Тестовое-устройство-' + str(n),
                          ips={'2001:db8:%x::1234' % i for i in range(8)},
                          ifaces={'bridge-' + str(i) for i in range(16)}, wifi=set())
            self.devices.rows[mac] = cloned
        bot = b.Bot(C.copy(), Mock(), self.control)
        bot.devices = self.devices
        self.runner.reset_mock()
        text, rows = bot.device_menu(0)
        self.assertLess(len(text), 3900)
        self.assertIn('dev:page:1', str(rows))
        for group in rows:
            for button in group:
                self.assertLessEqual(len(button['callback_data'].encode()), 64)
        self.runner.assert_not_called()

    def test_device_confirmation_notification_failure_and_navigation_cancel_action(self):
        api = Mock()
        api.call.return_value = {'message_id': 10}
        bot = b.Bot(C.copy(), api, self.control)
        bot.devices = self.devices
        self.row()
        with patch.object(bot, 'confirm', side_effect=b.Failure('offline')):
            with self.assertRaises(b.Failure):
                bot.device_callback('dev:block:021122334455', 42, 10)
        self.assertIsNone(bot.device_confirm)
        bot.device_callback('dev:block:021122334455', 42, 10)
        bot.handle({'message': {'from': {'id': 42}, 'chat': {'id': 42, 'type': 'private'}, 'date': 10000, 'text': '/start'}})
        self.assertIsNone(bot.pending)
        self.assertIsNone(bot.device_confirm)
        self.assertEqual(self.mutation_calls(), [])


class TelegramTests(Sandbox):
    def setUp(self):
        super().setUp()
        self.api = Mock()
        self.api.call.return_value = {'message_id': 100}
        self.bot = b.Bot(C.copy(), self.api, self.control)

    def callback(self, data, uid=42, kind='private', mid=10):
        return {'callback_query': {'id': 'q', 'from': {'id': uid}, 'data': data,
                                  'message': {'message_id': mid, 'chat': {'id': uid, 'type': kind}}}}

    def test_send_document_streams_with_content_length(self):
        path = self.root / 'upload-backup.gz'
        path.write_bytes(b'x' * (b.CHUNK * 3 + 7))
        api = b.Telegram('123:secret')
        seen = []
        def request(req):
            self.assertTrue(req.full_url.endswith('/sendDocument'))
            self.assertNotIsInstance(req.data, bytes)
            sizes = [len(chunk) for chunk in req.data]
            self.assertEqual(sum(sizes), int(req.get_header('Content-length')))
            self.assertLessEqual(max(sizes), b.CHUNK)
            seen.append(True)
            return io.BytesIO(b'{"ok":true,"result":{}}')
        api.request = request
        api.document(42, str(path))
        self.assertEqual(seen, [True])

    def test_restore_download_error_and_expiry_clean_private_tmp(self):
        self.api.download.side_effect = b.Failure('offline')
        with patch.object(b, 'safe_live'), self.assertRaises(b.Failure):
            self.bot.receive_restore(42, dict(file_id='f', file_size=100, file_name='backup.tgz'))
        self.assertFalse(Path(b.WORK).exists())
        self.private()
        self.bot.restore_names = ['etc/config/dhcp']
        self.bot.pending = ('token', 'restore', time.monotonic() - 1, 100)
        self.bot.expire()
        self.assertFalse(Path(b.WORK).exists())
        self.assertIsNone(self.bot.pending)

    def test_restore_pre_action_notification_failure_cleans_staging(self):
        self.private()
        self.bot.restore_names = ['etc/config/dhcp']
        self.bot.pending = ('token', 'restore', time.monotonic() + 60, 10)
        self.api.call.side_effect = [None, b.Failure('offline'), b.Failure('offline')]
        with self.assertRaises(b.Failure):
            self.bot.handle(self.callback('confirm:token'))
        self.assertFalse(Path(b.WORK).exists())

    def test_exclusive_lock_blocks_second_instance_before_tmp_cleanup(self):
        lockpath = self.root / 'lock'
        # POSIX record locks are per-process; the competing owner must be a child.
        code = "import os,sys; f=open(sys.argv[1],'w'); os.lockf(f.fileno(), os.F_TLOCK, 0); print('ready',flush=True); sys.stdin.read()"
        with subprocess.Popen(['python3', '-c', code, str(lockpath)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as holder:
            try:
                self.assertEqual(holder.stdout.readline().strip(), 'ready')
                with patch.object(b, 'LOCK', str(lockpath)), patch.object(b, 'run_main') as runner:
                    b.main()
                    runner.assert_not_called()
            finally:
                holder.communicate('', timeout=5)

    def test_rollback_requires_confirmation_and_prelaunch_notification(self):
        script = self.root / 'rollback-pre-bot.sh'
        script.write_text('#!/bin/sh\nexit 0\n')
        script.chmod(0o700)
        logfile = self.root / 'rollback.log'
        original_open = os.open
        def relocated_open(path, flags, mode=0o777):
            return original_open(str(logfile) if path == '/tmp/zapret_bot_rollback.log' else path, flags, mode)
        with patch.object(b, 'ROLLBACK', str(script)), patch.object(b.os, 'open', side_effect=relocated_open), \
             patch.object(b.os, 'stat', wraps=os.stat) as stat, patch.object(b.subprocess, 'Popen') as process:
            # The API is mocked; this is a policy test even if host tests run as non-root.
            actual = script.stat()
            fields = list(actual)
            fields[4] = 0
            fake = os.stat_result(fields)
            stat.side_effect = lambda path, *a, **kw: fake if str(path) == str(script) else stat._mock_wraps(path, *a, **kw)
            self.bot.handle(self.callback('rollback'))
            process.assert_not_called()
            token = self.bot.pending[0]
            self.bot.handle(self.callback('confirm:' + token))
            self.assertEqual(process.call_args.args[0], ['/bin/sh', str(script), '--from-bot'])
            self.assertTrue(process.call_args.kwargs['start_new_session'])
            self.assertIn('Бот остановится', str(self.api.call.call_args_list))
            process.reset_mock()
            self.api.call.side_effect = b.Failure('offline')
            with self.assertRaises(b.Failure):
                self.bot.execute('rollback', 42, 10)
            process.assert_not_called()

    def test_rollback_notification_failure_never_launches_shell(self):
        script = self.root / 'rollback-pre-bot.sh'
        script.write_text('#!/bin/sh\nexit 0\n')
        script.chmod(0o700)
        self.api.call.side_effect = b.Failure('offline')
        with patch.object(b, 'ROLLBACK', str(script)), patch.object(b, 'safe_parents'), \
             patch.object(b.os, 'stat') as stat, patch.object(b.subprocess, 'Popen') as process:
            stat.return_value.st_uid = 0
            stat.return_value.st_mode = 0o100700
            with patch.object(b.os.path, 'isfile', return_value=True), patch.object(b.os.path, 'islink', return_value=False):
                with self.assertRaises(b.Failure):
                    self.bot.execute('rollback', 42, 10)
            process.assert_not_called()

    def test_foreign_callbacks_and_legacy_modes_do_nothing(self):
        with patch.object(self.control, 'apply_mode') as mode:
            self.bot.handle(self.callback('mode:1', uid=99))
            self.bot.handle(self.callback('mode:1', kind='group'))
            self.api.call.assert_not_called()
            for old in ('mode:3', 'mode:4', 'pw:stop', 'pw:disable'):
                self.bot.handle(self.callback(old))
            mode.assert_not_called()
            self.assertIsNone(self.bot.pending)

    def test_confirm_one_use_and_no_action_on_notification_failure(self):
        self.bot.handle(self.callback('mode:2'))
        token = self.bot.pending[0]
        with patch.object(self.control, 'apply_mode') as mode:
            self.bot.handle(self.callback('confirm:' + token))
            self.bot.handle(self.callback('confirm:' + token))
            mode.assert_called_once_with('2')
        self.bot.handle(self.callback('mode:2'))
        token = self.bot.pending[0]
        self.api.call.side_effect = [None, b.Failure('offline'), b.Failure('offline')]
        with patch.object(self.control, 'apply_mode') as mode:
            with self.assertRaises(b.Failure):
                self.bot.handle(self.callback('confirm:' + token))
            mode.assert_not_called()

    def test_menu_exposes_backup_and_restart_not_direct(self):
        self.assertIn('Бэкап', str(self.bot.menu('home')))
        with patch.object(self.control, 'configured_mode', return_value='1'):
            text = str(self.bot.menu('routes'))
        self.assertIn('pw:restart', text)
        self.assertNotIn('mode:3', text)
        self.assertNotIn('pw:stop', text)
        self.assertIn('zap:restart', str(self.bot.menu('strategies')))

    def test_restore_confirmation_and_cleanup_on_cancel_expire(self):
        for expire in (False, True):
            with self.subTest(expire=expire), patch.object(b, 'safe_live'), patch.object(self.api, 'download') as download, patch.object(b, 'unpack_checked', return_value=['etc/config/dhcp']), patch.object(b, 'validate_restore'):
                download.side_effect = lambda file_id, path: Path(path).write_bytes(b'archive')
                self.bot.receive_restore(42, {'file_id': 'f', 'file_name': 'a.tgz', 'file_size': 7})
                self.assertEqual(self.bot.pending[1], 'restore')
                self.assertIn('/etc/config/dhcp', str(self.api.call.call_args))
                if expire:
                    nonce, action, _, mid = self.bot.pending
                    self.bot.pending = (nonce, action, time.monotonic() - 1, mid)
                    self.bot.expire()
                else:
                    self.bot.handle(self.callback('home'))
                self.assertFalse(Path(b.WORK).exists())

    def test_download_or_validation_failure_cleans_staging(self):
        self.api.download.side_effect = b.Failure('network')
        with patch.object(b, 'safe_live'), self.assertRaises(b.Failure):
            self.bot.receive_restore(42, {'file_id': 'f', 'file_name': 'a.tgz', 'file_size': 7})
        self.assertFalse(Path(b.WORK).exists())

    def test_backup_cleanup_after_upload_failure(self):
        self.api.document.side_effect = b.Failure('upload')
        with patch.object(b, 'safe_live'), self.assertRaises(b.Failure):
            self.bot.execute('backup', 42, 10)
        self.assertFalse(Path(b.BACKUP).exists())

    def test_send_document_is_streamed_with_length(self):
        path = self.root / 'archive.tgz'; path.write_bytes(b'x' * 100000)
        api = b.Telegram('123:secret')
        def consume(request):
            self.assertTrue(request.full_url.endswith('/sendDocument'))
            self.assertNotIsInstance(request.data, bytes)
            sizes = [len(chunk) for chunk in request.data]
            self.assertLessEqual(max(sizes), b.CHUNK)
            self.assertEqual(sum(sizes), int(request.get_header('Content-length')))
            return io.BytesIO(b'{"ok":true}')
        api.request = Mock(side_effect=consume)
        api.document(42, str(path))
        self.assertIsNone(api.request.call_args.args[0].data.gi_frame)

    def test_download_checks_actual_size_and_sanitizes_network_errors(self):
        api = b.Telegram('123:VERYSECRET')
        api.call = Mock(return_value={'file_path': 'documents/file_1.tgz'})
        api.request = Mock(return_value=io.BytesIO(b'123456789'))
        with patch.object(b, 'LIMIT', 8), self.assertRaises(b.Failure):
            api.download('f', str(self.root / 'download'))
        api.opener = Mock()
        api.opener.open.side_effect = OSError('https://api.telegram.org/bot123:VERYSECRET/')
        api.request = types.MethodType(b.Telegram.request, api)
        with self.assertRaises(b.Failure) as caught:
            api.request('anything')
        self.assertNotIn('VERYSECRET', str(caught.exception))

    def test_long_poll_30_backoff_and_no_background_probe(self):
        api = Mock()
        events = 0
        def api_call(method, **kwargs):
            nonlocal events
            if method == 'deleteWebhook':
                return True
            self.assertEqual(kwargs['timeout'], 30)
            events += 1
            if events > 7:
                raise KeyboardInterrupt()
            raise b.Failure('offline')
        api.call.side_effect = api_call
        with patch.object(b, 'safe_live'), patch.object(b, 'LOCK', str(self.root / 'lock')), patch.object(b, 'Telegram', return_value=api), patch.object(b.time, 'sleep') as sleep, patch.object(b, 'probe') as probe, patch.object(b.Devices, 'scan') as devices_scan:
            with self.assertRaises(KeyboardInterrupt):
                b.main()
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [1, 2, 4, 8, 16, 32, 60])
        probe.assert_not_called()
        devices_scan.assert_not_called()


DISCOVERY_UCI = """passwall2.@global[0]=global
passwall2.@global[0].enabled='1'
passwall2.@global[0].node='shunt1'
passwall2.@global[0].localhost_proxy='1'
passwall2.@global[0].client_proxy='1'
passwall2.@global[0].socks_enabled='0'
passwall2.shunt1=nodes
passwall2.shunt1.protocol='_shunt'
passwall2.shunt1.Telegram='vps1'
passwall2.vps1=nodes
passwall2.vps1.protocol='vless'
passwall2.vps1.password='DO_NOT_PRINT_VPS_SECRET'
passwall2.virtual1=nodes
passwall2.virtual1.protocol='_balancing'
passwall2.Russia=shunt_rules
passwall2.Russia.domain_list='domain:ru'
passwall2.YouTube=shunt_rules
passwall2.YouTube.domain_list='domain:youtube.com geosite:youtube'
passwall2.Other=shunt_rules
passwall2.Other.domain_list='example.com'
passwall2.Telegram=shunt_rules
passwall2.Telegram.domain_list='domain:telegram.org'
"""


class DiscoveryTests(unittest.TestCase):
    def discover(self, show=DISCOVERY_UCI, changes='', show_rc=0, changes_rc=0,
                 args=('--discover',), installer=SCRIPT):
        # Run the actual shell entry point. Only awk and a fake read-only UCI are
        # available: Python, package managers, root checks and mutators must not run.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            program = root / 'installer.sh'
            program.write_text(installer)
            awk = shutil.which('awk')
            self.assertIsNotNone(awk)
            (root / 'awk').symlink_to(awk)
            stub = root / 'uci'
            stub.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$MOCK_CALLS"
case "$*" in
    '-q show passwall2') printf '%s' "$MOCK_SHOW"; exit "$MOCK_SHOW_RC" ;;
    'changes passwall2') printf '%s' "$MOCK_CHANGES"; exit "$MOCK_CHANGES_RC" ;;
    *) echo 'unexpected mutating UCI call' >&2; exit 99 ;;
esac
''')
            stub.chmod(0o755)
            calls = root / 'calls'
            env = dict(os.environ, PATH=str(root), MOCK_CALLS=str(calls), MOCK_SHOW=show,
                       MOCK_CHANGES=changes, MOCK_SHOW_RC=str(show_rc), MOCK_CHANGES_RC=str(changes_rc))
            result = subprocess.run(['/bin/sh', str(program), *args], env=env,
                                    capture_output=True, text=True, timeout=5)
            logged = calls.read_text().splitlines() if calls.exists() else []
            created = {path.name for path in root.iterdir()}
            self.assertLessEqual(created, {'installer.sh', 'awk', 'uci', 'calls'})
            self.assertTrue(all(call in ('-q show passwall2', 'changes passwall2') for call in logged))
            return result, logged

    def test_discover_works_without_python_root_token_or_packages_and_is_read_only(self):
        result, calls = self.discover()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['-q show passwall2', 'changes passwall2'])
        for assignment in ("PW_GLOBAL='@global[0]'", "PW_SHUNT_NODE='shunt1'", "PW_VPS_NODE='vps1'",
                           "PW_RU_RULE='Russia'", "PW_YOUTUBE_RULE='YouTube'", "PW_NODE_OPTION='node'",
                           "PW_UDP_OPTION=''"):
            self.assertIn(assignment, result.stdout)
        self.assertIn('Явных блокировок не найдено', result.stdout)
        self.assertNotIn("PW_VPS_NODE='virtual1'", result.stdout)
        self.assertNotIn("PW_VPS_NODE='shunt1'", result.stdout)
        self.assertNotIn('DO_NOT_PRINT_VPS_SECRET', result.stdout + result.stderr)
        self.assertLess(result.stdout.index('# 1. Russia'), result.stdout.index('# 2. YouTube'))
        self.assertLess(result.stdout.index('# 2. YouTube'), result.stdout.index('# 3. Other'))

    def test_discovery_handles_multiline_domains(self):
        show = DISCOVERY_UCI.replace("domain:ru", "geoip:ru\ndomain:ru")
        result, _ = self.discover(show)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PW_RU_RULE='Russia'", result.stdout)
        self.assertNotIn('добавьте domain:ru', result.stdout)

    def test_legacy_tcp_udp_options_and_named_global(self):
        show = DISCOVERY_UCI.replace('@global[0]', 'main').replace('.node=', '.tcp_node=')
        show += "passwall2.main.udp_node='shunt1'\n"
        result, _ = self.discover(show)
        self.assertEqual(result.returncode, 0, result.stderr)
        for assignment in ("PW_GLOBAL='main'", "PW_NODE_OPTION='tcp_node'", "PW_UDP_OPTION='udp_node'"):
            self.assertIn(assignment, result.stdout)
        self.assertNotIn("PW_NODE_OPTION='node'", result.stdout)

    def test_acl_dirty_state_and_wrong_order_reported_together_without_secret_values(self):
        show = DISCOVERY_UCI.replace('passwall2.Russia=shunt_rules', 'passwall2.YouTube=shunt_rules', 1)
        # Reorder section declarations; properties still attach to their own IDs.
        marker = show.rfind('passwall2.YouTube=shunt_rules')
        show = show[:marker] + show[marker:].replace('passwall2.YouTube=shunt_rules', 'passwall2.Russia=shunt_rules', 1)
        show += "passwall2.@acl_rule[0]=acl_rule\npasswall2.@acl_rule[0].enabled='1'\n"
        result, _ = self.discover(show, "passwall2.vps1.password='PENDING_SECRET'\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('несохранённые uci changes passwall2', result.stdout)
        self.assertIn('Включён ACL @acl_rule[0]', result.stdout)
        self.assertIn('Неверный порядок', result.stdout)
        self.assertIn('LuCI', result.stdout)
        self.assertNotIn('PENDING_SECRET', result.stdout + result.stderr)
        self.assertNotIn('DO_NOT_PRINT_VPS_SECRET', result.stdout + result.stderr)

    def test_rules_checked_within_shunt_group_not_global_order(self):
        show = DISCOVERY_UCI + "passwall2.shunt1.shunt_group='Target'\n"
        show += "passwall2.Russia.group='target'\npasswall2.YouTube.group='TARGET'\npasswall2.Telegram.group='target'\n"
        show = 'passwall2.unrelated=shunt_rules\npasswall2.unrelated.domain_list=other.com\n' + show
        result, _ = self.discover(show)
        self.assertIn('Явных блокировок не найдено', result.stdout)
        self.assertNotIn('Неверный порядок', result.stdout)

    def test_ambiguous_roles_not_silently_guessed(self):
        show = DISCOVERY_UCI + "passwall2.Russia2=shunt_rules\npasswall2.Russia2.domain_list='domain:su'\n"
        result, _ = self.discover(show)
        self.assertIn('не определены однозначно', result.stdout)
        self.assertNotIn("PW_RU_RULE='", result.stdout)
        self.assertNotIn("PW_YOUTUBE_RULE='", result.stdout)

    def test_explicit_role_ids_take_precedence_over_heuristics(self):
        show = DISCOVERY_UCI.replace('Russia', 'rule_a').replace('YouTube', 'rule_b')
        show = show.replace('domain:ru', 'custom-russian.example').replace('geosite:youtube', 'video.example')
        script = SCRIPT.replace("PW_RU_RULE='REPLACE_RU_RULE_SECTION'", "PW_RU_RULE='rule_a'")
        script = script.replace("PW_YOUTUBE_RULE='REPLACE_YOUTUBE_RULE_SECTION'", "PW_YOUTUBE_RULE='rule_b'")
        result, _ = self.discover(show, installer=script)
        self.assertIn("PW_RU_RULE='rule_a'", result.stdout)
        self.assertIn("PW_YOUTUBE_RULE='rule_b'", result.stdout)
        self.assertIn('добавьте domain:ru либо domain:ya.ru', result.stdout)

    def test_missing_sections_empty_rules_and_proxy_switches_reported(self):
        result, _ = self.discover('')
        for message in ('Глобальная секция не найдена', 'Нет подходящего shunt-узла', 'Нет обычного VPS-узла', 'Нет shunt_rules'):
            self.assertIn(message, result.stdout)
        show = DISCOVERY_UCI.replace(".client_proxy='1'", ".client_proxy='0'")
        show = show.replace(".socks_enabled='0'", ".socks_enabled='1'")
        show = show.replace("passwall2.Other.domain_list='example.com'\n", '')
        result, _ = self.discover(show)
        for message in ('client_proxy', 'SOCKS', 'Пустое правило Other'):
            self.assertIn(message, result.stdout)

    def test_uci_failures_are_sanitized_and_never_fall_through_to_install(self):
        for show_rc, changes_rc in ((1, 0), (0, 1)):
            with self.subTest(show_rc=show_rc, changes_rc=changes_rc):
                result, _ = self.discover('SECRET_SHOW', 'SECRET_CHANGES', show_rc, changes_rc)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Ошибка', result.stderr)
                self.assertNotIn('SECRET', result.stdout + result.stderr)

    def test_unknown_or_extra_flags_fail_before_any_uci_or_install(self):
        for args in (('--unknown',), ('--discover', 'extra'), ('',)):
            with self.subTest(args=args):
                result, calls = self.discover(args=args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(calls, [])
                self.assertIn('Usage:', result.stderr)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'etc/config').mkdir(parents=True)
        (self.root / 'etc/init.d').mkdir()
        (self.root / 'root').mkdir()
        (self.root / 'opt/zapret2/ipset').mkdir(parents=True)
        self.originals = {'etc/config/passwall2': 'original pw enabled=1', 'etc/config/dhcp': 'original dhcp',
                          'etc/config/firewall': 'original firewall', 'etc/config/system': 'original system', 'opt/zapret2/config': 'original zap',
                          'etc/sysupgrade.conf': 'original sysupgrade'}
        for name, text in self.originals.items():
            (self.root / name).write_text(text)
        for name in ('passwall2', 'zapret2', 'dnsmasq', 'firewall'):
            path = self.root / 'etc/init.d' / name
            path.write_text('#!/bin/sh\ncase "$1" in enabled) exit 0 ;; *) printf "%s %s\\n" "$0" "$1" >> "$TEST_LOG" ;; esac\n')
            path.chmod(0o755)
        # Test the real shell functions, relocating their absolute router paths only.
        start = SCRIPT.index('SNAPSHOT=/etc/zapret_bot/pre_install_snapshot')
        end = SCRIPT.index('if [ "${1-}" = --rollback ]; then', start)
        self.functions = SCRIPT[start:end]
        self.functions = self.functions.replace('/etc/zapret_bot', str(self.root / 'etc/zapret_bot'))
        self.functions = self.functions.replace('/etc/init.d', str(self.root / 'etc/init.d'))
        self.functions = self.functions.replace('"/$rel', '"' + str(self.root) + '/$rel')
        self.functions = self.functions.replace('chown root:root', 'true # ownership tested by root-only installer, not changed in sandbox:')
        binpath = self.root / 'bin'
        binpath.mkdir()
        (binpath / 'id').write_text('#!/bin/sh\necho 0\n')
        (binpath / 'id').chmod(0o755)
        (binpath / 'opkg').write_text('#!/bin/sh\necho python3-light - before\n')
        (binpath / 'opkg').chmod(0o755)
        self.env = dict(os.environ, PATH=str(binpath) + ':' + os.environ['PATH'], TEST_LOG=str(self.root / 'services.log'))
        self.snapshot = self.root / 'etc/zapret_bot/pre_install_snapshot'

    def shell(self, action):
        return subprocess.run(['/bin/sh', '-c', 'set -eu\numask 077\n' + self.functions + '\n' + action],
                              env=self.env, capture_output=True, text=True, timeout=10)

    def test_generated_standalone_restores_without_installer_or_python(self):
        standalone = self.root / 'root/rollback-pre-bot.sh'
        harness = self.root / 'installer.sh'
        functions = self.functions.replace('/root/rollback-pre-bot.sh', str(standalone))
        harness.write_text('#!/bin/sh\nset -eu\numask 077\n' + functions + '\nmake_snapshot\nwrite_rollback_script\n')
        result = subprocess.run(['sh', str(harness)], env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(standalone.stat().st_mode & 0o777, 0o700)
        harness.unlink()
        (self.root / 'etc/config/system').write_text('changed')
        result = subprocess.run(['sh', str(standalone)], env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'etc/config/system').read_text(), 'original system')
        self.assertFalse(standalone.exists())

    def test_snapshot_refuses_source_parent_symlink(self):
        parent = self.root / 'opt/zapret2'
        moved = self.root / 'opt/real-zapret2'
        parent.rename(moved)
        parent.symlink_to(moved, target_is_directory=True)
        self.assertNotEqual(self.shell('make_snapshot').returncode, 0)
        self.assertFalse((self.snapshot / 'complete').exists())

    def test_boot_and_runtime_states_restored_independently(self):
        service = self.root / 'etc/init.d/passwall2'
        service.write_text('#!/bin/sh\ncase "$1" in enabled) exit 0 ;; running) exit 1 ;; *) echo "passwall2 $1" >> "$TEST_LOG" ;; esac\n')
        self.assertEqual(self.shell('make_snapshot').returncode, 0)
        self.assertEqual((self.snapshot / 'passwall2.runtime').read_text().strip(), 'stopped')
        self.assertEqual(self.shell('rollback_snapshot').returncode, 0)
        log = (self.root / 'services.log').read_text()
        self.assertIn('passwall2 enable', log)
        self.assertIn('passwall2 stop', log)
        self.assertNotIn('passwall2 restart', log)

    def test_firewall_oneshot_running_false_does_not_disable_protection(self):
        script = self.root / 'etc/init.d/firewall'
        script.write_text('#!/bin/sh\ncase "$1" in running) exit 1 ;; enabled) exit 0 ;; *) echo "firewall $1" >> "$TEST_LOG" ;; esac\n')
        self.assertEqual(self.shell('make_snapshot').returncode, 0)
        self.assertFalse((self.snapshot / 'firewall.runtime').exists())
        self.assertEqual(self.shell('rollback_snapshot').returncode, 0)
        log = (self.root / 'services.log').read_text()
        self.assertIn('firewall restart', log)
        self.assertNotIn('firewall stop', log)

    def test_snapshot_is_before_image_and_not_overwritten_on_repeat(self):
        first = self.shell('make_snapshot')
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue((self.snapshot / 'complete').exists())
        self.assertIn('python3-light', (self.snapshot / 'packages.txt').read_text())
        (self.root / 'etc/config/passwall2').write_text('modified after install')
        again = self.shell('make_snapshot')
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual((self.snapshot / 'files/etc/config/passwall2').read_text(), 'original pw enabled=1')
        self.assertIn('root/zapret_bot.py', (self.snapshot / 'absent').read_text())

    def test_offline_rollback_restores_configs_absence_and_sysupgrade(self):
        self.assertEqual(self.shell('make_snapshot').returncode, 0)
        for name in self.originals:
            (self.root / name).write_text('changed')
        (self.root / 'root/zapret_bot.py').write_text('new bot')
        result = self.shell('rollback_snapshot')
        self.assertEqual(result.returncode, 0, result.stderr)
        for name, text in self.originals.items():
            self.assertEqual((self.root / name).read_text(), text)
        self.assertFalse((self.root / 'root/zapret_bot.py').exists())
        self.assertTrue((self.snapshot / 'complete').exists())
        self.assertIn('passwall2 restart', (self.root / 'services.log').read_text())

    def test_incomplete_or_symlink_snapshots_abort_without_overwrite(self):
        self.snapshot.mkdir(parents=True)
        result = self.shell('make_snapshot')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Incomplete', result.stderr)
        self.assertEqual((self.root / 'etc/config/dhcp').read_text(), 'original dhcp')
        self.snapshot.rmdir()
        self.snapshot.symlink_to(self.root / 'root', target_is_directory=True)
        self.assertNotEqual(self.shell('make_snapshot').returncode, 0)

    def test_failed_copy_never_marks_snapshot_complete(self):
        cp = self.root / 'bin/cp'
        cp.write_text('#!/bin/sh\nexit 1\n')
        cp.chmod(0o755)
        result = self.shell('make_snapshot')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.snapshot / 'complete').exists())
        self.assertEqual((self.root / 'etc/config/dhcp').read_text(), 'original dhcp')

    def test_rollback_reports_service_failures(self):
        self.assertEqual(self.shell('make_snapshot').returncode, 0)
        script = self.root / 'etc/init.d/passwall2'
        script.write_text('#!/bin/sh\nexit 1\n')
        result = self.shell('rollback_snapshot')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('some service commands failed', result.stderr)


if __name__ == '__main__':
    unittest.main()
