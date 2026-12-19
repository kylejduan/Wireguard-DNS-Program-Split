# SPDX-License-Identifier: GPL-3.0-or-later
"""Reused nf_tables listings and memoized ruleset analysis; no system changes."""
from dataclasses import replace
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from wg_program_split import inventory, network, ownership
from test_network import BOOT, PROFILE, Kernel


class CachedInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='wgps-listing-test-', dir=Path.home())
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        state, wireguard = root / 'state', root / 'wireguard'
        state.mkdir(mode=0o700)
        wireguard.mkdir(mode=0o700)
        self.fd = ownership.open_private_dir(state, owner_uid=os.getuid())
        self.addCleanup(os.close, self.fd)
        self.kernel = Kernel()
        self.net = network.Network(PROFILE, self.fd, runner=self.kernel, boot_id=BOOT,
                                   wireguard_root=wireguard, owner_uid=os.getuid())

    def test_ipv4_batch_is_fresh_and_only_used_for_health(self):
        batch = ('ip', '-j', '-4', '-batch', '-')
        self.net.prepare(guard_blocked=True)
        self.kernel.calls.clear()
        self.net._snapshot()
        self.assertNotIn(batch, self.kernel.calls)
        self.kernel.calls.clear()
        self.assertTrue(self.net.health().ready)
        self.assertEqual([cmd for cmd in self.kernel.calls if cmd[0] == 'ip'], [
            ('ip', '-j', '-d', 'link', 'show'), batch, ('ip', '-j', '-6', 'rule', 'show')])
        self.kernel.addresses[0]['noprefixroute'] = False
        self.assertIn('interface:wgps0', self.net.health().changed)
        self.kernel.addresses[0]['noprefixroute'] = True
        self.kernel.rules.append({'priority': 40, 'fwmark': 1})
        self.assertIn('allocation:foreign', self.net.health().changed)
        self.kernel.rules.pop()
        self.kernel.routes.append({'table': self.net.allocation.routing_table, 'dst': '192.0.2.0/24'})
        self.assertIn('routing_table:foreign', self.net.health().changed)
        self.kernel.routes.pop()
        self.assertTrue(self.net.health().ready)
        self.assertEqual(self.kernel.calls.count(batch), 5)

    def test_unusable_batch_restarts_with_individual_listings_and_no_stale_results(self):
        self.net.prepare(guard_blocked=True)
        batch = ('ip', '-j', '-4', '-batch', '-')
        single = ('ip', '-j', '-4', 'rule', 'show')
        valid = self.kernel(batch, input=inventory._IP_HEALTH_BATCH)
        link = next(row for row in self.kernel.links if row['ifname'] == 'wgps0')
        mismatch = valid.replace('"ifindex": ' + str(link['ifindex']), '"ifindex": 9876')
        self.assertNotEqual(valid, mismatch)

        def runner(argv, *, input=None):
            if argv == batch:
                if broken is None:
                    raise RuntimeError('unsupported option')
                return broken
            return self.kernel(argv, input=input)

        self.net.runner = runner
        for broken in (None, '', '[] []', '[][]{}', '[null][][]', valid + '[]', valid + 'junk',
                       valid.rstrip()[:-1], mismatch, valid.replace('wgps0', 'other')):
            self.net._batch_ipv4 = True
            self.kernel.calls.clear()
            self.assertTrue(self.net.health().ready)
            self.assertEqual(self.net._batch_ipv4, broken == mismatch)
            self.assertEqual(self.kernel.calls.count(('ip', '-j', '-d', 'link', 'show')), 2)
            self.assertIn(single, self.kernel.calls)
            self.assertIn(('ip', '-j', '-4', 'address', 'show', 'dev', 'wgps0'), self.kernel.calls)
        self.kernel.calls.clear()
        self.assertTrue(self.net.health().ready)
        self.assertEqual(self.kernel.calls.count(('ip', '-j', '-d', 'link', 'show')), 1)
        self.net._batch_ipv4 = True
        self.kernel.fail_prefix = single
        with self.assertRaises(network.NetworkError):
            self.net.health()

    def test_timed_out_batch_fails_once_and_ip_listings_reject_warnings(self):
        self.net.prepare(guard_blocked=True)
        self.kernel.calls.clear()

        def runner(argv, *, input=None):
            if '-batch' in argv:
                return inventory.run_command(argv, input=input)
            return self.kernel(argv, input=input)

        self.net.runner = runner
        with patch.object(inventory, 'capture', side_effect=subprocess.TimeoutExpired(['private'], 15)) as capture:
            with self.assertRaises(network.NetworkError) as error:
                self.net.health()
            self.assertNotIn('private', str(error.exception))
            self.assertEqual(capture.call_count, 1)
            self.assertEqual(capture.call_args.kwargs['stderr_maximum'], 0)
        self.assertEqual(self.kernel.calls, [('ip', '-j', '-d', 'link', 'show')])
        with patch.object(inventory, 'capture', return_value='[]') as capture:
            inventory.run_command(('ip', '-j', '-4', 'rule', 'show'))
            self.assertEqual(capture.call_args.kwargs['stderr_maximum'], 0)

    def test_ipv4_batch_decodes_adjacent_arrays_and_ignores_json_syntax_inside_strings(self):
        rows = [[{'dst': 'default', 'dev': 'x] [\n'}], [{'priority': 0}],
                [{'ifindex': 3, 'ifname': 'wgps0', 'addr_info': []}]]
        text = '  ' + ''.join(json.dumps(row, indent=2) for row in rows) + '\r\n'
        result = inventory._ipv4_health_batch(lambda argv, *, input=None: text)
        self.assertEqual([result[k] for k in ('routes', 'rules', 'addresses')], rows)

    def test_cached_ruleset_listings_still_catch_a_foreign_edit_at_the_next_check(self):
        """A health check reuses nf_tables listings only while the kernel's
        ruleset generation is unchanged; any transaction (here, foreign mark
        and zone rules or a flush) is seen by the very next check."""
        generation = [1]
        listings = inventory.RulesetListings(lambda: generation[0])

        def runner(argv, *, input=None):
            argv = tuple(argv)
            if input is None and argv in listings.COMMANDS:
                return listings(argv, lambda: self.kernel(argv))
            if argv[:2] == ('nft', '-f') or argv[:2] == ('nft', 'delete'):
                generation[0] += 1  # The kernel commits a transaction.
            return self.kernel(argv, input=input)
        self.net.runner = runner
        self.net.prepare(guard_blocked=True)
        self.assertTrue(self.net.health().ready)
        listed = sum(call == ('nft', '-j', 'list', 'ruleset') for call in self.kernel.calls)
        self.assertTrue(self.net.health().ready)
        self.assertEqual(sum(call == ('nft', '-j', 'list', 'ruleset') for call in self.kernel.calls), listed)
        self.kernel.nft['nftables'].append({'rule': {'family': 'inet', 'table': 'foreign', 'expr': [
            {'mangle': {'key': {'ct': {'key': 'zone'}}, 'value': 1}}]}})
        generation[0] += 1
        self.assertIn('allocation:foreign', self.net.health().changed)
        self.kernel.nft['nftables'].pop()
        self.kernel.nft_save = '*mangle\n-A OUTPUT -j MARK --or-mark 0x1000000\nCOMMIT\n'
        generation[0] += 1  # An iptables-nft edit is an nf_tables transaction too.
        self.assertIn('allocation:foreign', self.net.health().changed)
        self.kernel.nft_save = ''
        generation[0] += 1
        self.assertTrue(self.net.health().ready)
        self.kernel.nft['nftables'] = []  # A foreign flush of the whole ruleset.
        generation[0] += 1
        self.assertIn('nft_table:wg_program_split', self.net.health().missing)

    def test_an_unchanged_ruleset_is_analysed_once_and_a_changed_one_again(self):
        self.net.prepare(guard_blocked=True)
        # Exercise larger listings too. Skipping their analysis cache makes
        # unchanged, large rulesets considerably more expensive to monitor.
        self.kernel.nft['nftables'].append({'metainfo': {'comment': 'x' * 262145}})
        network._foreign_nft.cache_clear()
        with patch('wg_program_split.network._nft_usage', wraps=network._nft_usage) as usage:
            for _ in range(3):
                self.assertTrue(self.net.health().ready)
            self.assertEqual(usage.call_count, 1)
            self.kernel.nft['nftables'].append({'rule': {'family': 'inet', 'table': 'foreign', 'expr': [
                {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': 0x1000000}}]}})
            self.assertIn('allocation:foreign', self.net.health().changed)
            self.assertEqual(usage.call_count, 2)
            self.kernel.nft['nftables'].append({'rule': {'family': 'inet', 'table': 'foreign', 'expr': [
                {'xt': {'type': 'target', 'name': 'MARK'}}]}})
            self.kernel.nft_save = None
            with patch('wg_program_split.inventory.shutil.which', lambda tool, path=None: None if 'nft-save' in tool else tool):
                for _ in range(2):  # An unsupported ruleset fails every check, never from a cache.
                    with self.assertRaises(network.NetworkError):
                        self.net.health()

    def test_owned_table_analysis_is_private_and_profile_independent(self):
        self.net.prepare(guard_blocked=True)
        network._owned_nft.cache_clear()
        with patch.object(network, '_digest', wraps=network._digest) as digest:
            first = self.net._snapshot()['owned_nft']
            first['comment'] = 'edited snapshot'
            second = self.net._snapshot()['owned_nft']
            self.assertNotEqual(first['comment'], second['comment'])
            self.assertEqual(sum(isinstance(call.args[0], list) for call in digest.call_args_list), 1)
            self.net.profile = replace(PROFILE, resolver='10.20.0.99')
            self.assertIn('nft_table:wg_program_split', self.net.health().changed)
            self.assertEqual(self.net._snapshot()['owned_nft']['sha256'], first['sha256'])
            self.net.profile = PROFILE
            self.assertTrue(self.net.health().ready)
            self.kernel.nft['nftables'][-1]['rule']['expr'][0]['counter']['packets'] += 1
            self.assertTrue(self.net.health().ready)
            self.kernel.nft['nftables'][-1]['rule']['expr'][1] = {'accept': None}
            self.assertIn('nft_table:wg_program_split', self.net.health().changed)
            self.kernel.nft['nftables'].append(self.kernel.nft['nftables'][0])
            for _ in range(2):
                with self.assertRaisesRegex(network.NetworkError, 'ambiguous'):
                    self.net.health()

    def test_repeated_dumps_keep_checks_fresh_and_failures_are_never_cached(self):
        self.net.prepare(guard_blocked=True)
        inventory._cached_legacy_usage.cache_clear()
        self.kernel.legacy = '-A OUTPUT -m mark --mark 0x20/0x20 -j CT --zone 7\n'
        with patch.object(inventory.shutil, 'which', return_value='fixture'), \
                patch.object(inventory, '_iptables_records', wraps=inventory._iptables_records) as parse:
            for _ in range(2):
                self.assertTrue(self.net.health().ready)
            self.assertEqual(parse.call_count, 2)  # Two distinct dump texts across eight reads.
            self.kernel.legacy = self.kernel.legacy.replace('--zone 7', '--zone 1')
            self.assertIn('allocation:foreign', self.net.health().changed)
            # Clearing the conflicting legacy rule must not leave a zone in
            # the cached nftables result for the very same listing.
            self.kernel.legacy = ''
            self.assertTrue(self.net.health().ready)
            self.kernel.legacy = '-A OUTPUT -m mark --mark 0x1000000/0x1000000 -j CT --zone 7\n'
            self.assertIn('allocation:foreign', self.net.health().changed)
            for bad in ('-A OUTPUT -j CT --zone 65536', '-A OUTPUT -j UNKNOWN', '-A OUTPUT "open'):
                self.kernel.legacy = bad
                before = parse.call_count
                for _ in range(2):
                    with self.assertRaises(network.NetworkError):
                        self.net.health()
                self.assertEqual(parse.call_count, before + 2)

    def test_combined_legacy_scan_preserves_quotes_tables_and_memory_bound(self):
        text = ('*mangle\n:CT - [0:0]\n-A OUTPUT -j CT\n'
                '*raw\n-A OUTPUT -m comment --comment "ignore\n--zone 9" '
                '-m mark --mark 0x20/0x20 -j CT --zone-orig 4 --zone-reply 5\nCOMMIT\n')
        self.assertEqual(inventory._legacy_usage(text), (0x20, frozenset({4, 5})))
        self.assertIsInstance(inventory._legacy_usage(text)[1], frozenset)
        with patch.object(inventory, '_iptables_records', wraps=inventory._iptables_records) as parse:
            for _ in range(2):
                self.assertEqual(inventory._legacy_usage('#' + 'x' * 262144 + '\n' + text),
                                 (0x20, frozenset({4, 5})))
            self.assertEqual(parse.call_count, 2)


def rules(name, flags=None):
    table = {'family': 'inet', 'name': name, 'handle': 1, **({'flags': flags} if flags else {})}
    return json.dumps({'nftables': [{'metainfo': {'json_schema_version': 1}}, {'table': table}]})


class RulesetListingTests(unittest.TestCase):
    def setUp(self):
        self.generation, self.runs = [5], []
        self.listings = inventory.RulesetListings(self.read)

    def read(self):
        if self.generation[0] is None:
            raise OSError('netlink unavailable')
        return self.generation[0]

    def list(self, name='rules', during=None, flags=None, argv=('nft', '-j', 'list', 'ruleset')):
        def run():
            self.runs.append(name)
            if during is not None:
                self.generation[0] = during
            return rules(name, flags)
        return json.loads(self.listings(argv, run))['nftables'][1]['table']['name']

    def test_listing_is_reused_only_at_the_generation_it_was_bracketed_by(self):
        self.assertEqual(self.list('first'), 'first')
        self.assertEqual(self.list('second'), 'first')
        self.assertEqual(self.runs, ['first'])
        self.generation[0] = 6
        self.assertEqual(self.list('third'), 'third')
        self.assertEqual(self.runs, ['first', 'third'])

    def test_listing_raced_by_a_transaction_or_without_a_generation_is_never_reused(self):
        self.assertEqual(self.list('raced', during=6), 'raced')
        self.assertEqual(self.list('after'), 'after')
        self.generation[0] = None
        self.assertEqual(self.list('unavailable'), 'unavailable')
        self.assertEqual(self.list('again'), 'again')
        self.generation[0] = 6
        self.assertEqual(self.list('fresh'), 'fresh')
        self.assertEqual(self.runs, ['raced', 'after', 'unavailable', 'again', 'fresh'])

    def test_owner_bound_table_disables_reuse_until_it_is_gone(self):
        """The kernel deletes an owner-bound table when its socket closes,
        without a new generation: while one is listed, nothing is reused."""
        save = ('iptables-nft-save',)
        for flags in ('owner', ['owner', 'persist']):
            self.runs.clear()
            self.assertEqual(self.list('owned', flags=flags), 'owned')
            self.assertEqual(self.list('owned-again', flags=flags), 'owned-again')
            self.assertEqual(self.list('save', argv=save), 'save')
            self.assertEqual(self.list('save-again', argv=save), 'save-again')
            # Same generation, table silently deleted: seen at once.
            self.assertEqual(self.list('gone'), 'gone')
            self.assertEqual(self.list('reused'), 'gone')
            self.assertEqual(self.list('save-fresh', argv=save), 'save-fresh')
            self.assertEqual(self.list('save-reused', argv=save), 'save-fresh')
            self.assertEqual(self.runs, ['owned', 'owned-again', 'save', 'save-again', 'gone', 'save-fresh'])
            self.generation[0] += 1
        self.assertEqual(self.list('unparsable', flags=None), 'unparsable')
        self.listings.entries[('nft', '-j', 'list', 'ruleset')] = (self.generation[0], 'not json')
        self.listings.owner_free = None
        self.assertEqual(self.list('relisted'), 'relisted')

    def test_legacy_dump_runs_only_when_legacy_tables_exist(self):
        with tempfile.TemporaryDirectory() as directory:
            names = Path(directory) / 'ip_tables_names'
            spawned = []
            with patch.dict(inventory._LEGACY_TABLES, {'iptables-legacy-save': str(names)}), \
                    patch.object(inventory, '_spawn', lambda argv, input: spawned.append(argv) or 'dump'):
                self.assertEqual(inventory.run_command(('iptables-legacy-save',)), '')
                names.write_text('')
                self.assertEqual(inventory.run_command(('iptables-legacy-save',)), '')
                names.write_text('mangle\n')
                self.assertEqual(inventory.run_command(('iptables-legacy-save',)), 'dump')
            self.assertEqual(spawned, [('iptables-legacy-save',)])
