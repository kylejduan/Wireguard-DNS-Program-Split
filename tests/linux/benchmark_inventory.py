# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure Network.health() with synthetic listings and a simulated kernel only."""
import json
from time import process_time_ns
from unittest.mock import patch

from test_ruleset_listings import CachedInventoryTests
from wg_program_split import inventory


def main():
    case = CachedInventoryTests()
    try:
        case.setUp()
        case.net.prepare(guard_blocked=True)
        kernel = case.kernel
        kernel.nft['nftables'].extend(
            {'rule': {'family': 'inet', 'table': 'other', 'handle': i,
                      'expr': [{'match': {'left': {'meta': {'key': 'l4proto'}}, 'op': '==', 'right': 'tcp'}},
                               {'accept': None}]}} for i in range(300))
        listing = json.dumps(kernel.nft)
        dump = '*mangle\n' + ''.join(
            f'-A OUTPUT -m comment --comment "sample {i}" -m mark --mark 0x10/0x10 -j CT --zone 7\n'
            for i in range(100)) + 'COMMIT\n'
        serial = 0

        def runner(argv, *, input=None):
            # One iptables-nft listing and three empty dumps, as if supplied by the
            # generation reader. Also exercise edits that require a full reparse.
            if argv == inventory.RulesetListings.NFT:
                return listing if serial == 0 else listing.replace('"handle": 0', f'"handle": {serial + 1000}')
            if argv == ('iptables-nft-save',):
                return dump if serial == 0 else dump + f'# revision {serial}\n'
            return kernel(argv, input=input)

        case.net.runner = runner
        with patch.object(inventory.shutil, 'which', return_value='fixture'):
            for changing in (False, True):
                expected = case.net.health()
                if not expected.ready:
                    raise RuntimeError('unready fixture')
                start = process_time_ns()
                for _ in range(30):
                    serial += int(changing)
                    if case.net.health() != expected:
                        raise RuntimeError('changed health result')
                print('changing' if changing else 'stable', (process_time_ns() - start) / 30e6)
    finally:
        case.doCleanups()


if __name__ == '__main__':
    main()
