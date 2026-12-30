# entry_firewall_test.py|tests/installers/entry_firewall_test.py|rev 1.0.0
"""Exercise the browser entry filter without changing any kernel state."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'installers/native'))
import entry_firewall as fw

TARGET = ('192.0.2.13', 9443, 'lab0')
NAME = 'nb_auth_entry'
OWNER = 'netbranch-entry-v1'
TABLE = dict(family='ip', name=NAME, handle=51, comment=OWNER)
OTHERS = [{'table': dict(family='ip', name='wave_site_lan', handle=33)},
          {'table': dict(family='inet', name=NAME, handle=34)}]


def dump(rows):
    return json.dumps({'nftables': [{'metainfo': {'json_schema_version': 1}}, *rows]})


def policy(opened=False):
    target = [
        {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}},
                   'right': '192.0.2.13'}},
        {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}},
                   'right': 9443}},
    ]
    base = dict(family='ip', table=NAME)
    rows = [{'table': TABLE.copy()},
            {'chain': dict(base, name='input', handle=1, type='filter', hook='input',
                           prio=-20, policy='accept')}]
    if opened:
        incoming = {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'lab0'}}
        rows.append({'rule': dict(base, chain='input', handle=2, expr=[incoming, *target, {'accept': None}])})
    rows.append({'rule': dict(base, chain='input', handle=3, expr=target + [{'drop': None}], comment='lab0')})
    return rows


def snapshot(state):
    if state == 'absent':
        return [dump(OTHERS)]
    return [dump([*OTHERS, {'table': TABLE}]), dump(policy(state == 'open'))]


class EntryFirewall(unittest.TestCase):
    def transition(self, action, before, after):
        with patch.object(fw, '_nft', side_effect=[*snapshot(before), '', *snapshot(after)]) as nft:
            action(*TARGET)
        writes = [c for c in nft.call_args_list if 'batch' in c.kwargs]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0].args, ('-f', '-'))
        batch = writes[0].kwargs['batch']
        self.assertNotIn('flush', batch)
        self.assertNotIn('wave_site_lan', batch)
        self.assertNotIn('inet ', batch)
        return batch.splitlines()

    def test_full_lifecycle(self):
        closed = [
            'create table ip nb_auth_entry { comment "netbranch-entry-v1"; }',
            'add chain ip nb_auth_entry input { type filter hook input priority -20; policy accept; }',
            'add rule ip nb_auth_entry input ip daddr 192.0.2.13 tcp dport 9443 drop comment "lab0"',
        ]
        delete = 'delete table ip handle 51'
        allow = 'add rule ip nb_auth_entry input iifname "lab0" ip daddr 192.0.2.13 tcp dport 9443 accept'
        self.assertEqual(self.transition(fw.ensure_closed, 'absent', 'closed'), closed)
        self.assertEqual(self.transition(fw.allow, 'closed', 'open'), [delete, *closed[:2], allow, closed[-1]])
        self.assertEqual(self.transition(fw.ensure_closed, 'open', 'closed'), [delete, *closed])
        self.assertEqual(self.transition(fw.remove, 'closed', 'absent'), [delete])

    def test_no_unnecessary_writes(self):
        for action, state, allowed in [(fw.remove, 'absent', True), (fw.ensure_closed, 'closed', True),
                                       (fw.remove, 'open', False), (fw.allow, 'absent', False),
                                       (fw.allow, 'open', False)]:
            with self.subTest(action=action.__name__, state=state), patch.object(
                    fw, '_nft', side_effect=snapshot(state)) as nft:
                if allowed:
                    action(*TARGET)
                else:
                    with self.assertRaises(ValueError):
                        action(*TARGET)
                self.assertFalse(any('batch' in c.kwargs for c in nft.call_args_list))

    def test_foreign_or_changed_policy_is_preserved(self):
        for change in [lambda r: r[0]['table'].update(comment='foreign'),
                       lambda r: r[0]['table'].update(handle=False),
                       lambda r: r[1]['chain'].update(hook='forward'),
                       lambda r: r[1]['chain'].update(prio=-3),
                       lambda r: r[1]['chain'].update(policy='drop'),
                       lambda r: r[2]['rule']['expr'][0]['match'].update(right='lab1'),
                       lambda r: r[3]['rule']['expr'][0]['match'].update(right='192.0.2.14'),
                       lambda r: r[3]['rule']['expr'][1]['match'].update(right=9444),
                       lambda r: r[3]['rule']['expr'].append({'accept': None}),
                       lambda r: r[3]['rule'].update(comment='another-interface'),
                       lambda r: r.reverse(), lambda r: r.pop(),
                       lambda r: r.append({'set': {'table': NAME}})]:
            rows = policy(True)
            change(rows)
            with patch.object(fw, '_nft', side_effect=[snapshot('closed')[0], dump(rows)]) as nft:
                with self.assertRaises(ValueError):
                    fw.ensure_closed(*TARGET)
                self.assertFalse(any('batch' in c.kwargs for c in nft.call_args_list))

    def test_wrong_target_cannot_take_ownership(self):
        for args in [('192.0.2.13', 9444, 'lab0'), ('192.0.2.13', 9443, 'lab1'),
                     ('192.0.2.14', 9443, 'lab0')]:
            with self.subTest(args=args), patch.object(fw, '_nft', side_effect=snapshot('closed')):
                with self.assertRaises(ValueError):
                    fw.remove(*args)

    def test_untrusted_arguments_are_rejected_before_nft(self):
        for i, invalid in enumerate([['0.0.0.0', '224.1.2.3', '127.0.0.1', '::1', 'bad', 42],
                                     [True, 0, 65536, '9443', -1],
                                     ['', 'lo', 'eth*', 'a' * 16, 'lab0"; drop', 'eth0\n', None]]):
            for value in invalid:
                args = list(TARGET)
                args[i] = value
                with self.subTest(args=args), patch.object(fw, '_nft') as nft:
                    with self.assertRaises(ValueError):
                        fw.ensure_closed(*args)
                    nft.assert_not_called()

    def test_failed_read_and_unconfirmed_change(self):
        for body in ('', '{}', '{"nftables":[]}', dump([{'unknown': {}}])):
            with patch.object(fw, '_nft', return_value=body) as nft:
                with self.assertRaises(ValueError):
                    fw.ensure_closed(*TARGET)
                self.assertEqual(nft.call_count, 1)
        with patch.object(fw.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'nft')):
            with self.assertRaises(RuntimeError):
                fw.status(*TARGET)
        with patch.object(fw, '_nft', side_effect=[*snapshot('closed'), '', *snapshot('closed')]):
            with self.assertRaises(RuntimeError):
                fw.allow(*TARGET)


if __name__ == '__main__':
    unittest.main()
