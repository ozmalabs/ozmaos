# SPDX-License-Identifier: MIT
import json
import unittest
from pathlib import Path
HERE = Path(__file__).resolve().parent

from jsonschema import Draft202012Validator

SDK = Path(__file__).resolve().parents[3]


class Handoff(unittest.TestCase):
    def test_lost_reply_and_delayed_release(self):
        contract = json.loads((HERE / 'contract.json').read_text())
        schema = json.loads((HERE / 'service-contract-v1.schema.json').read_text())
        Draft202012Validator(schema).validate(contract)
        vector = json.loads((HERE / 'managed-handoff.json').read_text())
        owner = vector['initialGeneration']
        receipts = {}
        for step in vector['steps']:
            op, args = step['op'], step['args']
            declaration = contract['operations'][op]
            Draft202012Validator(declaration['input']).validate(args)
            rid = args['requestId']
            failure = None
            if not step.get('authorized', True):
                failure = 'denied'
            elif op == 'inspect':
                if rid in receipts:
                    result = receipts[rid][2]
                else:
                    failure = 'not-found' if step['historyComplete'] else 'uncertain'
            elif rid in receipts:
                prior_op, prior_args, result = receipts[rid]
                if (op, args) != (prior_op, prior_args):
                    failure = 'conflict'
            elif owner != args['expectedGeneration']:
                failure = 'stale-generation'
            elif op == 'cancel':
                failure = 'ineligible'  # this fixture has no pending prepared plan
            elif op == 'release':
                owner += 1
                result = {'generation': owner, 'state': 'released'}
                receipts[rid] = (op, args, result)
            elif not step.get('fenceVerified', False):
                failure = 'uncertain'
            else:
                owner += 1
                result = {'generation': owner, 'state': 'cutover'}
                receipts[rid] = (op, args, result)
            self.assertEqual(failure, step.get('failure'), step)
            if failure:
                Draft202012Validator(declaration['failures'][failure]).validate(None)
            else:
                Draft202012Validator(declaration['output']).validate(result)
                self.assertEqual(result, step['result'])
            if step.get('lostReply'):
                del result  # client must inspect/replay; retain provider receipt
        self.assertEqual(owner, vector['finalGeneration'])
        self.assertEqual(len(receipts), vector['recordedMutations'])
