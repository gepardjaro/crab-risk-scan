import tempfile
import unittest
from pathlib import Path

from crab_risk_scan import __version__
from crab_risk_scan.reporting import collect
from crab_risk_scan.reports.remediation import worklist
from test_remediation import MANIFEST, advisory
from test_reports import osv_doc, save, validate


class FixProvenanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def scan(self, *docs):
        inputs = [("osv", save(self.root, f"osv-{i}.json", doc), {}) for i, doc in enumerate(docs)]
        return validate(collect({"findings": [], "files_scanned": 0, "errors": []}, root=self.root, inputs=inputs))

    def change(self, report):
        package, = worklist(report, [])['packages']
        change, = package['changes']
        return change

    def test_only_range_checked_scans_identify_a_newer_applicable_fix(self):
        row = advisory("A", "3.1.0")
        ranges = row['affected'][0]['ranges']
        ranges[0]['events'][0]['introduced'] = '3.0.0'
        ranges.append({'type': 'SEMVER', 'events': [{'introduced': '2.0.0'}, {'fixed': '2.4.0'}]})
        report = self.scan(osv_doc(MANIFEST, [row], version='2.1.0'))
        change = self.change(report)
        self.assertEqual((change['status'], change['reported_version']), ('known_fixed_package_version', '2.4.0'))
        self.assertEqual(self.scan()['tool']['version'], __version__)

        # A historical adapter could keep the first fixed event even when it belonged to a
        # different branch. Neither newer numeric versions nor operator/engine metadata attest
        # to how CRAB interpreted the events or collapsed the raw input rows.
        hit, = report['findings']
        hit['fixed_version'] = '3.1.0'
        hit['producer_version'] = hit['rule_pack'] = '1.0.0+osvfix.1'
        report['imports'][0].update(producer_version=hit['producer_version'], rule_pack=hit['rule_pack'])
        for version in ('0.3.0', __version__, '9.0.0', '0.3.2+osvfix.10'):
            with self.subTest(version=version):
                report['tool']['version'] = version
                change = self.change(validate(report))
                self.assertEqual((change['status'], change['reported_version'], change['reasons']),
                                 ('manual_review', '3.1.0', ['unconfirmed_upgrade']))
                finding, = change['advisories'][0]['findings']
                self.assertEqual((finding['fingerprint'], finding['fixed_version']), (hit['fingerprint'], '3.1.0'))

    def test_consensus_and_disagreement_within_and_across_imports(self):
        for split in (False, True):
            for fixes, consensus in ((('1.2.0', '1.2.0'), '1.2.0'),
                                     (('1.2.0', '1.3.0', '1.2.0'), None),
                                     (('1.3.0', '1.2.0'), None),
                                     ((None, '1.2.0'), None),
                                     (('1.2.0', None), None)):
                with self.subTest(split=split, fixes=fixes):
                    rows = [advisory('A', fix, aliases=[f'ALIAS-{i}']) for i, fix in enumerate(fixes)]
                    docs = [osv_doc(MANIFEST, [r]) for r in rows] if split else [osv_doc(MANIFEST, rows)]
                    report = self.scan(*docs)
                    hit, = report['findings']
                    self.assertEqual(hit['aliases'], [f'ALIAS-{i}' for i in range(len(rows))])
                    self.assertEqual(hit['inputs'], list(range(1, len(docs) + 1)))
                    change = self.change(report)
                    if consensus:
                        self.assertEqual(hit['fixed_version'], consensus)
                        self.assertEqual((change['status'], change['reported_version']),
                                         ('known_fixed_package_version', consensus))
                    else:
                        self.assertNotIn('fixed_version', hit)
                        self.assertEqual((change['status'], change['reported_version'], change['reasons']),
                                         ('manual_review', None, ['missing_fixed_version']))

                    # Before the consensus check the duplicates above could all retain one value;
                    # inputs identifies cross-import merges but cannot count repeats within an input.
                    report['tool']['version'] = '0.3.2'
                    hit['fixed_version'] = '1.2.0'
                    old = self.change(report)
                    self.assertEqual((old['status'], old['reported_version']), ('manual_review', '1.2.0'))
                    self.assertIn('unconfirmed_upgrade', old['reasons'])
                    self.assertEqual('merged_inputs' in old['reasons'], split)
