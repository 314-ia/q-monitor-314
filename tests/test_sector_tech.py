"""Offline regressions for the eighth sector, TECH (technology); no external connections."""
import unittest
from qmonitor import native_campaign as n, public_tls_pilot as p, sustainable_policy as sp, global_certificates as gc, campaign, core, demo
from test_sector_certificates import state

FIELDS = core.REG_FIELDS + ['Region']
SEVEN = ('FINTECH','BANKING','HEALTH','OIL_GAS','GOV','ENERGY','TELECOM')


def rows(sectors, per=3):
    return [dict(zip(FIELDS, [s+str(i), s+' '+str(i), 'AR', s, 'PRIVATE', s.lower().replace('_','-')+str(i)+'.example.com', '', 'true', '', 'LATAM']))
            for s in sectors for i in range(per)]


class TechSectorTests(unittest.TestCase):
    def test_appended_last_in_every_list(self):
        self.assertEqual(core.SECTORS['TECH'], 'Tecnología')
        self.assertEqual(n.GLOBAL_SECTORS, SEVEN + ('TECH',))
        self.assertEqual(p.GLOBAL_CAMPAIGN_SECTORS, n.GLOBAL_SECTORS)
        self.assertEqual((n.ORDER[-1], gc.ORDER[-1]), ('TECH', 'TECH'))
        self.assertEqual(set(n.ORDER), set(n.GLOBAL_SECTORS)); self.assertEqual(set(gc.ORDER), set(n.GLOBAL_SECTORS))
        self.assertEqual(set(core.SECTORS), set(n.GLOBAL_SECTORS))

    def test_every_sector_shares_one_ceiling_that_grows_with_the_catalogue(self):
        # Since 2026-12-12 the 24-hour ceiling is the whole global catalogue, the same for every sector.
        before = campaign.catalogue(demo.csv_bytes(FIELDS, rows(SEVEN)))
        after = campaign.catalogue(demo.csv_bytes(FIELDS, rows(SEVEN) + rows(('TECH',), 5)))
        for s in SEVEN:
            self.assertEqual(sp.global_catalogue_ceiling(before, s), 21)
        for s in SEVEN + ('TECH',):
            self.assertEqual(sp.global_catalogue_ceiling(after, s), 26)

    def test_measurements_stay_bound_when_technology_rows_are_appended(self):
        raw = demo.csv_bytes(FIELDS, rows(SEVEN)); grown = demo.csv_bytes(FIELDS, rows(SEVEN) + rows(('TECH',), 5))
        self.assertTrue(grown.startswith(raw))
        before, after = campaign.catalogue(raw), campaign.catalogue(grown)
        self.assertTrue(all(campaign.bound(after, before['source_sha256'], d) for d in before['groups']))

    def test_scope_holds_only_the_sites_of_the_sector(self):
        cat = campaign.catalogue(demo.csv_bytes(FIELDS, rows(SEVEN) + rows(('TECH',), 5)))
        scope = n.make_scope(cat, state(), 'TECH', global_first_pass=True)
        self.assertEqual(sorted(i['hostname'] for i in scope['items']), ['tech%d.example.com' % i for i in range(5)])
        self.assertEqual(scope['sector'], 'TECH')

    def test_sector_without_institutions_has_no_scope(self):
        # scripts/catalogue_increment.sh leaves such a sector out instead of asking the engine for a scope.
        cat = campaign.catalogue(demo.csv_bytes(FIELDS, rows(SEVEN)))
        with self.assertRaises(ValueError):
            n.make_scope(cat, state(), 'TECH', global_first_pass=True)

    def test_demo_keeps_the_seven_sectors_it_was_built_with(self):
        self.assertEqual(sorted(demo.DEMO_SECTORS), sorted(SEVEN))


if __name__ == '__main__':
    unittest.main()
