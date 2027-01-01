import unittest
from replay import read_events, correlate


class NegativeTests(unittest.TestCase):
    def setUp(self):
        self.raw = read_events()

    def test_no_cross_identity_correlation(self):
        for field, val in [('ip','192.0.2.222'), ('account','guest'), ('host','other')]:
            with self.subTest(field=field):
                rows = self.raw[:5] + [dict(self.raw[5], **{field: val})]
                self.assertEqual(list(correlate(rows))[-1]['failures60'], 0)

    def test_rolling_window(self):
        for sec, count in [(0, 5), (1, 4)]:
            last = dict(self.raw[5], utc=f'2026-11-29T08:01:0{sec}Z')
            self.assertEqual(list(correlate(self.raw[:5]+[last]))[-1]['failures60'], count)

    def test_session_requires_pid(self):
        opened = dict(self.raw[6], pid='999')
        self.assertNotIn('client', list(correlate([self.raw[5], opened]))[-1])

    def test_ticket_duplicates_do_not_inflate_count(self):
        t = self.raw[10]
        self.assertEqual(list(correlate([t,t,t]))[-1]['distinct60'],1)

    def test_process_join_checks_host_and_guid(self):
        for field in ('host','guid','process'):
            rows = [self.raw[-2], dict(self.raw[-1], **{field: 'other'})]
            self.assertNotIn('created', list(correlate(rows))[-1])
