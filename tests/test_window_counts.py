"""Cumulative normal/bad window counters — independent of streaks."""
import unittest

from trustedge.window_counts import (
    classify_docker_window,
    classify_observation,
    count_from_rows,
)
from physical_phase1.window_counts import count_physical_windows


class WindowCountsTest(unittest.TestCase):
    def test_normal_and_bad_accumulate_independently(self):
        rows = [
            {'reason': 'ml', 'score': 0.1, 'hard': False},   # normal
            {'reason': 'ml', 'score': 0.0, 'hard': False},   # normal
            {'reason': 'ml', 'score': 0.95, 'hard': False},  # bad
            {'reason': 'SYN_FLOOD', 'score': 1.0, 'hard': True},  # bad
            {'reason': 'ml', 'score': 0.2, 'hard': False},   # normal
        ]
        counts = count_from_rows(rows)
        self.assertEqual(counts['normal_windows'], 3)
        self.assertEqual(counts['bad_windows'], 2)
        self.assertEqual(counts['classified_windows'], 5)

    def test_excluded_reasons_do_not_count(self):
        rows = [
            {'reason': 'insufficient_packets', 'score': None, 'hard': False},
            {'reason': 'quarantined', 'score': None, 'hard': False},
            {'reason': 'learning', 'score': None, 'hard': False},
            {'reason': 'ml', 'score': 0.6, 'hard': False},  # mid-band
        ]
        counts = count_from_rows(rows)
        self.assertEqual(counts['normal_windows'], 0)
        self.assertEqual(counts['bad_windows'], 0)

    def test_physical_incomplete_excluded(self):
        rows = [
            {'state': 'INCOMPLETE', 'reason': 'watermark_incomplete',
             'score': None},
            {'state': 'COMPLETE', 'reason': 'complete', 'score': None},
            {'state': 'COMPLETE', 'reason': 'scored', 'score': 0.1},
            {'state': 'COMPLETE', 'reason': 'VOLUME_ANOMALY', 'score': 1.0},
            {'state': 'COMPLETE', 'reason': 'scored', 'score': 0.2},
        ]
        counts = count_physical_windows(rows)
        self.assertEqual(counts['normal_windows'], 2)
        self.assertEqual(counts['bad_windows'], 1)

    def test_bad_does_not_reset_normal_semantics(self):
        # Sequence: N N B B N → 3/2
        sequence = [
            {'reason': 'ml', 'score': 0.0, 'hard': False},
            {'reason': 'ml', 'score': 0.1, 'hard': False},
            {'reason': 'ml', 'score': 0.9, 'hard': False},
            {'reason': 'PORT_SCAN', 'score': 1.0, 'hard': True},
            {'reason': 'ml', 'score': 0.05, 'hard': False},
        ]
        counts = count_from_rows(sequence)
        self.assertEqual(counts, {
            'normal_windows': 3,
            'bad_windows': 2,
            'classified_windows': 5,
        })
        # Latest is normal; cumulative still has both.
        self.assertEqual(classify_docker_window(sequence[-1]), 'normal')
        self.assertEqual(classify_observation(reason='SYN_FLOOD', hard=True), 'bad')


if __name__ == '__main__':
    unittest.main()
