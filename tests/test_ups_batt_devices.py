"""pmset -g batt: per-device fields and the runtime estimate's meaning.

``h:mm remaining`` is a *runtime* only while the device discharges.  On wall
power pmset prints the time until full (``charging; 1:20 remaining``) or
``charged; 0:00 remaining``, which the dashboard rendered as "≈ 0 min
remaining" on a full UPS.  With two devices (a MacBook with a USB UPS) the
fields of one device used to leak into the other's row.
"""
from __future__ import annotations

import unittest

from hub import ups_svc

UPS_CHARGED_ON_AC = (
    "Now drawing from 'AC Power'\n"
    " -Back-UPS ES 700G FW:871.O2 .I USB FW:O2 (id=3407872)\t100%; charged; 0:00 remaining present: true\n"
)
UPS_CHARGING_ON_AC = (
    "Now drawing from 'AC Power'\n"
    " -CP1500PFCLCD (id=1234)\t64%; charging; 1:20 remaining present: true\n"
)
MACBOOK_CHARGING = (
    "Now drawing from 'AC Power'\n"
    " -InternalBattery-0 (id=4653155)\t45%; charging; 1:05 remaining present: true\n"
)
MACBOOK_PLUS_UPS_ON_UPS = (
    "Now drawing from 'UPS Power'\n"
    " -InternalBattery-0 (id=4653155)\t97%; discharging; 6:10 remaining present: true\n"
    " -Back-UPS ES 750 (id=99)\t40%; discharging; (no estimate) present: true\n"
)
MACBOOK_PLUS_UPS_ON_INTERNAL = (
    "Now drawing from 'Battery Power'\n"
    " -InternalBattery-0 (id=4653155)\t80%; discharging; 4:00 remaining present: true\n"
    " -Back-UPS ES 750 (id=99)\t100%; charged present: true\n"
)


class RemainingIsRuntimeOnly(unittest.TestCase):
    def test_charged_ups_on_ac_has_no_runtime(self):
        st = ups_svc._parse_batt(UPS_CHARGED_ON_AC)
        self.assertEqual(st["name"], "Back-UPS ES 700G FW:871.O2 .I USB FW:O2")
        self.assertEqual(st["battery_percent"], 100)
        self.assertFalse(st["charging"])
        self.assertIsNone(st["time_remaining_min"])

    def test_time_to_full_is_not_a_runtime(self):
        for text in (UPS_CHARGING_ON_AC, MACBOOK_CHARGING):
            st = ups_svc._parse_batt(text)
            self.assertTrue(st["charging"])
            self.assertIsNone(st["time_remaining_min"], text)


class OneDevicePerRow(unittest.TestCase):
    def test_ups_fields_do_not_borrow_the_internal_battery_estimate(self):
        st = ups_svc._parse_batt(MACBOOK_PLUS_UPS_ON_UPS)
        self.assertEqual(st["kind"], "ups")
        self.assertEqual(st["name"], "Back-UPS ES 750")
        self.assertEqual(st["battery_percent"], 40)
        self.assertTrue(st["on_battery"])
        # "(no estimate)" for the UPS: the MacBook's 6:10 must not leak in.
        self.assertIsNone(st["time_remaining_min"])

    def test_device_matching_the_source_is_reported(self):
        st = ups_svc._parse_batt(MACBOOK_PLUS_UPS_ON_INTERNAL)
        self.assertEqual(st["kind"], "internal_battery")
        self.assertEqual(st["battery_percent"], 80)
        self.assertEqual(st["time_remaining_min"], 240)
        self.assertFalse(st["charging"])

    def test_ups_preferred_on_ac_with_two_devices(self):
        text = (
            "Now drawing from 'AC Power'\n"
            " -Back-UPS ES 750 (id=99)\t100%; charged present: true\n"
            " -InternalBattery-0 (id=4653155)\t55%; charging; 0:40 remaining present: true\n"
        )
        st = ups_svc._parse_batt(text)
        self.assertEqual(st["kind"], "ups")
        self.assertEqual(st["battery_percent"], 100)
        self.assertFalse(st["charging"])
        self.assertIsNone(st["time_remaining_min"])


if __name__ == "__main__":
    unittest.main()


class HaltThresholdColumns(unittest.TestCase):
    """``pmset -g ups`` prints ``name  on|off  value``; only the 2-column form parsed.

    With the on/off column every line split into three fields and was skipped,
    so ``halt_levels`` was None on a host with a configured haltlevel.  Shape
    from a published ``pmset -g ups`` transcript (famlog.jp, 2011).
    """

    def test_three_column_form_reports_enabled_levels_only(self):
        text = (
            "UPS settings:\n"
            "  haltlevel\ton\t20\n"
            "  haltafter\toff\t0\n"
            "  haltremain\ton\t10\n"
        )
        self.assertEqual(ups_svc._parse_ups_thresholds(text),
                         {"haltlevel": 20, "haltremain": 10})

    def test_all_off_is_none(self):
        text = "UPS settings:\nhaltlevel     off     0\nhaltafter     off     0\nhaltremain    off     0\n"
        self.assertIsNone(ups_svc._parse_ups_thresholds(text))


class FinishingCharge(unittest.TestCase):
    def test_finishing_charge_is_charging_and_not_a_runtime(self):
        st = ups_svc._parse_batt(
            "Now drawing from 'AC Power'\n"
            " -InternalBattery-0 (id=4653155)\t98%; finishing charge; 0:05 remaining present: true\n"
        )
        self.assertTrue(st["charging"])
        self.assertIsNone(st["time_remaining_min"])
