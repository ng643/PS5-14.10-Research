"""Offline tests for the run-state and p817b crash cursor in webkit_server.

The server module is loaded from its path with the sibling ``ws_cases`` module
pre-registered under its bare name, exactly as it imports it when run as a
script. That keeps the import free of a listener, a bind, or any use of the
repository's real state file.
"""

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


if "ws_cases" not in sys.modules:
    _load_module("ws_cases", TOOLS / "ws_cases.py")
if (TOOLS / "webkit_server.py").exists():
    webkit_server = _load_module(
        "webkit_server_state_under_test", TOOLS / "webkit_server.py"
    )
else:
    webkit_server = None


class _ServerGuard(unittest.TestCase):
    def setUp(self):
        if webkit_server is None:
            self.skipTest("tools/webkit_server.py is local-only on this bench")


def _cursor(died, phase, n, m=0):
    return {"probe": "p817b", "died": died, "phase": phase, "n": n, "m": m}


class ModuleImportTests(_ServerGuard):
    def test_import_exposes_the_state_helpers(self):
        self.assertTrue(callable(webkit_server.parse_resume_beacon))
        self.assertTrue(callable(webkit_server._merge_state))
        self.assertTrue(hasattr(webkit_server, "Handler"))


class ParseResumeBeaconTests(_ServerGuard):
    def test_arm_coarse_beacon_records_a_death(self):
        self.assertEqual(
            webkit_server.parse_resume_beacon("P817B-ARM-C-12"),
            _cursor(True, "C", 12),
        )

    def test_ok_coarse_beacon_records_a_live_read(self):
        self.assertEqual(
            webkit_server.parse_resume_beacon("P817B-OK-C-0"),
            _cursor(False, "C", 0),
        )

    def test_fine_beacon_carries_both_indices(self):
        self.assertEqual(
            webkit_server.parse_resume_beacon("P817B-ARM-F-3-7"),
            _cursor(True, "F", 3, 7),
        )
        self.assertEqual(
            webkit_server.parse_resume_beacon("P817B-OK-F-999999-1000000"),
            _cursor(False, "F", 999999, 1000000),
        )

    def test_index_is_an_int_not_a_string(self):
        cursor = webkit_server.parse_resume_beacon("P817B-OK-C-007")
        self.assertIsInstance(cursor["n"], int)
        self.assertEqual(cursor["n"], 7)
        self.assertIsInstance(cursor["m"], int)

    def test_out_of_family_and_malformed_tags_return_none(self):
        for tag in (
            "P817A-ARM-C-5",
            "P817B-ARM-C-x",
            "P817B-OK-F-1-2-3",
            "P817B-ARM-C-",
            "P817B-ARM-C",
            "P817B-arm-C-5",
            "P817B-ARM-D-5",
            "p817b-ARM-C-5",
            "P817B-ARM-C-5-",
            "P817B-OK-C--1",
            "",
            "root",
        ):
            with self.subTest(tag=tag):
                self.assertIsNone(webkit_server.parse_resume_beacon(tag))


class MergeStateTests(_ServerGuard):
    def test_resume_slot_is_latest_writer_wins(self):
        disk = {"resume": _cursor(True, "C", 4)}
        live = {"resume": _cursor(False, "C", 9)}
        self.assertEqual(
            webkit_server._merge_state(disk, live)["resume"],
            _cursor(False, "C", 9),
        )

    def test_stale_live_cursor_still_overwrites_disk(self):
        # The cursor is a single slot owned by the latest writer, so it is
        # not ordered by content the way next/skipped are.
        disk = {"resume": _cursor(True, "F", 10, 2)}
        live = {"resume": _cursor(False, "C", 1)}
        self.assertEqual(
            webkit_server._merge_state(disk, live)["resume"],
            _cursor(False, "C", 1),
        )

    def test_resume_survives_a_live_copy_that_does_not_touch_it(self):
        disk = {"resume": _cursor(True, "C", 6)}
        live = {"next": 10}
        self.assertEqual(
            webkit_server._merge_state(disk, live)["resume"],
            _cursor(True, "C", 6),
        )

    def test_other_unknown_keys_keep_the_disk_value(self):
        merged = webkit_server._merge_state({"mode": "arm"}, {"mode": "ok"})
        self.assertEqual(merged["mode"], "arm")

    def test_live_only_keys_are_added(self):
        merged = webkit_server._merge_state({}, {"note": "kept", "resume": _cursor(True, "C", 1)})
        self.assertEqual(merged["note"], "kept")
        self.assertEqual(merged["resume"], _cursor(True, "C", 1))

    def test_next_and_chain_pos_take_the_maximum(self):
        merged = webkit_server._merge_state(
            {"next": 12, "chain_pos": 2}, {"next": 9, "chain_pos": 5}
        )
        self.assertEqual(merged["next"], 12)
        self.assertEqual(merged["chain_pos"], 5)

    def test_skipped_is_a_union_minus_cleared(self):
        merged = webkit_server._merge_state(
            {"skipped": [1, 2], "cleared": [2]},
            {"skipped": [2, 3], "cleared": [3]},
        )
        self.assertEqual(merged["skipped"], [1])
        self.assertEqual(merged["cleared"], [2, 3])

    def test_order_is_a_union_in_disk_then_live_order(self):
        merged = webkit_server._merge_state(
            {"order": ["a", "b"]}, {"order": ["b", "c"]}
        )
        self.assertEqual(merged["order"], ["a", "b", "c"])

    def test_sessions_fold_to_the_highest_markers(self):
        disk = {
            "sessions": {
                "s1": {
                    "before": {"a": 2},
                    "done": {"a": 1},
                    "last": 10.0,
                    "at": 1.0,
                    "finished": False,
                }
            }
        }
        live = {
            "sessions": {
                "s1": {
                    "before": {"a": 2, "b": 4},
                    "done": {"a": 3},
                    "last": 8.0,
                    "at": 5.0,
                    "finished": True,
                }
            }
        }
        sess = webkit_server._merge_state(disk, live)["sessions"]["s1"]
        self.assertEqual(sess["before"], {"a": 2, "b": 4})
        self.assertEqual(sess["done"], {"a": 3})
        self.assertEqual(sess["last"], 10.0)
        self.assertEqual(sess["at"], 5.0)
        self.assertTrue(sess["finished"])


class StateFileTests(_ServerGuard):
    def setUp(self):
        super().setUp()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "runstate.json"
        handler = object.__new__(webkit_server.Handler)
        handler.server = SimpleNamespace(state_path=str(self.path))
        self.handler = handler

    def _on_disk(self):
        return json.loads(self.path.read_text(encoding="utf-8"))

    def test_save_then_load_round_trips_the_cursor(self):
        cursor = webkit_server.parse_resume_beacon("P817B-ARM-C-12")
        self.handler._save_state({"resume": cursor})
        self.assertEqual(self.handler._load_state()["resume"], cursor)
        self.assertEqual(self._on_disk()["resume"], cursor)

    def test_p807state_shape_returns_the_stored_cursor(self):
        cursor = _cursor(True, "F", 2, 5)
        self.handler._save_state({"resume": cursor})
        # Mirrors Handler.do_GET for /p807state:
        #   state = self._load_state(); resume = state.get("resume") or {}
        state = self.handler._load_state()
        self.assertEqual(state.get("resume") or {}, cursor)

    def test_p807state_shape_is_empty_without_a_cursor(self):
        self.assertEqual(self.handler._load_state(), {})
        state = self.handler._load_state()
        self.assertEqual(state.get("resume") or {}, {})

    def test_later_cursor_overwrites_the_earlier_one(self):
        self.handler._save_state({"resume": _cursor(True, "C", 4)})
        self.handler._save_state({"resume": _cursor(False, "F", 4, 1)})
        self.assertEqual(
            self.handler._load_state()["resume"], _cursor(False, "F", 4, 1)
        )

    def test_corpus_progress_survives_a_cursor_write(self):
        self.handler._save_state({"next": 7, "order": ["case7"]})
        cursor = _cursor(True, "C", 9)
        self.handler._save_state({"resume": cursor})
        state = self.handler._load_state()
        self.assertEqual(state["resume"], cursor)
        self.assertEqual(state["next"], 7)
        self.assertEqual(state["order"], ["case7"])

    def test_beacon_write_path_round_trip(self):
        # Mirrors the resume block at the end of Handler._beacon: load the
        # state, store the parsed cursor, save it, then read /p807state.
        tag = "P817B-ARM-C-9"
        resume = webkit_server.parse_resume_beacon(tag)
        self.assertIsNotNone(resume)
        state = self.handler._load_state()
        state["resume"] = resume
        self.handler._save_state(state)
        self.assertEqual(self.handler._load_state()["resume"], resume)
        self.assertEqual(self._on_disk()["resume"], _cursor(True, "C", 9))

    def test_unparseable_json_on_disk_is_replaced_not_fatal(self):
        self.path.write_text("not json", encoding="utf-8")
        cursor = _cursor(False, "C", 1)
        self.handler._save_state({"resume": cursor})
        self.assertEqual(self.handler._load_state()["resume"], cursor)

    def test_missing_state_path_is_a_noop(self):
        bare = object.__new__(webkit_server.Handler)
        bare.server = SimpleNamespace()
        self.assertEqual(bare._load_state(), {})
        bare._save_state({"resume": _cursor(True, "C", 1)})
        self.assertEqual(sorted(p.name for p in Path(self._tmp.name).iterdir()), [])

    def test_p817c_tags_parse_and_wrong_probe_letter_is_rejected(self):
        self.assertEqual(
            webkit_server.parse_resume_beacon("P817C-ARM-C-5"),
            {"probe": "p817c", "died": True, "phase": "C", "n": 5, "m": 0},
        )
        self.assertEqual(
            webkit_server.parse_resume_beacon("P817C-OK-F-7-12"),
            {"probe": "p817c", "died": False, "phase": "F", "n": 7, "m": 12},
        )
        self.assertEqual(
            {"probe": "p817d", "died": True, "phase": "C", "n": 5, "m": 0},
            webkit_server.parse_resume_beacon("P817D-ARM-C-5"))
        self.assertIsNone(webkit_server.parse_resume_beacon("P817C-ARM-C-x"))
        cursor = webkit_server.parse_resume_beacon("P817C-ARM-C-9")
        self.handler._save_state({"resume": cursor})
        self.assertEqual(self.handler._load_state()["resume"]["probe"], "p817c")


if __name__ == "__main__":
    unittest.main()
