import copy
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen

import server


DENYLIST = """# Original header and comments stay intact.
BasicDreams

# End of original list.
"""
PERF = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <!-- original config-perf comment -->
    <integer name="config_customizedMaxCachedProcesses">16</integer>
    <bool name="config_smart_battery_available">false</bool>
    <bool name="config_useRoundIcon">false</bool>
    <bool name="config_enableMultiUserUI">false</bool>
</resources>
"""
PROPS = """PRODUCT_PRODUCT_PROPERTIES += \\
    ro.support_one_handed_mode=true

# existing file comment
PRODUCT_SYSTEM_DEFAULT_PROPERTIES += \\
    ro.droidless.test=1
"""


class CustomizerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.paths = {
            "denylist": self.root / "droidless_denylist.txt",
            "perf": self.root / "config-perf.xml",
            "props": self.root / "props.mk",
            "selections": self.root / "selections.json",
            "snapshot": self.root / "export.json",
        }
        self.paths["denylist"].write_text(DENYLIST, encoding="utf-8")
        self.paths["perf"].write_text(PERF, encoding="utf-8")
        self.paths["props"].write_text(PROPS, encoding="utf-8")
        self.app = server.Customizer(self.paths, self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def feature(self, identifier):
        return next(f for f in self.app.features() if f["id"] == identifier)

    def test_catalog_has_fifty_unique_features_and_required_screensaver(self):
        features = self.app.features()
        self.assertGreaterEqual(len(features), 50)
        self.assertEqual(len({f["id"] for f in features}), len(features))
        self.assertTrue(all(f["name"] and f["description"] for f in features))
        self.assertEqual(self.feature("screen-saver")["packages"], ["BasicDreams", "PhotoTable"])

    def test_current_denylist_and_perf_overlay_derive_checked_state(self):
        self.assertFalse(self.feature("screen-saver")["checked"])
        self.assertTrue(self.feature("smart-battery")["checked"])
        self.assertFalse(self.feature("round-icons")["checked"])
        self.assertTrue(self.feature("one-handed-mode")["checked"])

    def test_apply_removes_package_using_managed_block_and_preserves_original(self):
        selections = self._selections()
        self._set(selections, "screen-saver", True)
        result = self.app.apply(selections)
        current = self.paths["denylist"].read_text(encoding="utf-8")
        self.assertIn(server.BEGIN_DENYLIST, current)
        self.assertIn("BasicDreams", current.split(server.BEGIN_DENYLIST)[1])
        self.assertIn("# Original header and comments stay intact.", current)
        self.assertIn("# End of original list.", current)
        self.assertTrue(result["changed"])
        self.assertEqual(len(result["diff"]["configs"]), 3)

    def test_apply_keeps_package_by_removing_old_denylist_line_and_can_revert(self):
        original_selections = self._selections()
        original_denylist = self.paths["denylist"].read_text(encoding="utf-8")
        changed = self._set(original_selections, "screen-saver", True)
        self.app.apply(changed)
        kept = self._set(changed, "screen-saver", False)
        self.app.apply(kept)
        self.assertEqual(self.paths["denylist"].read_text(encoding="utf-8"), original_denylist)
        exported = self.app.export_config()
        self.assertEqual(sorted(exported["configs"]), ["config-perf.xml", "droidless_denylist.txt", "props.mk"])
        self.assertEqual(exported["configs"]["config-perf.xml"], PERF)

    def test_apply_rejects_duplicate_ids_and_boot_removal_without_writing(self):
        selections = self._selections()
        duplicate = selections + [copy.deepcopy(selections[0])]
        with self.assertRaises(server.ValidationError):
            self.app.apply(duplicate)
        quality = self._set(selections, "screen-saver", True)
        for item in quality:
            if item["id"] == "cell-broadcasts":
                item["checked"] = False
        with self.assertRaises(server.ValidationError):
            self.app.apply(quality)
        self.assertEqual(self.paths["denylist"].read_text(encoding="utf-8"), DENYLIST)
        self.assertFalse(self.paths["selections"].exists())

    def test_apply_updates_perf_xml_and_props_in_idempotent_managed_blocks(self):
        selections = self._selections()
        for identifier, value in {"smart-battery": False, "round-icons": True, "one-handed-mode": False}.items():
            self._set(selections, identifier, value)
        self.app.apply(selections)
        self.app.apply(selections)
        perf = self.paths["perf"].read_text(encoding="utf-8")
        props = self.paths["props"].read_text(encoding="utf-8")
        self.assertEqual(perf.count(server.BEGIN_XML), 1)
        self.assertEqual(props.count(server.BEGIN_PROPS), 1)
        self.assertIn('<bool name="config_smart_battery_available">true</bool>', perf)
        self.assertIn('<bool name="config_useRoundIcon">true</bool>', perf)
        self.assertIn("ro.support_one_handed_mode=false", props)
        self.assertIn("ro.droidless.test=1", props)
        self.assertIn("<!-- original config-perf comment -->", perf)
        self.assertEqual(perf.count("config_useRoundIcon"), 2)

    def test_prepare_returns_diff_and_never_mutates_configs(self):
        selections = self._selections()
        self._set(selections, "screen-saver", True)
        before = self.paths["denylist"].read_bytes()
        preview = self.app.preview(selections)
        self.assertEqual(self.paths["denylist"].read_bytes(), before)
        self.assertIn("+BasicDreams", preview["configs"]["droidless_denylist.txt"]["diff"])

    def test_round8_runtime_hardening_features_present_and_retained(self):
        features = self.app.features()
        ids = {f["id"]: f for f in features}
        for identifier in ("zram-tuning", "idle-io-hardening", "idle-settings-hardening"):
            self.assertIn(identifier, ids)
            self.assertTrue(ids[identifier]["retain"])
            self.assertEqual(ids[identifier]["safety"], "Safe")

    def test_round9_virt_apex_and_prop_namespace_features(self):
        features = self.app.features()
        ids = {f["id"]: f for f in features}
        for identifier in ("virt-apex-payload-trim", "product-prop-namespace"):
            self.assertIn(identifier, ids)
            self.assertTrue(ids[identifier]["retain"])
            self.assertEqual(ids[identifier]["safety"], "Safe")

    def test_round10_automatic_settings_and_namespace_features(self):
        features = self.app.features()
        ids = {f["id"]: f for f in features}
        for identifier in ("idle-settings-hardening", "product-prop-namespace"):
            self.assertIn(identifier, ids)
            self.assertTrue(ids[identifier]["retain"])
            self.assertEqual(ids[identifier]["safety"], "Safe")

    def test_round11_stripped_test_utilities_absent(self):
        feature = self.feature("cf-test-utilities")
        self.assertTrue(feature["checked"])
        self.assertEqual(feature["safety"], "Safe")
        self.assertEqual(set(feature["packages"]), {"iperf3", "schedtest", "trace_redactor", "strace", "tombstone_producer", "aidl_lazy_test_server", "aidl_lazy_cb_test_server"})
        self.paths["denylist"].write_text(DENYLIST + "\n".join(feature["packages"]) + "\n", encoding="utf-8")
        self.assertFalse(self.feature("cf-test-utilities")["checked"])
        self.assertEqual(len(self.app.features()), len({f["id"] for f in self.app.features()}))

    def _selections(self):
        return [{k: f[k] for k in ("id", "name", "description", "category", "safety", "checked")} for f in self.app.features()]

    @staticmethod
    def _set(selections, identifier, value):
        for item in selections:
            if item["id"] == identifier:
                item["checked"] = value
        return selections


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        paths = {key: root / name for key, name in {
            "denylist": "droidless_denylist.txt", "perf": "config-perf.xml",
            "props": "props.mk", "selections": "selections.json", "snapshot": "export.json"
        }.items()}
        paths["denylist"].write_text(DENYLIST, encoding="utf-8")
        paths["perf"].write_text(PERF, encoding="utf-8")
        paths["props"].write_text(PROPS, encoding="utf-8")
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(server.Customizer(paths, root), root))
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def request(self, path, data=None):
        request = Request(self.base + path, data=data, headers={"Content-Type": "application/json"} if data is not None else {})
        with urlopen(request, timeout=5) as response:
            return response.status, response.read()

    def test_index_and_features_and_export(self):
        status, body = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Screen Saver", body)
        status, body = self.request("/api/features")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(json.loads(body)), 50)
        status, body = self.request("/api/export")
        self.assertEqual(status, 200)
        self.assertIn("config-perf.xml", json.loads(body)["configs"])

    def test_apply_roundtrip(self):
        _, body = self.request("/api/features")
        features = json.loads(body)
        features[0]["checked"] = True
        _, response = self.request("/api/apply", json.dumps(features).encode("utf-8"))
        self.assertTrue(json.loads(response)["changed"])
        _, exported = self.request("/api/export")
        self.assertIn('"BasicDreams"', json.dumps(json.loads(exported)))


if __name__ == "__main__":
    unittest.main()