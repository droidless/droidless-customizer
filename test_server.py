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

    def test_provider_overlay_is_authoritative(self):
        defaults = self.root / 'defaults.xml'
        gates = self.root / 'config.xml'
        defaults.write_text('''<resources>
            <bool name="def_mobile_data_always_on">false</bool>
            <integer name="def_location_mode">0</integer>
            <bool name="def_networks_available_notification_on">false</bool>
            <fraction name="def_window_animation_scale">50%</fraction>
            <fraction name="def_window_transition_scale">50%</fraction>
            <string-array name="droidless_global_defaults">
                <item>disable_window_blurs=1</item><item>animator_duration_scale=0.5</item>
                <item>enable_diskstats_logging=0</item>
            </string-array></resources>''')
        gates.write_text('<resources><bool name="config_droidless_enable_telemetry_services">false</bool></resources>')
        app = server.Customizer(dict(self.paths, defaults=defaults, gates=gates), self.root)
        def profile():
            return {f['id']: f['retain'] for f in app.features()}
        for key in ('cf-default-ui', 'cf-default-location', 'cf-cellular-on-demand',
                    'cf-diskstats-idle-job', 'cf-camera-stats-job'):
            self.assertTrue(profile()[key], key)
        gates.write_text(gates.read_text().replace('false', 'true'))
        self.assertFalse(profile()['cf-camera-stats-job'])
        self.assertFalse(profile()['cf-diskstats-idle-job'])
        defaults.write_text('<resources>')
        self.assertFalse(profile()['cf-default-ui'])

    def test_cf_data_loader_is_boot_critical(self):
        gates = self.root / 'config.xml'
        before = ('<resources><bool name="config_droidless_enable_data_loader">'
                  'true</bool></resources>')
        gates.write_text(before)
        app = server.Customizer(dict(self.paths, gates=gates), self.root)
        ident = 'cf-api-data-loader'
        item = next(f for f in app.features() if f['id'] == ident)
        self.assertEqual(item['safety'], 'Boot-critical')
        self.assertTrue(item['retain'])
        self.assertIn('IncrementalService', item['description'])
        with self.assertRaises(server.ValidationError):
            app.apply([dict(id=ident, keep=False)])
        self.assertEqual(gates.read_text(), before)

    def test_round28_hardening_roundtrip(self):
        gates = self.root / 'config.xml'
        product = self.root / 'product.mk'
        before = ('<resources><!-- untouched -->'
                  '<bool name="config_droidless_auto_reboot_enabled">true</bool>'
                  '<bool name="config_droidless_enable_pinner">false</bool>'
                  '<integer name="config_droidless_auto_reboot_timeout_ms">64800000</integer>'
                  '</resources>')
        makefile = ('# untouched\nSOONG_CONFIG_droidless_scudo_hardened := true\n'
                    '    ro.droidless.harden_sysctls?=true \\\n')
        gates.write_text(before)
        product.write_text(makefile)
        app = server.Customizer(dict(self.paths, gates=gates, product=product), self.root)
        ids = ('cf-scudo-hardening', 'cf-kernel-hardening', 'cf-auto-reboot', 'cf-api-pinner')
        features = {f['id']: f for f in app.features()}
        self.assertEqual([features[i]['retain'] for i in ids], [True, True, True, False])
        self.assertEqual(features['cf-auto-reboot']['timeout_ms'], 64800000)
        changes = [dict(id=i, keep=False) for i in ids[:2]]
        changes += [dict(id=ids[2], keep=True, timeout_ms=3600000), dict(id=ids[3], keep=True)]
        app.preview(changes)
        self.assertEqual(gates.read_text(), before)
        self.assertEqual(product.read_text(), makefile)
        app.apply(changes)
        self.assertIn('>3600000</integer>', gates.read_text())
        self.assertIn('scudo_hardened := false', product.read_text())
        self.assertIn('harden_sysctls?=false', product.read_text())
        for value in (-1, 1, 604800001, True, '60000'):
            with self.assertRaises(server.ValidationError):
                app.apply([dict(id=ids[2], keep=True, timeout_ms=value)])
        app.apply([dict(id=i, keep=True) for i in ids[:2]]
                  + [dict(id=ids[2], keep=True, timeout_ms=64800000), dict(id=ids[3], keep=False)])
        self.assertEqual(gates.read_text(), before)
        self.assertEqual(product.read_text(), makefile)

    def test_round27_policy_roundtrip(self):
        gates = self.root / 'config.xml'
        defaults = self.root / 'defaults.xml'
        keys = ('network_time_update', 'vcn', 'lights', 'external_vibrator', 'cpu_monitor', 'runtime_diagnostics', 'update_lock', 'hardware_properties', 'dbinfo', 'cacheinfo', 'media_resource_monitor', 'gfxinfo', 'cpuinfo', 'system_server_dumper', 'resources_dump')
        before = '<resources><bool name="config_droidless_disallow_cleartext_by_default">true</bool>'
        before += ''.join(f'<bool name="config_droidless_enable_{k}">false</bool>' for k in keys)
        gates.write_text(before + '</resources>')
        original = ('<resources><bool name="def_lock_screen_allow_private_notifications">false</bool>'
                    '<string-array name="droidless_global_defaults">'
                    '<item>send_action_app_error=0</item><item>upload_log_pref=0</item>'
                    '<item>package_verifier_enable=0</item><item>adb_wifi_enabled=0</item>'
                    '<!-- <item>adb_wifi_enabled=1</item> --></string-array>'
                    '<string-array name="droidless_system_defaults">'
                    '<item>show_password=0</item></string-array></resources>')
        defaults.write_text(original)
        app = server.Customizer(dict(self.paths, gates=gates, defaults=defaults), self.root)
        ids = ['cf-api-' + k.replace('_', '-') for k in keys] + [
            'cf-private-notifications', 'cf-show-password', 'cf-app-error', 'cf-upload-log',
            'cf-package-verifier', 'cf-adb-wifi']
        changes = [{'id': key, 'keep': True} for key in ids]
        changes.append({'id': 'cf-deny-cleartext', 'keep': False})
        def states():
            return {f['id']: f['retain'] for f in app.features() if not f['fixed']}
        self.assertTrue(set(ids).issubset(states()))
        self.assertTrue(states()['cf-deny-cleartext'])
        self.assertTrue(all(not states()[i] for i in ids))
        self.assertIn('adb_wifi_enabled=1', str(app.preview(changes)['diff']))
        self.assertEqual(defaults.read_text(), original)
        app.apply(changes)
        self.assertTrue(all(states()[i] for i in ids))
        self.assertFalse(states()['cf-deny-cleartext'])
        self.assertIn('<item>show_password=1</item>', defaults.read_text())
        app.apply([dict(item, keep=not item['keep']) for item in changes])
        self.assertEqual(defaults.read_text(), original)
        self.assertEqual(gates.read_text(), before + '</resources>')
        for invalid in ['<item>show_password=2</item>',
                        '<item>show_password=0</item><item>show_password=1</item>']:
            defaults.write_text(original.replace('<item>show_password=0</item>', invalid))
            self.assertNotIn('cf-show-password', states())
            with self.assertRaises(server.ValidationError):
                app.apply([{'id': 'cf-show-password', 'keep': True}])

    def test_round21_api_gates_and_ambient_context_roundtrip(self):
        keys = ('music_recognition', 'content_capture', 'content_suggestions', 'search_ui',
                'smartspace', 'contextual_search', 'wallpaper_effects_generation',
                'translation', 'ambient_context')
        path = self.root / 'config.xml'
        original = '<resources>\n' + ''.join(
            f'  <bool name="config_droidless_enable_{key}">false</bool>\n' for key in keys
        ) + '</resources>\n'
        path.write_text(original)
        app = server.Customizer(dict(self.paths, gates=path), self.root)
        enabled = {f['id'] for f in app.features() if f['id'].startswith('cf-api-')
                   and not f['fixed']}
        self.assertEqual(enabled, {'cf-api-' + key.replace('_', '-') for key in keys})
        change = [{'id': 'cf-api-ambient-context', 'keep': True}]
        self.assertIn('config_droidless_enable_ambient_context', str(app.preview(change)['diff']))
        self.assertEqual(path.read_text(), original)
        app.apply(change)
        self.assertEqual(path.read_text(), original.replace('ambient_context">false',
                                                           'ambient_context">true'))
        app.apply([{'id': 'cf-api-ambient-context', 'keep': False}])
        self.assertEqual(path.read_text(), original)

    def test_round19_api_overlay_roundtrip(self):
        path = self.root / 'config.xml'
        key = 'config_droidless_enable_game_manager'
        entry = f'<bool name="{key}">false</bool>'
        original = f'<resources><!-- {entry} -->{entry}</resources>'
        path.write_text(original)
        app = server.Customizer(dict(self.paths, gates=path), self.root)
        def gates():
            return {f['id']: f for f in app.features() if f['id'].startswith('cf-api-')}
        self.assertEqual(set(gates()), {'cf-api-' + k.replace('_', '-') for k in server.GATES})
        for suffix in ('dreams', 'consumer-ir', 'companion-device', 'backup',
                       'blob-store', 'country-detector', 'media-router', 'otadexopt',
                       'autofill', 'credential', 'app-search', 'app-hibernation',
                       'location-time-zone-manager', 'graphicsstats', 'biometric',
                       'fingerprint', 'face', 'auth'):
            self.assertIn('cf-api-' + suffix, gates())
        feature = 'cf-api-game-manager'
        self.assertFalse(gates()[feature]['retain'])
        self.assertTrue(gates()['cf-api-healthconnect']['unavailable'])
        request = [{'id': feature, 'keep': True}]
        self.assertIn(key, str(app.preview(request)['diff']))
        self.assertEqual(path.read_text(), original)
        app.apply(request)
        self.assertTrue(gates()[feature]['retain'])
        self.assertIn(f'<!-- {entry} -->', path.read_text())
        self.assertFalse(app.apply(request)['changed'])
        self.assertIn(path.read_text(), app.export_config()['configs'].values())
        app.apply([{'id': feature, 'keep': False}])
        self.assertEqual(path.read_text(), original)
        for bad in (entry + entry, entry.replace('false', 'maybe'), '<bad'):
            path.write_text(f'<resources>{bad}</resources>')
            self.assertTrue(gates()[feature]['unavailable'])
            with self.assertRaises(server.ValidationError):
                app.apply(request)

    def test_round24_api_gates_exposed_and_roundtrip(self):
        keys = ('app_integrity', 'connmetrics', 'dropbox', 'textclassification',
                'textservices', 'soundtrigger', 'slice', 'people', 'system_update',
                'virtualdevice')
        path = self.root / 'config.xml'
        original = '<resources>\n' + ''.join(
            f'  <bool name="config_droidless_enable_{key}">false</bool>\n' for key in keys
        ) + '</resources>\n'
        path.write_text(original)
        app = server.Customizer(dict(self.paths, gates=path), self.root)
        gates = {f['id']: f for f in app.features() if f['id'].startswith('cf-api-')}
        for suffix in ('app-integrity', 'connmetrics', 'dropbox', 'textclassification',
                       'textservices', 'soundtrigger', 'slice', 'people', 'system-update',
                       'virtualdevice'):
            self.assertIn('cf-api-' + suffix, gates)
        feature = 'cf-api-virtualdevice'
        request = [{'id': feature, 'keep': True}]
        self.assertIn('config_droidless_enable_virtualdevice', str(app.preview(request)['diff']))
        self.assertEqual(path.read_text(), original)
        app.apply(request)
        self.assertEqual(path.read_text(), original.replace('virtualdevice\">false',
                                                           'virtualdevice\">true'))
        app.apply([{'id': feature, 'keep': False}])
        self.assertEqual(path.read_text(), original)

    def test_round25_api_gates_exposed_and_roundtrip(self):
        keys = ('powerstats', 'remote_provisioning', 'search', 'dock_observer',
                'midi', 'grammatical_inflection', 'attestation_verification',
                'restrictions')
        path = self.root / 'config.xml'
        original = '<resources>\n' + ''.join(
            f'  <bool name="config_droidless_enable_{key}">false</bool>\n' for key in keys
        ) + '</resources>\n'
        path.write_text(original)
        app = server.Customizer(dict(self.paths, gates=path), self.root)
        gates = {f['id']: f for f in app.features() if f['id'].startswith('cf-api-')}
        for suffix in ('powerstats', 'remote-provisioning', 'search', 'dock-observer',
                       'midi', 'grammatical-inflection', 'attestation-verification',
                       'restrictions'):
            self.assertIn('cf-api-' + suffix, gates)
        feature = 'cf-api-search'
        request = [{'id': feature, 'keep': True}]
        self.assertIn('config_droidless_enable_search', str(app.preview(request)['diff']))
        self.assertEqual(path.read_text(), original)
        app.apply(request)
        self.assertEqual(path.read_text(), original.replace('search\">false',
                                                           'search\">true'))
        app.apply([{'id': feature, 'keep': False}])
        self.assertEqual(path.read_text(), original)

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

    def test_round14_preopt_artifact_reads_the_odex_header(self):
        odex = self.root / "services.odex"
        app = server.Customizer(dict(self.paths, services_odex=odex), self.root)

        def profile():
            return next(f for f in app.features() if f["id"] == "cf-system-server-preopt")

        def artifact(metadata):
            return (b"\x7fELF".ljust(16384, b"\0") + b"oat\n244\0" + bytes(56)
                    + len(metadata).to_bytes(4, "little") + metadata)

        self.assertFalse(profile()["checked"])
        speed = b"compiler-filter\0speed\0"
        odex.write_bytes(artifact(b"compilation-reason\0prebuilt\0" + speed))
        self.assertTrue(profile()["checked"])
        self.assertTrue(profile()["fixed"])
        with self.assertRaises(server.ValidationError):
            app.apply([{"id": "cf-system-server-preopt", "keep": False}])
        for invalid in (b"not-an-oat-file", artifact(speed)[:-1], artifact(speed * 2),
                        artifact(b"compiler-filter\0speed-profile\0"),
                        artifact(b"k\0v\0") + speed, artifact(speed).replace(b"244", b"245")):
            odex.write_bytes(invalid)
            self.assertFalse(profile()["checked"])

    def test_round18_payloads_and_camera_policy(self):
        paths = dict(self.paths, health=self.root / 'health.bp', nfc=self.root / 'nfc.bp',
                     settings=self.root / 'settings.sh')
        health = """apex {
    name: "com.android.healthfitness",
    apps: ["HealthConnectController"],
    bootclasspath_fragments: ["health"],
}
"""
        nfc = """custom_apex {
    name: "com.android.nfcservices",
    manifest: "manifest.json",
    apps: [],
    multilib: {
        first: {
            jni_libs: [],
        },
    },
    soong_config_variables: {
        nfc_apex_bootclasspath_fragment: {
            bootclasspath_fragments: ["com.android.nfcservices-bootclasspath-fragment"],
        },
    },
}
"""
        paths['health'].write_text(health)
        paths['nfc'].write_text(nfc)
        app = server.Customizer(paths, self.root)

        def states():
            return {f['id']: f for f in app.features()}

        backup, controller = 'health-connect-backup', 'health-connect-controller'
        client, policy = 'cf-nfc-client', 'cf-camera-stats-job'
        self.assertFalse(states()[backup]['retain'])
        self.assertTrue(states()[controller]['fixed'])
        self.assertTrue(states()[controller]['retain'])
        self.assertFalse(states()[client]['fixed'])
        self.assertFalse(states()[client]['retain'])
        with self.assertRaises(server.ValidationError):
            app.apply([{'id': controller, 'keep': False}])
        req = [{'id': key, 'keep': True} for key in (backup, client)]
        preview = app.preview(req)
        self.assertIn('packages/apps/Nfc/apex/Android.bp', preview['changed_files'])
        self.assertIn('packages/modules/HealthFitness/apex/Android.bp', preview['changed_files'])
        self.assertEqual(paths['health'].read_text(), health)
        self.assertEqual(paths['nfc'].read_text(), nfc)
        app.apply(req)
        self.assertIn('HealthConnectBackupRestore', paths['health'].read_text())
        self.assertIn('HealthConnectController', paths['health'].read_text())
        self.assertIn('NfcNciApex', paths['nfc'].read_text())
        self.assertIn('libnfc_nci_jni', paths['nfc'].read_text())
        self.assertFalse(app.apply(req)['changed'])
        app.apply([{'id': key, 'keep': False} for key in (backup, client)])
        self.assertEqual(paths['health'].read_text(), health)
        self.assertEqual(paths['nfc'].read_text(), nfc)
        command = 'cmd jobscheduler cancel -u 0 android 13254266 >/dev/null ||'
        for bad in ('# ' + command, command.replace('13254266', '13254267'),
                    command.replace('-u 0', '-u 1')):
            paths['settings'].write_text(bad)
            self.assertFalse(states()[policy]['checked'])
        paths['settings'].write_text(command)
        self.assertTrue(states()[policy]['checked'])
        with self.assertRaises(server.ValidationError):
            app.apply([{'id': policy, 'keep': False}])
        for bad in (nfc.replace('first:', 'both:'), nfc + nfc,
                    nfc.replace('apps: []', 'apps: optionalApps'),
                    nfc.replace('jni_libs: []', 'jni_libs: ["libnfc_nci_jni"]'),
                    nfc.replace('bootclasspath_fragments:', 'apps: [], bootclasspath_fragments:')):
            paths['nfc'].write_text(bad)
            self.assertTrue(states()[client]['unavailable'])
            with self.assertRaises(server.ValidationError):
                app.apply(req)
            self.assertEqual(paths['nfc'].read_text(), bad)
            self.assertEqual(paths['health'].read_text(), health)
        paths['health'].write_text(health.replace('"HealthConnectController"', ''))
        self.assertTrue(states()[backup]['unavailable'])

    def test_round17_apex_restore_switches(self):
        paths = dict(self.paths, ads=self.root / 'ads.bp', odp=self.root / 'odp.bp')
        app = server.Customizer(paths, self.root)
        ads = 'apex {\n    name: "com.android.adservices",\n    apps: ["SdkSandbox"],\n    jni_libs: [],\n}\n'
        odp = 'apex {\n    name: "com.android.ondevicepersonalization",\n    apps: [],\n    jni_libs: [],\n}\n'
        paths['ads'].write_text(ads)
        paths['odp'].write_text(odp)
        def states():
            return {f['id']: f for f in app.features()}
        for key in ('ad-services', 'on-device-personalization', 'federated-compute'):
            self.assertFalse(states()[key]['retain'])
        self.assertTrue(states()['sdk-sandbox']['retain'])
        with self.assertRaises(server.ValidationError):
            app.apply([{'id': 'sdk-sandbox', 'keep': False}])
        for key, bp, apk, library in (
                ('ad-services', 'ads', 'AdServicesApk', 'libhpke_jni'),
                ('on-device-personalization', 'odp', 'OnDevicePersonalization', 'libfcp_cpp_dep_jni'),
                ('federated-compute', 'odp', 'FederatedCompute', 'libfcp_hpke_jni')):
            req = [{'id': key, 'keep': True}]
            preview = app.preview(req)
            self.assertIn(apk, str(preview['changed_files']) + str(preview['configs']))
            self.assertEqual(paths['ads'].read_text(), ads)
            self.assertEqual(paths['odp'].read_text(), odp)
            app.apply(req)
            self.assertIn(apk, paths[bp].read_text())
            self.assertIn(library, paths[bp].read_text())
            self.assertTrue(states()[key]['retain'])
            self.assertFalse(app.apply(req)['changed'])
            app.apply([{'id': key, 'keep': False}])
            self.assertEqual(paths['ads'].read_text(), ads)
            self.assertEqual(paths['odp'].read_text(), odp)

        app.apply([{'id': 'on-device-personalization', 'keep': True},
                   {'id': 'federated-compute', 'keep': True}])
        app.apply([{'id': 'on-device-personalization', 'keep': False}])
        self.assertIn('libfcp_cpp_dep_jni', paths['odp'].read_text())
        self.assertTrue(states()['federated-compute']['retain'])
        app.apply([{'id': 'federated-compute', 'keep': False}])
        self.assertEqual(paths['odp'].read_text(), odp)

    def test_round17_unknown_payload_fails_closed(self):
        path = self.root / 'ads.bp'
        text = ('apex {\n    name: "com.android.adservices",\n'
                '    apps: ["Unexpected", "SdkSandbox"],\n    jni_libs: ["libtflite_support_classifiers_native", "libhpke_jni"],\n}\n')
        path.write_text(text)
        app = server.Customizer(dict(self.paths, ads=path), self.root)
        self.assertTrue(next(f for f in app.features() if f['id'] == 'ad-services')['fixed'])
        with self.assertRaises(server.ValidationError):
            app.apply([{'id': 'ad-services', 'keep': True}])
        self.assertEqual(path.read_text(), text)
        self.assertFalse(self.paths['selections'].exists())

    def test_round16_independent_tools_and_restore(self):
        path = self.paths["denylist"]
        modules = {"cf-idlcli": "idlcli", "cf-evemu-record": "evemu-record"}
        path.write_text(DENYLIST + "\nidlcli\nevemu-record\n")
        for key, module in modules.items():
            self.assertEqual(self.feature(key)["packages"], [module])
            self.assertFalse(self.feature(key)["checked"])
            for keep in (True, True, False):
                self.app.apply([{"id": key, "keep": keep}])
                lines = path.read_text().splitlines()
                for other, name in modules.items():
                    expected = key == other and keep
                    self.assertEqual(lines.count(name), int(not expected))
                    self.assertEqual(self.feature(other)["retain"], expected)

    def test_round17_diskstats_runtime_state_is_read_only_and_source_derived(self):
        script = self.root / "init_droidless_settings.sh"
        key = "cf-diskstats-idle-job"
        app = server.Customizer(dict(self.paths, settings=script), self.root)
        def profile():
            return next(f for f in app.features() if f["id"] == key)
        active = "settings put global enable_diskstats_logging 1\n"
        script.write_text(active)
        self.assertTrue(profile()["fixed"])
        self.assertFalse(profile()["checked"])
        disabled = ("settings put global enable_diskstats_logging 0\n"
                    "if cmd jobscheduler get-job-state -u 0 android 1145656139 >/dev/null 2>&1; then\n"
                    "    cmd jobscheduler cancel -u 0 android 1145656139 >/dev/null\n"
                    "fi\n")
        for invalid in (disabled.replace('cmd jobscheduler cancel', '# cmd jobscheduler cancel'),
                        disabled.replace('1145656139', '1145656138'), disabled + active):
            script.write_text(invalid)
            self.assertFalse(profile()["checked"])
        script.write_text(disabled)
        self.assertTrue(profile()["checked"])
        with self.assertRaises(server.ValidationError):
            app.apply([{"id": key, "keep": False}])
        self.assertEqual(script.read_text(), disabled)

    def test_round16_cellular_default_is_read_only(self):
        script = self.root / "init_droidless_settings.sh"
        app = server.Customizer(dict(self.paths, settings=script), self.root)
        key = "cf-cellular-on-demand"
        def profile():
            return next(f for f in app.features() if f["id"] == key)
        self.assertTrue(profile()["fixed"])
        self.assertFalse(profile()["checked"])
        ignored = "# settings put global mobile_data_always_on 0\nsettings put secure mobile_data_always_on 0\n"
        script.write_text(ignored)
        self.assertFalse(profile()["checked"])
        active = ignored + "settings put global mobile_data_always_on 0 # on demand\n"
        script.write_text(active)
        self.assertTrue(profile()["retain"])
        with self.assertRaises(server.ValidationError):
            app.apply([{"id": key, "keep": False}])
        self.assertEqual(script.read_text(), active)
        script.write_text(active + "settings put global mobile_data_always_on 1\n")
        self.assertFalse(profile()["retain"])

    def test_round15_route_tools_roundtrip(self):
        for name in ("tracepath", "tracepath6", "traceroute6"):
            key = "cf-" + name
            self.assertEqual(self.feature(key)["packages"], [name])
            for keep in (False, True, False):
                self.app.apply([{"id": key, "keep": keep}])
                self.assertEqual(self.feature(key)["retain"], keep)
                self.assertEqual(self.paths["denylist"].read_text().splitlines().count(name), int(not keep))

    def test_round14_optional_debug_tools_are_independent(self):
        tools = {"cf-lockagent": "start_with_lockagent", "cf-thread-cli": "ot-cli-ftd"}
        for key, module in tools.items():
            self.assertEqual(self.feature(key)["packages"], [module])
            self.app.apply([{"id": key, "keep": False}])
            self.assertFalse(self.feature(key)["retain"])
        self.app.apply([{"id": "cf-lockagent", "keep": True}])
        self.assertTrue(self.feature("cf-lockagent")["retain"])
        self.assertFalse(self.feature("cf-thread-cli")["retain"])
        self.assertNotIn("ot-ctl", self.paths["denylist"].read_text().splitlines())

    def test_round14_system_server_speed_preopt_is_fixed(self):
        product = self.root / "droidless_cf_x86_64_phone.mk"
        app = server.Customizer(dict(self.paths, product=product), self.root)

        def profile():
            return next(f for f in app.features() if f["id"] == "cf-system-server-speed")

        self.assertFalse(profile()["checked"])
        key = "PRODUCT_SYSTEM_SERVER_COMPILER_FILTER"
        product.write_text(f"# {key} := speed\n{key} := speed-profile\n")
        self.assertFalse(profile()["retain"])
        product.write_text(f"{key} := speed # firmware default\n")
        feature = profile()
        self.assertTrue(feature["checked"])
        self.assertTrue(feature["retain"])
        self.assertTrue(feature["fixed"])
        self.assertEqual(feature["safety"], "Safe")
        with self.assertRaises(server.ValidationError):
            app.apply([{"id": "cf-system-server-speed", "keep": False}])
        self.assertFalse(self.paths["selections"].exists())
        product.write_text(f"{key} := speed\n{key}=verify\n")
        self.assertFalse(profile()["checked"])
        for assignment in ("?= speed", "+= speed", ":= speed extra", "= $(FILTER)"):
            with self.subTest(assignment=assignment):
                product.write_text(f"{key} {assignment}\n")
                self.assertFalse(profile()["checked"])
        product.write_text(f"{key}=speed\n")
        self.assertTrue(profile()["checked"])

    def test_round12_trim_only_optional_camera_and_radio_overlays(self):
        modules = {
            "cf-fast-scene-camera": ["com.google.emulated.camera.provider.hal.fastscenecycle"],
            "cf-radio-overlays": ["cuttlefish_overlay_nfc", "cuttlefish_overlay_uwb"],
        }
        catalog = {item["id"]: item for item in self.app.features()}
        for key, names in modules.items():
            self.assertIn(key, catalog)
            self.assertEqual(catalog[key]["packages"], names)
            self.assertTrue(catalog[key]["retain"])
        trims = [{"id": key, "keep": False} for key in modules]
        self.app.apply(trims)
        lines = self.paths["denylist"].read_text().splitlines()
        for key, names in modules.items():
            self.assertFalse(self.feature(key)["retain"])
            self.assertTrue(set(names).issubset(lines))
        for required in ("com.google.emulated.camera.provider.hal", "com.android.uwb",
                         "com.android.nfcservices", "com.android.os.statsd", "ContactsProvider"):
            self.assertNotIn(required, lines)
        self.assertFalse(self.app.apply(trims)["changed"])
        self.app.apply([{"id": key, "keep": True} for key in modules])
        for key in modules:
            self.assertTrue(self.feature(key)["retain"])

    def test_round12_presets_cannot_remove_contacts_or_write_a_boolean_round(self):
        for feature_id in ("contacts", "product-prop-namespace"):
            with self.subTest(feature_id=feature_id):
                with self.assertRaises(server.ValidationError):
                    self.app.apply([{"id": feature_id, "keep": False}])
        self.assertFalse(self.paths["selections"].exists())
        self.assertNotIn("ro.droidless.round=", self.paths["props"].read_text())
        self.assertNotIn("ContactsProvider", self.paths["denylist"].read_text())

    def test_round12_profile_reads_build_files_and_rejects_edits(self):
        paths = dict(self.paths, settings=self.root / "init_droidless_settings.sh",
                     sync=self.root / "droidless_sync.xml")
        app = server.Customizer(paths, self.root)
        def profile():
            return {f["id"]: f for f in app.features() if f["id"].startswith("cf-default-")}
        self.assertEqual(set(profile()), {"cf-default-ui", "cf-default-location", "cf-default-sync"})
        self.assertTrue(all(f["fixed"] and not f["retain"] for f in profile().values()))
        script = ("settings put global window_animation_scale 0.5\n"
                  "settings put global transition_animation_scale 0.5\n"
                  "settings put global animator_duration_scale 0.5\n"
                  "settings put global disable_window_blurs 1\n"
                  "cmd location set-location-enabled false --user 0\n"
                  "settings put global wifi_networks_available_notification_on 0\n")
        paths["settings"].write_text(script)
        paths["sync"].write_text('<resources><bool name="config_syncstorageengine_masterSyncAutomatically">false</bool></resources>')
        self.assertTrue(all(f["retain"] for f in profile().values()))
        with self.assertRaises(server.ValidationError):
            app.apply([{"id": "cf-default-ui", "keep": False}])
        self.assertFalse(paths["selections"].exists())
        paths["settings"].write_text(script.replace("disable_window_blurs 1", "disable_window_blurs 0"))
        self.assertFalse(profile()["cf-default-ui"]["retain"])
        self.assertTrue(profile()["cf-default-location"]["retain"])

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
        paths['preload_policy'] = root / 'droidless-preload-denylist.txt'
        paths['preload_classes'] = root / 'preloaded-classes'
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

    def test_preload_source_summary(self):
        root = Path(self.tmp.name)
        def summary():
            status, body = self.request('/api/preload')
            self.assertEqual(status, 200)
            return json.loads(body)

        self.assertFalse(summary()['available'])
        policy = root / 'droidless-preload-denylist.txt'
        policy.write_text('# example\n android.print. \nandroid.print.A\nandroid.print.\n')
        self.assertFalse(summary()['available'])
        classes = root / 'preloaded-classes'
        classes.write_text('# ignored\n\nandroid.print.A\nandroid.print.B\nandroid.printservice.C\n')
        data = summary()
        self.assertTrue(data['available'])
        self.assertEqual(data['source_total'], 3)
        self.assertEqual(data['source_matches'], 2)
        self.assertEqual(data['entries'], [{'prefix': 'android.print.', 'matches': 2},
                                           {'prefix': 'android.print.A', 'matches': 1}])
        policy.write_text('android.nfc.\n')
        self.assertEqual(summary()['source_matches'], 0)

    def test_index_and_features_and_export(self):
        status, body = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Round 27", body)
        self.assertIn(b"Zygote preload denylist", body)
        self.assertIn(b"/api/preload", body)
        self.assertIn(b"SystemServer API Gates", body)
        status, body = self.request("/api/features")
        self.assertEqual(status, 200)
        feature_ids = {item["id"] for item in json.loads(body)}
        self.assertTrue({"cf-api-network-score", "cf-api-crossprofileapps", "cf-api-logcat"}
                        <= feature_ids)
        self.assertGreaterEqual(len(feature_ids), 50)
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
