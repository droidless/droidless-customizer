"""Droidless feature customizer.

Reads Droidless build inputs and edits managed configuration and the two
validated APEX payload arrays. Changes take effect on rebuild.
"""
from __future__ import annotations

import difflib
import json
import os
import re
import tempfile
import threading
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BEGIN_DENYLIST = "# >>> DROIDLESS CUSTOMIZER DENYLIST BEGIN"
END_DENYLIST = "# <<< DROIDLESS CUSTOMIZER DENYLIST END"
BEGIN_XML = "<!-- DROIDLESS CUSTOMIZER XML BEGIN -->"
END_XML = "<!-- DROIDLESS CUSTOMIZER XML END -->"
BEGIN_PROPS = "# >>> DROIDLESS CUSTOMIZER PROPS BEGIN"
END_PROPS = "# <<< DROIDLESS CUSTOMIZER PROPS END"

CATEGORIES = (
    "UI & Display",
    "System Apps",
    "Connectivity",
    "Power & Performance",
    "Privacy & Security",
    "System Services",
    "SystemServer API Gates",
)


def _valid_speed_odex(path):
    """Read the bounded OAT 244 key/value store, not arbitrary ELF strings."""
    if path is None:
        return False
    try:
        with path.open("rb") as artifact:
            header = artifact.read(81920)
    except OSError:
        return False
    offset = header.find(b"oat\n244\0")
    # x86_64 ART 244: little-endian key_value_store_size_ ends the fixed header.
    start = offset + 68
    if offset < 0 or start > len(header):
        return False
    size = int.from_bytes(header[start - 4:start], "little")
    store = header[start:start + size]
    if len(store) != size or not store.endswith(b"\0"):
        return False
    items = store[:-1].split(b"\0")
    keys = items[::2]
    if len(items) % 2 or len(set(keys)) != len(keys) or b"" in keys:
        return False
    return dict(zip(keys, items[1::2])).get(b"compiler-filter") == b"speed"


# Edit literal arrays only; NFC JNI is restricted to multilib.first.
APEXES = {
    "ads": ("AdServices", "com.android.adservices",
            {"ad-services": "AdServicesApk", "sdk-sandbox": "SdkSandbox"},
            ["libtflite_support_classifiers_native", "libhpke_jni"]),
    "odp": ("OnDevicePersonalization", "com.android.ondevicepersonalization",
            {"on-device-personalization": "OnDevicePersonalization",
             "federated-compute": "FederatedCompute"},
            ["libfcp_cpp_dep_jni", "libfcp_hpke_jni"]),
    "health": ("HealthFitness", "com.android.healthfitness",
               {"health-connect-backup": "HealthConnectBackupRestore",
                "health-connect-controller": "HealthConnectController"}, []),
    "nfc": ("Nfc", "com.android.nfcservices",
            {"cf-nfc-client": "NfcNciApex"}, ["libnfc_nci_jni"]),
}
APEX_IDS = {key for _, _, apps, _ in APEXES.values() for key in apps}


def _payload(text, key, desired=None):
    module, name, mapping, libraries = APEXES[key]
    # Accept only a unique named module. NFC alone uses a nested custom_apex.
    kind = "custom_apex" if key == "nfc" else "apex"
    named = re.compile(r'(?m)^[ \t]*name\s*:\s*"' + re.escape(name) + r'"\s*,')
    roots = [m for m in re.finditer(r'(?ms)^' + kind + r'[ \t]*\{(.*?)^\}', text)
             if named.search(m[1])]
    if len(roots) != 1 or len(named.findall(text)) != 1:
        raise ValidationError(f"Unrecognized {module} APEX declaration")
    root = roots[0]
    body = root[1]
    if "/*" in body:
        raise ValidationError(f"Unsupported {module} comment")
    # Mask line comments without moving edit offsets or damaging quoted // paths.
    clean = re.sub(r'"(?:[^"\\]|\\.)*"|//[^\n]*',
                   lambda m: ' ' * len(m[0]) if m[0].startswith('//') else m[0], body)
    flat = clean
    if key == "nfc":
        multi = re.compile(r'(?m)^[ \t]*multilib\s*:\s*\{\s*first\s*:\s*\{\s*'
                           r'jni_libs\s*:\s*\[[^\[\]]*\]\s*,\s*\}\s*,\s*\}\s*,')
        config = re.compile(r'(?m)^[ \t]*soong_config_variables\s*:\s*\{\s*'
                            r'nfc_apex_bootclasspath_fragment\s*:\s*\{\s*'
                            r'bootclasspath_fragments\s*:\s*\[\s*'
                            r'"com.android.nfcservices-bootclasspath-fragment"\s*,?\s*\]\s*,'
                            r'\s*\}\s*,\s*\}\s*,')
        for group in (multi, config):
            flat, count = group.subn('', flat)
            if count != 1:
                raise ValidationError("Unexpected NFC JNI or boot fragment layout")
    if '{' in flat or '}' in flat:
        raise ValidationError(f"Conditional {module} payload")
    fields = {}
    values = {}
    for field in ('apps', 'jni_libs'):
        occurrences = re.findall(r'\b' + field + r'\s*:', clean)
        if key == 'health' and field == 'jni_libs' and not occurrences:
            continue
        match = re.search(r'(?m)^[ \t]*' + field + r'\s*:\s*(\[[^\[\]]*\])\s*,[ \t]*$', clean)
        if (len(occurrences) != 1 or not match or (key == 'health' and field == 'jni_libs')
                or match[1] != body[match.start(1):match.end(1)]):
            raise ValidationError(f"Unsupported {module} {field}")
        try:
            items = json.loads(re.sub(r',\s*\]$', ']', match[1]))
        except ValueError as exc:
            raise ValidationError(f"Nonliteral {module} {field}") from exc
        if not all(isinstance(v, str) for v in items) or len(items) != len(set(items)):
            raise ValidationError(f"Invalid {module} {field}")
        values[field] = items
        fields[field] = match.span(1)
    apps = set(values['apps'])
    required = {'ads': {'SdkSandbox'}, 'health': {'HealthConnectController'}}.get(key, set())
    if (apps - set(mapping.values()) or not required <= apps or
            set(values.get('jni_libs', [])) != (set(libraries) if apps - required else set())):
        raise ValidationError(f"Unknown or incomplete {module} payload")
    if desired is None:
        return {ident: app in apps for ident, app in mapping.items()}
    if any(type(desired.get(ident)) is not bool for ident in mapping):
        raise ValidationError(f"Incomplete {module} selection")
    selected = [app for ident, app in mapping.items() if desired[ident]]
    if not required.issubset(selected):
        raise ValidationError(f"Cannot remove required {module} app")
    if set(selected) == apps:
        return text
    changes = {'apps': selected, 'jni_libs': libraries if set(selected) - required else []}
    for field, (start, end) in sorted(fields.items(), key=lambda pair: pair[1], reverse=True):
        body = body[:start] + json.dumps(changes[field]) + body[end:]
    return text[:root.start(1)] + body + text[root.end(1):]


class ValidationError(ValueError):
    """Selection payload is invalid; no files have been written."""


def _feat(identifier, name, description, category, safety, packages=(), prop=None,
          prop_group="PRODUCT_PRODUCT_PROPERTIES", xml=(), invert_api=False,
          default_keep=True, prop_on="true", prop_off="false", fixed=False):
    if category not in CATEGORIES:
        raise ValueError(f"unknown category: {category}")
    return {
        "id": identifier,
        "name": name,
        "description": description,
        "category": category,
        "safety": safety,
        "_packages": tuple(packages),
        "_prop": prop,
        "_prop_group": prop_group,
        "_xml": tuple(xml),
        "_invert_api": invert_api,
        "_default_keep": default_keep,
        "_prop_on": prop_on,
        "_prop_off": prop_off,
        "_fixed": fixed,
    }


def _x(key, kind="bool", on=True, off=False, invert=False):
    return (key, kind, on, off, invert)


_PIXEL_INTERNAL = [
    "com.android.internal.emulation.pixel_2_xl",
    "com.android.internal.emulation.pixel_3_xl",
    "com.android.internal.emulation.pixel_3a_xl",
    "com.android.internal.emulation.pixel_4",
    "com.android.internal.emulation.pixel_4_xl",
    "com.android.internal.emulation.pixel_4a",
    "com.android.internal.emulation.pixel_5",
    "com.android.internal.emulation.pixel_6",
    "com.android.internal.emulation.pixel_6_pro",
    "com.android.internal.emulation.pixel_6a",
    "com.android.internal.emulation.pixel_7",
    "com.android.internal.emulation.pixel_7_pro",
    "com.android.internal.emulation.pixel_7a",
    "com.android.internal.emulation.pixel_8",
    "com.android.internal.emulation.pixel_8_pro",
    "com.android.internal.emulation.pixel_8a",
    "com.android.internal.emulation.pixel_fold",
]
_PIXEL_MODULES = [
    "EmulationPixel2XLOverlay", "EmulationPixel3Overlay", "EmulationPixel3XLOverlay",
    "EmulationPixel3aOverlay", "EmulationPixel3aXLOverlay", "EmulationPixel4Overlay",
    "EmulationPixel4XLOverlay", "EmulationPixel4aOverlay", "EmulationPixel5Overlay",
    "EmulationPixel6Overlay", "EmulationPixel6ProOverlay", "EmulationPixel6aOverlay",
    "EmulationPixel7Overlay", "EmulationPixel7ProOverlay", "EmulationPixel7aOverlay",
    "EmulationPixel8Overlay", "EmulationPixel8ProOverlay", "EmulationPixel8aOverlay",
    "EmulationPixelFoldOverlay",
]
_SYSTEMUI_INTERNAL = [
    "com.android.systemui.emulation.pixel_3",
    "com.android.systemui.emulation.pixel_3_xl",
    "com.android.systemui.emulation.pixel_3a",
    "com.android.systemui.emulation.pixel_3a_xl",
    "com.android.systemui.emulation.pixel_4",
    "com.android.systemui.emulation.pixel_4_xl",
    "com.android.systemui.emulation.pixel_4a",
    "com.android.systemui.emulation.pixel_5",
    "com.android.systemui.emulation.pixel_6",
    "com.android.systemui.emulation.pixel_6_pro",
    "com.android.systemui.emulation.pixel_6a",
    "com.android.systemui.emulation.pixel_7",
    "com.android.systemui.emulation.pixel_7_pro",
    "com.android.systemui.emulation.pixel_7a",
    "com.android.systemui.emulation.pixel_8",
    "com.android.systemui.emulation.pixel_8_pro",
    "com.android.systemui.emulation.pixel_8a",
    "com.android.systemui.emulation.pixel_fold",
]
_SYSTEMUI_MODULES = [
    "SystemUIEmulationPixel3Overlay", "SystemUIEmulationPixel3XLOverlay",
    "SystemUIEmulationPixel3aOverlay", "SystemUIEmulationPixel3aXLOverlay",
    "SystemUIEmulationPixel4Overlay", "SystemUIEmulationPixel4XLOverlay",
    "SystemUIEmulationPixel4aOverlay", "SystemUIEmulationPixel5Overlay",
    "SystemUIEmulationPixel6Overlay", "SystemUIEmulationPixel6ProOverlay",
    "SystemUIEmulationPixel6aOverlay", "SystemUIEmulationPixel7Overlay",
    "SystemUIEmulationPixel7ProOverlay", "SystemUIEmulationPixel7aOverlay",
    "SystemUIEmulationPixel8Overlay", "SystemUIEmulationPixel8ProOverlay",
    "SystemUIEmulationPixel8aOverlay", "SystemUIEmulationPixelFoldOverlay",
]
_CUTOUT = [
    "DisplayCutoutEmulationCornerOverlay", "DisplayCutoutEmulationDoubleOverlay",
    "DisplayCutoutEmulationHoleOverlay", "DisplayCutoutEmulationNarrowOverlay",
    "DisplayCutoutEmulationTallOverlay", "DisplayCutoutEmulationWaterfallOverlay",
    "DisplayCutoutEmulationWideOverlay",
    "com.android.internal.display.cutout.emulation.corner",
    "com.android.internal.display.cutout.emulation.double",
    "com.android.internal.display.cutout.emulation.hole",
    "com.android.internal.display.cutout.emulation.tall",
]
_NAVBAR = [
    "NavigationBarMode2ButtonOverlay", "NavigationBarMode3ButtonOverlay",
    "NavigationBarModeGesturalOverlay", "TransparentNavigationBarOverlay",
    "com.android.internal.systemui.navbar.transparent",
    "com.android.internal.systemui.navbar.twobutton",
    "com.android.internal.systemui.navbar.threebutton",
    "com.android.internal.systemui.navbar.gestural",
]
_CELL = [
    "CellBroadcastApp", "CellBroadcastLegacyApp", "CellBroadcastServiceModule",
    "ONS", "ImsServiceEntitlement",
]

CATALOG = [
    # UI & Display
    _feat("screen-saver", "Screen Saver (BasicDreams / PhotoTable)",
          "Idle screen saver that renders dreams (BasicDreams) and photo slideshows (PhotoTable). Impact: repeated GPU frames, RAM and battery drain while idle. Controls packages BasicDreams and PhotoTable.",
          "UI & Display", "Optional", packages=("BasicDreams", "PhotoTable")),
    _feat("live-wallpapers", "Live Wallpapers",
          "LiveWallpapersPicker lets users choose animated wallpapers. Impact: continuous CPU/GPU use and extra memory. Controls package LiveWallpapersPicker.",
          "UI & Display", "Optional", packages=("LiveWallpapersPicker",)),
    _feat("wallpaper-picker", "Wallpaper Picker",
          "Wallpaper selection UI plus backup and crop services. Impact: low idle cost, modest storage. Controls WallpaperCropper and WallpaperBackup.",
          "UI & Display", "Safe", packages=("WallpaperCropper", "WallpaperBackup")),
    _feat("theme-picker", "Theme Picker",
          "Theme and accent selection app. Impact: low CPU and RAM; small APK footprint. Controls package ThemePicker.",
          "UI & Display", "Safe", packages=("ThemePicker",)),
    _feat("avatar-picker", "Avatar Picker",
          "User avatar picker. Impact: low CPU/RAM; optional on a minimal device. Controls package AvatarPicker.",
          "UI & Display", "Safe", packages=("AvatarPicker",)),
    _feat("easter-egg", "Easter Egg",
          "Hidden Android version easter egg animation. Impact: tiny storage cost, short animation burst. Controls package EasterEgg.",
          "UI & Display", "Safe", packages=("EasterEgg",)),
    _feat("round-icons", "Round Icons",
          "Enables the circular adaptive-icon mask in the launcher. Impact: one extra icon redraw path and tiny RAM. Controls overlay config_useRoundIcon.",
          "UI & Display", "Optional",
          xml=(_x("config_useRoundIcon", "bool", True, False),), default_keep=True),
    _feat("one-handed-mode", "One-Handed Mode",
          "Enables one-handed gesture mode in the framework. Impact: small RAM footprint and gesture handler. Controls prop ro.support_one_handed_mode.",
          "UI & Display", "Safe", prop="ro.support_one_handed_mode",
          prop_group="PRODUCT_PRODUCT_PROPERTIES", default_keep=True),
    _feat("dark-theme-default", "Dark Theme By Default",
          "Sets the default theme to dark mode. Impact: can lower panel power use; negligible RAM. Controls overlay config_defaultNightMode (2 on, 1 off).",
          "UI & Display", "Optional",
          xml=(_x("config_defaultNightMode", "integer", 2, 1),), default_keep=True),
    _feat("swipe-up-gesture", "Swipe-Up Gesture Setting",
          "Exposes the swipe-up gesture setting. Impact: tiny gesture listener overhead. Controls overlay config_swipe_up_gesture_setting_available.",
          "UI & Display", "Safe",
          xml=(_x("config_swipe_up_gesture_setting_available", "bool", True, False),),
          default_keep=True),
    _feat("lock-screen-qr", "Lock Screen QR Scanner",
          "Quick QR scanner available from the lock screen. Impact: camera wake path and small RAM. Controls overlay config_enableQrCodeScannerOnLockScreen.",
          "UI & Display", "Optional",
          xml=(_x("config_enableQrCodeScannerOnLockScreen", "bool", True, False),),
          default_keep=True),
    _feat("performant-auth", "Performant Authentication",
          "Chooses the faster authentication path by default. Impact: lower auth latency and CPU. Controls overlay config_performantAuthDefault.",
          "UI & Display", "Safe",
          xml=(_x("config_performantAuthDefault", "bool", True, False),),
          default_keep=True),
    _feat("long-press-power", "Long-Press Power Actions",
          "Allows power-button long press while non-interactive. Impact: retains a wake lock and battery cost. Controls overlay config_supportLongPressPowerWhenNonInteractive.",
          "UI & Display", "Optional",
          xml=(_x("config_supportLongPressPowerWhenNonInteractive", "bool", True, False),),
          default_keep=True),
    _feat("launcher-launch-blur", "Launcher Launch Blur",
          "Blurs the launcher behind opening apps. Impact: extra GPU work per launch. Controls prop ro.launcher.blur.appLaunch.",
          "UI & Display", "Safe", prop="ro.launcher.blur.appLaunch",
          prop_group="PRODUCT_SYSTEM_DEFAULT_PROPERTIES", default_keep=True),

    # System Apps
    _feat("browser", "Browser2",
          "AOSP system browser. Impact: high RAM and CPU during page rendering. Controls package Browser2.",
          "System Apps", "Safe", packages=("Browser2",)),
    _feat("calendar", "Calendar",
          "Calendar app and provider. Impact: medium RAM when syncing, low idle use. Controls packages Calendar and CalendarProvider.",
          "System Apps", "Safe", packages=("Calendar", "CalendarProvider")),
    _feat("camera", "Camera2",
          "AOSP camera app and extension proxy. Impact: high camera-buffer RAM and GPU while active. Controls Camera2 and CameraExtensionsProxy.",
          "System Apps", "Safe", packages=("Camera2", "CameraExtensionsProxy")),
    _feat("desk-clock", "Desk Clock",
          "Alarm and clock app. Impact: low RAM, wakes for alarms. Controls package DeskClock.",
          "System Apps", "Safe", packages=("DeskClock",)),
    _feat("gallery", "Gallery2",
          "Photo gallery. Impact: RAM and CPU when decoding thumbnails. Controls package Gallery2.",
          "System Apps", "Safe", packages=("Gallery2",)),
    _feat("music", "Music and MusicFX",
          "Music player and equalizer effects. Impact: audio buffers and CPU for effects. Controls packages Music and MusicFX.",
          "System Apps", "Safe", packages=("Music", "MusicFX")),
    _feat("search", "Quick Search Box",
          "Global search widget and search service. Impact: background index RAM and CPU. Controls package QuickSearchBox.",
          "System Apps", "Optional", packages=("QuickSearchBox",)),
    _feat("settings-intelligence", "Settings Intelligence",
          "On-device suggestion engine inside Settings. Impact: extra background RAM and AI-models CPU. Controls package SettingsIntelligence.",
          "System Apps", "Optional", packages=("SettingsIntelligence",)),
    _feat("contacts", "Contacts",
          "Contacts and ContactsProvider are required by this phone profile. Bluetooth PBAP depends on the contacts authority.",
          "System Apps", "Boot-critical", packages=("Contacts", "ContactsProvider")),
    _feat("messaging", "Messaging and Messaging App",
          "SMS/MMS messaging app and helper. Impact: persistent service RAM. Controls packages Messaging and messaging.",
          "System Apps", "Safe", packages=("Messaging", "messaging")),
    _feat("dialer", "Dialer",
          "System dialer UI. Impact: low idle RAM, required so phone links resolve. Controls package Dialer.",
          "System Apps", "Optional", packages=("Dialer",)),
    _feat("mms-service", "MMS Service",
          "Multimedia messaging service. Impact: background service memory and storage. Controls package MmsService.",
          "System Apps", "Optional", packages=("MmsService",)),
    _feat("sim-toolkit", "SIM Toolkit",
          "SIM Toolkit and SIM application dialogs. Impact: low RAM, telephony interaction. Controls packages Stk and SimAppDialog.",
          "System Apps", "Optional", packages=("Stk", "SimAppDialog")),
    _feat("print-spooler", "Print Spooler",
          "Print queue, service and recommendations. Impact: background service RAM. Controls PrintSpooler, PrintRecommendationService and BuiltInPrintService.",
          "System Apps", "Safe",
          packages=("PrintSpooler", "PrintRecommendationService", "BuiltInPrintService")),
    _feat("html-viewer", "HTML Viewer",
          "Simple system HTML viewer. Impact: tiny APK and low RAM. Controls package HTMLViewer.",
          "System Apps", "Safe", packages=("HTMLViewer",)),
    _feat("pointer-location", "Pointer Location Overlay",
          "Traceur pointer-location and touch visualization tool. Impact: debug overlay overhead when enabled. Controls package Traceur.",
          "System Apps", "Safe", packages=("Traceur",)),
    _feat("bookmarks", "Bookmark Providers",
          "System and partner bookmark providers. Impact: small database and RAM. Controls BookmarkProvider and PartnerBookmarksProvider.",
          "System Apps", "Safe", packages=("BookmarkProvider", "PartnerBookmarksProvider")),
    _feat("tag", "NFC Tag Reader",
          "NFC tag reader and viewer. Impact: tiny RAM, radio touch listener. Controls package Tag.",
          "System Apps", "Safe", packages=("Tag",)),
    _feat("user-dictionary", "User Dictionary",
          "Personal dictionary provider for keyboards. Impact: tiny storage and RAM. Controls package UserDictionaryProvider.",
          "System Apps", "Safe", packages=("UserDictionaryProvider",)),
    _feat("sound-picker", "Sound Picker",
          "Ringtone and notification sound picker. Impact: low RAM, small app storage. Controls package SoundPicker.",
          "System Apps", "Safe", packages=("SoundPicker",)),

    # Connectivity
    _feat("cell-broadcasts", "Cell Broadcasts",
          "Emergency cell-broadcast receiver and service. Impact: low idle RAM and radio listener. Controls CellBroadcastApp, CellBroadcastLegacyApp, CellBroadcastServiceModule, ONS and related telephony hooks. Boot-critical.",
          "Connectivity", "Boot-critical", packages=_CELL),
    _feat("ims-entitlement", "IMS Entitlement",
          "IMS service entitlement app. Impact: telephony bootstrap RAM and network entitlement. Controls package ImsServiceEntitlement.",
          "Connectivity", "Optional", packages=("ImsServiceEntitlement",)),
    _feat("emulator-radio", "Emulator Radio Config",
          "Emulator radio configuration service. Impact: radio emulation RAM and boot work. Controls package EmulatorRadioConfig.",
          "Connectivity", "Optional", packages=("EmulatorRadioConfig",)),
    _feat("tethering", "Tethering Without Provisioning",
          "Allows tethering without a provisioning app. Impact: radio power/CPU while sharing. Controls prop net.tethering.noprovisioning.",
          "Connectivity", "Safe", prop="net.tethering.noprovisioning",
          prop_group="PRODUCT_SYSTEM_DEFAULT_PROPERTIES", default_keep=True),
    _feat("telephony-core", "Core Telephony",
          "Telephony framework and provider required for boot and system_server startup. Impact: permanent native memory and radio state. Boot-critical; do not remove.",
          "Connectivity", "Boot-critical"),
    _feat("wifi-stack", "Wi-Fi Stack",
          "Wi-Fi framework, supplicant and network services. Impact: radio memory and power while scanning. Boot-critical.",
          "Connectivity", "Boot-critical"),
    _feat("bluetooth-stack", "Bluetooth Stack",
          "Bluetooth framework and service. Impact: radio RAM and idle power. Boot-critical.",
          "Connectivity", "Boot-critical"),

    # Power & Performance
    _feat("smart-battery", "Smart Battery",
          "Enables Smart Battery availability and charge hints. Impact: battery heuristics RAM and wakeups. Controls overlay config_smart_battery_available.",
          "Power & Performance", "Optional",
          xml=(_x("config_smart_battery_available", "bool", True, False, True),),
          invert_api=True, default_keep=True),
    _feat("multi-user-ui", "Multi-User UI",
          "Exposes multi-user switching UI. Impact: per-user storage and extra process RAM. Controls overlay config_enableMultiUserUI.",
          "Power & Performance", "Optional",
          xml=(_x("config_enableMultiUserUI", "bool", True, False),),
          default_keep=True),
    _feat("disable-rescue", "Disable Rescue Party",
          "Skips Rescue Party crash recovery loops. Impact: fewer recovery processes and smaller boot work. Controls prop persist.sys.disable_rescue.",
          "Power & Performance", "Safe", prop="persist.sys.disable_rescue",
          prop_group="PRODUCT_SYSTEM_DEFAULT_PROPERTIES", default_keep=True),
    _feat("disable-strictmode", "Disable StrictMode Overhead",
          "Disables StrictMode on non-engineering builds. Impact: lower debug CPU and memory. Controls prop persist.sys.strictmode.disable.",
          "Power & Performance", "Safe", prop="persist.sys.strictmode.disable",
          prop_group="PRODUCT_SYSTEM_DEFAULT_PROPERTIES", default_keep=True),
    _feat("storage-manager", "Storage Manager",
          "Enables framework storage management. Impact: low background CPU and storage scanning. Controls prop ro.storage_manager.enabled.",
          "Power & Performance", "Safe", prop="ro.storage_manager.enabled",
          prop_group="PRODUCT_SYSTEM_DEFAULT_PROPERTIES", default_keep=True),
    _feat("hwui-buffer-age", "HWUI Buffer Age",
          "Uses buffer-age extension in HWUI rendering. Impact: GPU memory and frame timing. Controls prop ro.hwui.use_buffer_age.",
          "Power & Performance", "Optional", prop="ro.hwui.use_buffer_age",
          prop_group="PRODUCT_PROPERTY_OVERRIDES", default_keep=True),

    # Privacy & Security
    _feat("camera-privacy-toggle", "Camera Privacy Toggle",
          "Camera access switch in quick settings. Impact: tiny framework memory and sensor gating. Controls overlay config_supportsCamToggle.",
          "Privacy & Security", "Safe",
          xml=(_x("config_supportsCamToggle", "bool", True, False),),
          default_keep=True),
    _feat("mic-privacy-toggle", "Microphone Privacy Toggle",
          "Microphone access switch in quick settings. Impact: tiny framework memory and audio gating. Controls overlay config_supportsMicToggle.",
          "Privacy & Security", "Safe",
          xml=(_x("config_supportsMicToggle", "bool", True, False),),
          default_keep=True),
    _feat("device-as-webcam", "Device As Webcam",
          "Exposes the phone camera as a USB webcam. Impact: camera buffer RAM and USB CPU while active. Controls package DeviceAsWebcam.",
          "Privacy & Security", "Optional", packages=("DeviceAsWebcam",)),
    _feat("health-connect-backup", "Health Connect Backup",
          "Backup transport inside HealthFitness APEX; boot-classpath module stays installed.",
          "Privacy & Security", "Optional"),
    _feat("health-connect-controller", "Health Connect Permission Controller",
          "Required: registers Android health data permissions. The HealthFitness controller remains installed.",
          "Privacy & Security", "Safe", fixed=True),
    _feat("companion-manager", "Companion Device Manager",
          "Companion-device pairing service. Impact: background service RAM and radio wakeups. Controls package CompanionDeviceManager.",
          "Privacy & Security", "Optional", packages=("CompanionDeviceManager",)),
    _feat("federated-compute", "Federated Compute",
          "Restore FederatedCompute and the shared native libraries in the personalization APEX.",
          "Privacy & Security", "Optional"),
    _feat("on-device-personalization", "On-Device Personalization",
          "Restore the personalization APK. Its shared JNI libraries stay while either client is enabled.",
          "Privacy & Security", "Optional"),
    _feat("ad-services", "Ad Services",
          "Restore AdServicesApk and its two JNI libraries. The SDK Sandbox and classpaths stay intact.",
          "Privacy & Security", "Optional"),
    _feat("sdk-sandbox", "SDK Sandbox",
          "Required PackageManager provider in the AdServices APEX. Always retained.",
          "Privacy & Security", "Safe", fixed=True),

    # Round-4 Cuttlefish hardware/daemon features
    _feat("threadnetwork-demo", "ThreadNetwork Demo App",
          "Thread radio demo app and AIDL ThreadNetwork HAL. Impact: launcher tile and a boot-time HAL process with no Thread radio behind it. Controls packages ThreadNetworkDemoApp, com.android.hardware.threadnetwork and com.android.threadnetwork.demoapp.",
          "Connectivity", "Safe",
          packages=("ThreadNetworkDemoApp", "com.android.hardware.threadnetwork", "com.android.threadnetwork.demoapp")),
    _feat("nnapi-samples", "NeuralNetworks Sample HALs",
          "Cuttlefish NNAPI sample drivers (all, limited, shim). Impact: three apex-internal HAL processes started at boot with no consumer. Controls package plus init service stops.",
          "System Services", "Safe",
          packages=("android.hardware.neuralnetworks-service-sample-all", "android.hardware.neuralnetworks-service-sample-limited", "android.hardware.neuralnetworks-service-shim-sample")),
    _feat("cuttlefish-satellite", "Satellite Telephony App",
          "Cuttlefish satellite telephony probe app. Impact: starts a process at boot; phone module stays required. Controls package com.google.android.telephony.satellite.",
          "Connectivity", "Safe", packages=("com.google.android.telephony.satellite",)),
    # Round 7: profiler / provisioning / dialog bloat from the Round-6 audit.
    _feat("simpleperf", "SimplePerf Profiler",
          "simpleperf CLI and its app_runner helper (shell_and_utilities_system). Impact: ~2.6 MB in /system/bin plus a perf event collector; no profiler consumer on a debloated ROM. Controls modules simpleperf and simpleperf_app_runner.",
          "System Services", "Safe",
          packages=("simpleperf", "simpleperf_app_runner")),
    _feat("devicelock-controller", "Device Lock Controller",
          "Carrier device-lock controller app. Impact: a boot-time priv-app with no carrier lock / DPC backend. Controls module DeviceLockController.",
          "System Services", "Safe", packages=("DeviceLockController",)),
    _feat("remote-key-provisioning", "Remote Key Provisioning",
          "RemoteKeyProvisioning app (rkpdapp) and its AIDL service. Impact: a boot-time system-server jar and priv-app with no key provisioning server. Controls module rkpdapp.",
          "System Services", "Safe", packages=("rkpdapp",)),
    _feat("wifi-dialog", "Wi-Fi Dialog",
          "Wi-Fi captive-portal / suggestion dialog app. Impact: an app process for a radio that is disabled in this launch config (wifi.dialog). Controls module WifiDialog.",
          "Connectivity", "Safe", packages=("WifiDialog",)),
    _feat("dynamic-system", "Dynamic System Updates",
          "DynamicSystemInstallationService — installs GSIs into a dynamic partition. Impact: a system priv-app that never runs without an OTA/GSI channel. Controls module DynamicSystemInstallationService.",
          "System Services", "Safe", packages=("DynamicSystemInstallationService",)),
    _feat("cts-shim", "CTS Shim Packages",
          "CtsShimPrebuilt / CtsShimPrivPrebuilt test APKs from the CTS shim apex. Impact: two do-nothing packages and the shim apex in /system/apex. Controls modules CtsShimPrebuilt and CtsShimPrivPrebuilt.",
          "System Services", "Safe", packages=("CtsShimPrebuilt", "CtsShimPrivPrebuilt")),
    _feat("telemetry-hardening", "Telemetry & Tracing Hardening",
          "Stops statsd, perfetto tracing stack, tombstone transmit and the serial logcat forwarder at late_start, and pins the tracing props off. Impact: removes the highest idle CPU consumers on the guest. Controls props persist.traced.enable, persist.traced_perf.enable, ro.statsd.enable.",
          "Privacy & Security", "Safe",
          prop="persist.traced.enable", prop_group="PRODUCT_PROPERTY_OVERRIDES",
          prop_on="0", prop_off="1"),
    # Round 8: runtime hardening (zRAM / I/O / idle settings in init.droidless.rc)
    _feat("zram-tuning", "zRAM Swap Tuning (lz4 / no read-ahead)",
          "Tuned zRAM block queue at boot: lz4 compression, read_ahead_kb=0, nomerges=2, scheduler=none, rotational=0. Impact: lower idle I/O and swap latency on the 3 GB Cuttlefish guest. Controls the round-8 block in product/etc/init/init.droidless.rc.",
          "Power & Performance", "Safe", packages=()),
    _feat("idle-io-hardening", "Idle I/O / THP / Dirty-Writeback Hardening",
          "Boot-time VM tuning: THP off, zswap off, swappiness=100, vfs_cache_pressure=150, dirty_writeback_centisecs=3000, page-cluster=0, sched_autogroup off. Impact: fewer background I/O wakeups at idle. Controls the round-8 on boot block in init.droidless.rc.",
          "Power & Performance", "Safe", packages=()),
    # Round 9: APEX payload trim + prop-namespace fix
    _feat("virt-apex-payload-trim", "Virtualization APEX Payload Trim (com.android.virt)",
          "Drops the unused pVM payload from com.android.virt.apex (crosvm, virtmgr, virtualizationservice, microdroid kernel/initrds/super/vbmeta, arm64 u-boot) while keeping the APEX registration, framework-virtualization boot jar and file_contexts intact. Impact: com.android.virt.apex 81.0 MB -> 2.7 MB, system.img -52.5 MB. Controls packages/modules/Virtualization/apex/Android.bp.",
          "Power & Performance", "Safe", packages=()),
    _feat("product-prop-namespace", "ro.droidless.* Prop Namespace Fix",
          "Emits the ro.droidless.* diagnostics through PRODUCT_PRODUCT_PROPERTIES (/product/etc/build.prop) instead of PRODUCT_PROPERTY_OVERRIDES (/vendor/build.prop). init parses /vendor/build.prop under the vendor context and SELinux rejects system-owned ro.* keys there, so the props read empty for rounds 6-8. Impact: getprop ro.droidless.round now returns the round number.",
          "System Services", "Safe", fixed=True),
    _feat("idle-settings-hardening", "Initial Doze and scan defaults",
          "SettingsProvider seeds idle constants and disables always-on Wi-Fi and BLE scans when the database is created.",
          "Privacy & Security", "Safe", fixed=True),
    _feat("cf-default-ui", "Fast transitions without window blur",
          "SettingsProvider seeds 0.5× animation scales and disables window blur on first boot.",
          "UI & Display", "Safe", fixed=True),
    _feat("cf-default-location", "Location and hotspot notifications off",
          "SettingsProvider initializes location mode to off and suppresses open Wi-Fi network notifications.",
          "Privacy & Security", "Safe", fixed=True),
    _feat("cf-default-sync", "Automatic account sync off by default",
          "The Cuttlefish framework overlay sets the initial master sync preference. Users can still enable sync in Settings.",
          "Power & Performance", "Safe", fixed=True),
    _feat("cf-system-server-speed", "System Server Speed Preopt",
          "The Cuttlefish makefile requests speed for system_server. Compare with the built artifact below.",
          "Power & Performance", "Safe", fixed=True),
    _feat("cf-system-server-preopt", "Preopt artifact verified",
          "True only when the emitted system/framework/oat/x86_64/services.odex contains the ART compiler-filter speed header.",
          "Power & Performance", "Safe", fixed=True),
    _feat("cf-lockagent", "Lock agent debugging tools",
          "Include the userdebug wrapper, JVMTI agent and crash helper. Not required for Android screen locking.",
          "System Services", "Optional", packages=("start_with_lockagent",)),
    _feat("cf-idlcli", "HAL command-line diagnostics (idlcli)",
          "Include the userdebug HAL command client. The HAL services and Binder libraries stay installed either way.",
          "System Services", "Optional", packages=("idlcli",)),
    _feat("cf-evemu-record", "Input event recorder (evemu-record)",
          "Include the userdebug evdev recorder. Removing it does not change touch, keyboard or WebRTC input handling.",
          "System Services", "Optional", packages=("evemu-record",)),
    _feat("cf-cellular-on-demand", "Cellular data on demand",
          "SettingsProvider sets mobile_data_always_on to 0 by default without changing the mobile data switch.",
          "Connectivity", "Safe", fixed=True),
    # Job policy is derived from the same overlay as service startup.
    _feat("cf-diskstats-idle-job", "Daily DiskStats job disabled",
          "The telemetry gate skips DiskStats startup and SettingsProvider disables storage surveys.",
          "Privacy & Security", "Safe", fixed=True),
    _feat("cf-tracepath", "IPv4 path MTU (tracepath)",
          "Include the optional tracepath shell diagnostic. Routing works without it.",
          "Connectivity", "Optional", packages=("tracepath",)),
    _feat("cf-tracepath6", "IPv6 path MTU (tracepath6)",
          "Include the optional tracepath6 shell diagnostic. Routing works without it.",
          "Connectivity", "Optional", packages=("tracepath6",)),
    _feat("cf-traceroute6", "IPv6 hop tracing (traceroute6)",
          "Include the optional traceroute6 shell diagnostic. Routing works without it.",
          "Connectivity", "Optional", packages=("traceroute6",)),
    _feat("cf-thread-cli", "OpenThread test CLI",
          "Include the Full Thread Device test shell. This leaves the ot-ctl control client unchanged.",
          "Connectivity", "Optional", packages=("ot-cli-ftd",)),
    # Round 18: package payload is removed; the APEX boot fragment stays.
    _feat("cf-nfc-client", "NFC Client in NFC Services APEX",
          "Remove the unused NfcNciApex app and its exclusive JNI while preserving the APEX registration, manifest, certificate, config and bootclasspath fragment. NFC is absent from the Cuttlefish virtual device.",
          "Connectivity", "Safe"),
    _feat("cf-camera-stats-job", "Daily Camera Statistics Job",
          "The telemetry gate prevents scheduling CameraStatsJobService. The camera provider remains installed.",
          "System Services", "Safe", fixed=True),
    # Round 12: neither switch changes the active camera provider or boot jars.
    _feat("cf-fast-scene-camera", "Camera scene cycling test",
          "Includes an alternate camera APEX for rapid scene cycling. The standard Cuttlefish provider stays installed either way.",
          "System Services", "Optional", packages=("com.google.emulated.camera.provider.hal.fastscenecycle",)),
    _feat("cf-radio-overlays", "NFC and UWB resource overlays",
          "Adds two Cuttlefish resource APKs. This does not enable the radios: the phone profile marks both unavailable and stops their HALs.",
          "Connectivity", "Optional", packages=("cuttlefish_overlay_nfc", "cuttlefish_overlay_uwb")),
    # Round 11: standalone diagnostics and AIDL test servers are not used
    # by the interactive phone target.
    _feat("cf-test-utilities", "Cuttlefish Diagnostic & Test Utilities",
          "Removes seven standalone diagnostic or unit-test binaries while retaining tombstoned, binder runtime and Android networking. Controls iperf3, schedtest, trace_redactor, strace, tombstone_producer and both AIDL lazy-service test servers.",
          "System Services", "Safe",
          packages=("iperf3", "schedtest", "trace_redactor", "strace", "tombstone_producer", "aidl_lazy_test_server", "aidl_lazy_cb_test_server")),
    # System Services
    _feat("vm-launcher", "Virtual Machine Launcher",
          "Microdroid virtual-machine launcher. Impact: virtualization RAM and CPU. Controls package VmLauncherApp.",
          "System Services", "Optional", packages=("VmLauncherApp",)),
    _feat("pixel-framework-emulation", "Pixel Device Emulation Overlays",
          "Pixel display-frame and chassis emulation RROs, plus matching module overlays. Impact: extra overlay resources and boot RRO work. Controls the Pixel framework emulation packages and overlays.",
          "System Services", "Safe", packages=tuple(_PIXEL_INTERNAL + _PIXEL_MODULES)),
    _feat("systemui-pixel-emulation", "SystemUI Pixel Emulation Overlays",
          "Pixel SystemUI frame and cutout overlays. Impact: extra SystemUI resources and memory. Controls SystemUI Pixel emulation packages and overlays.",
          "System Services", "Safe", packages=tuple(_SYSTEMUI_INTERNAL + _SYSTEMUI_MODULES)),
    _feat("display-cutout-emulation", "Display Cutout Emulation",
          "RROs that emulate screen cutout shapes. Impact: small resource overlay cost. Controls cutout overlay modules and packages.",
          "System Services", "Safe", packages=tuple(_CUTOUT)),
    _feat("navigation-bar-modes", "Navigation Bar Mode Overlays",
          "Two-button, three-button, gestural and transparent navigation-bar RROs. Impact: small SystemUI resource/RAM cost. Controls navbar overlay packages and modules.",
          "System Services", "Safe", packages=tuple(_NAVBAR)),
    _feat("font-serif-overlay", "Noto Serif Source Font Overlay",
          "Alternate serif system font RRO. Impact: small font-runtime RAM and APK storage. Controls package FontNotoSerifSourceOverlay.",
          "System Services", "Safe", packages=("FontNotoSerifSourceOverlay",)),
    _feat("notes-role-overlay", "Notes Role Overlay",
          "Enables the Notes role provider overlay. Impact: tiny resource and RAM cost. Controls package NotesRoleEnabledOverlay.",
          "System Services", "Safe", packages=("NotesRoleEnabledOverlay",)),
    _feat("avoid-apps-cutout", "Avoid Apps In Cutout Overlay",
          "Lays out apps around the display cutout. Impact: small resource overlay cost. Controls package AvoidAppsInCutoutOverlay.",
          "System Services", "Safe", packages=("AvoidAppsInCutoutOverlay",)),
    _feat("no-cutout", "No Cutout Overlay",
          "Removes cutout inset emulation. Impact: tiny resource overlay cost. Controls package NoCutoutOverlay.",
          "System Services", "Safe", packages=("NoCutoutOverlay",)),
    _feat("launcher-core", "Launcher Core",
          "Home screen launcher and recents entry point. Impact: persistent process RAM. Boot-critical; keep installed.",
          "System Services", "Boot-critical"),
    _feat("system-ui", "SystemUI Shell",
          "Status bar, navigation bar and system windows. Impact: persistent RAM and GPU layers. Boot-critical.",
          "System Services", "Boot-critical"),
    _feat("settings-shell", "Settings Shell",
          "Settings app and framework settings provider. Impact: low idle RAM; required for configuration. Boot-critical.",
          "System Services", "Boot-critical"),
    _feat("package-installer", "Package Installer",
          "Package installation and permission UI. Impact: low RAM; required to install APKs. Boot-critical.",
          "System Services", "Boot-critical"),
    _feat("input-methods", "Input Method Framework",
          "Keyboard and input method service. Impact: persistent IME RAM. Boot-critical.",
          "System Services", "Boot-critical"),
    _feat("permission-controller", "Permission Controller",
          "Runtime permission management and grant UI. Impact: low RAM; required for app permissions. Boot-critical.",
          "System Services", "Boot-critical"),
]

GATE_PATH = 'device/droidless/overlay_cf/frameworks/base/core/res/res/values/config.xml'
GATE_PREFIX = 'config_droidless_enable_'
GATES = {
    'adservices': 'Advertising services manager',
    'on_device_personalization': 'On-device personalization',
    'healthconnect': 'Health Connect service',
    'on_device_intelligence': 'On-device intelligence',
    'wearable_sensing': 'Wearable sensing',
    'game_manager': 'Game manager',
    'dynamic_system': 'Dynamic system updates',
    'speech': 'Speech recognition and text-to-speech',
    'background_install_control': 'Background install control',
    'telemetry_services': 'Binder, looper, disk, media, incident, profiling and tracing services',
    'network_watchlist': 'Network watchlist',
    'network_score': 'Network score service',
    'crossprofileapps': 'Cross-profile apps service',
    'logcat': 'Logcat manager service',
    'network_time_update': 'Network time updates (NTP)',
    'vcn': 'Virtual carrier networks',
    'lights': 'Public lights API (local display lights stay active)',
    'external_vibrator': 'External vibrator bridge',
    'cpu_monitor': 'Debug CPU monitor',
    'runtime_diagnostics': 'Runtime diagnostics',
    'update_lock': 'System update locks',
    'hardware_properties': 'Hardware properties queries',
    'dbinfo': 'Database diagnostics (dbinfo)',
    'cacheinfo': 'Cache diagnostics (cacheinfo)',
    'gfxinfo': 'Graphics diagnostics (gfxinfo)',
    'cpuinfo': 'CPU dump endpoint (cpuinfo)',
    'system_server_dumper': 'System server diagnostic dump',
    'resources_dump': 'Resource manager dump endpoint',
    'media_resource_monitor': 'Media resource monitor',
    'bugreport': 'Bugreport capture service',
    'binary_transparency': 'Binary transparency service',
    'testharness': 'Test harness mode service',
    'serial': 'Serial port manager service',
    'print': 'Printing service',
    'music_recognition': 'Music recognition',
    'content_capture': 'Content capture',
    'content_suggestions': 'Content suggestions',
    'search_ui': 'Search UI',
    'smartspace': 'Smartspace',
    'contextual_search': 'Contextual search',
    'wallpaper_effects_generation': 'Wallpaper effects generation',
    'translation': 'Translation',
    'ambient_context': 'AmbientContext service',
    'dreams': 'Screen Saver (Dreams)',
    'consumer_ir': 'Consumer infrared',
    'companion_device': 'Companion device manager',
    'backup': 'Backup manager and local transport',
    'blob_store': 'Shared blob storage',
    'country_detector': 'Country detector',
    'media_router': 'Media router (required by Settings)',
    'otadexopt': 'OTA dex optimization',
    'autofill': 'Autofill manager',
    'credential': 'Credential manager',
    'app_search': 'AppSearch module',
    'app_hibernation': 'App hibernation',
    'location_time_zone_manager': 'Location time zone manager',
    'graphicsstats': 'Graphics stats',
    'biometric': 'Biometric service',
    'fingerprint': 'Fingerprint service',
    'face': 'Face and iris service',
    'auth': 'Auth service',
    'app_integrity': 'Android APK integrity (required for app installs)',
    'connmetrics': 'Connectivity metrics',
    'dropbox': 'DropBox manager',
    'textclassification': 'Text classification',
    'textservices': 'Text services',
    'soundtrigger': 'Sound trigger',
    'slice': 'Slice manager',
    'people': 'People manager',
    'system_update': 'System update',
    'virtualdevice': 'Virtual device manager',
    'powerstats': 'Power stats',
    'remote_provisioning': 'Remote key provisioning',
    'search': 'Search manager',
    'dock_observer': 'Dock observer',
    'midi': 'MIDI manager',
    'grammatical_inflection': 'Grammatical inflection',
    'attestation_verification': 'Attestation verification',
    'restrictions': 'Restrictions manager',
    'reboot_readiness': 'OTA reboot-readiness tracking',
    'altitude': 'Altitude conversion service',
    'pinner': 'Native and app file pinning',
    'app_binding_dump': 'App binding diagnostics',
    'emergency_affordance_dump': 'Emergency affordance diagnostics',
    'device_storage_dump': 'Device storage diagnostics',
    'camera_proxy': 'Camera proxy',
    'security_state': 'Security version inventory API',
    'data_loader': 'Package data loader (required at boot)',
    'stats_bootstrap': 'Stats bootstrap atom submission',
    'soundtrigger_middleware': 'Sound trigger middleware',
    'font_update': 'Font update API',
    'vibrator_control': 'External vibrator parameter control',
}
GATE_IDS = {'cf-api-' + key.replace('_', '-'): GATE_PREFIX + key for key in GATES}
CATALOG.extend(
    _feat(identifier, GATES[key.removeprefix(GATE_PREFIX)],
          (f'{key} in {GATE_PATH}. Native IncrementalService requires this service '
           'before PackageManager starts. Disabling it prevents boot.'
           if identifier == 'cf-api-data-loader' else
           f'{key} in {GATE_PATH}. Enable at build time; does not install optional APEX payloads.'),
          'SystemServer API Gates',
          'Boot-critical' if identifier == 'cf-api-data-loader' else 'Optional',
          fixed=identifier == 'cf-api-data-loader')
    for identifier, key in GATE_IDS.items()
)


GATE_IDS['cf-deny-cleartext'] = 'config_droidless_disallow_cleartext_by_default'
GATE_IDS['cf-auto-reboot'] = 'config_droidless_auto_reboot_enabled'
GATE_IDS['cf-native-debugging-hardening'] = 'config_droidless_restrict_native_debugging'
PRODUCT_PATH = 'device/droidless/droidless_cf_x86_64_phone.mk'
PRODUCT_TOGGLES = {
    'cf-kernel-hardening': r'^[ \t]*ro\.droidless\.harden_sysctls\?=(true|false)(?=[ \t]*(?:\\|$))',
    'cf-scudo-hardening': r'^SOONG_CONFIG_droidless_scudo_hardened[ \t]*:=[ \t]*(true|false)[ \t]*$',
}
TIMEOUT_KEY = 'config_droidless_auto_reboot_timeout_ms'
CATALOG.extend([
    _feat('cf-auto-reboot', 'Lockscreen auto-reboot',
          'Reboot after a continuous lock interval; use 0 to disable. Build default only.',
          'Privacy & Security', 'Optional'),
    _feat('cf-native-debugging-hardening', 'Restrict app native debugging',
          'Disable native debug launch options without changing ADB connectivity.',
          'Privacy & Security', 'Optional'),
    _feat('cf-kernel-hardening', 'Cuttlefish kernel sysctl profile',
          'Restrict perf, dmesg, pointer exposure and insecure IP options at boot.',
          'Privacy & Security', 'Optional'),
    _feat('cf-scudo-hardening', 'Scudo heap hardening',
          'Scrub on free, check allocation/deallocation types, and release pages sooner.',
          'Privacy & Security', 'Optional'),
])


def _unique_literal(text, pattern):
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    return matches[0] if len(matches) == 1 else None


def _timeout_literal(text):
    masked = re.sub(r'<!--.*?-->|<!\[CDATA\[.*?\]\]>',
                    lambda m: ' ' * len(m[0]), text, flags=re.S)
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    nodes = root.findall(f"integer[@name='{TIMEOUT_KEY}']")
    if root.tag != 'resources' or len(nodes) != 1 or len(nodes[0]):
        return None
    match = _unique_literal(masked, rf'<integer name="{TIMEOUT_KEY}">\s*(0|[1-9][0-9]{{0,8}})\s*</integer>')
    if not match or match[1] != (nodes[0].text or '').strip():
        return None
    return match if _valid_timeout(int(match[1])) else None


def _valid_timeout(value):
    return type(value) is int and (value == 0 or 60000 <= value <= 604800000)


def _set_literal(text, match, value):
    return text[:match.start(1)] + value + text[match.end(1):]

DEFAULTS_PATH = ('device/droidless/overlay_cf/frameworks/base/packages/'
                 'SettingsProvider/res/values/defaults.xml')
PRIVACY = {
    'cf-private-notifications': (None, 'def_lock_screen_allow_private_notifications',
                                 'Private notification content on lock screen'),
    'cf-show-password': ('system', 'show_password', 'Briefly show password characters'),
    'cf-app-error': ('global', 'send_action_app_error', 'Send app error reports'),
    'cf-upload-log': ('global', 'upload_log_pref', 'Log upload preference'),
    'cf-package-verifier': ('global', 'package_verifier_enable', 'Package verifier preference'),
    'cf-adb-wifi': ('global', 'adb_wifi_enabled', 'Wireless debugging preference (not host ADB)'),
}
CATALOG.append(_feat('cf-deny-cleartext', 'Deny cleartext by default',
                     f'Implicit third-party HTTP policy in {GATE_PATH}. Preserves loopback and '
                     'explicit app choices. Requires a rebuild.', 'Privacy & Security', 'Optional'))
CATALOG.extend(
    _feat(identifier, label, f'{key} in {DEFAULTS_PATH}. Seeds new settings databases only; '
          'does not change existing guest settings.', 'Privacy & Security', 'Optional')
    for identifier, (_, key, label) in PRIVACY.items()
)


def _gate_values(text, desired=None, *, privacy=False):
    # Preserve comments, spacing and unrelated resources. Only edit a unique literal
    # whose source span matches a direct, active XML child.
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        root = None
    states = {}
    edits = []
    if root is not None and root.tag == 'resources':
        masked = re.sub(r'<!--.*?-->|<!\[CDATA\[.*?\]\]>', lambda m: ' ' * len(m[0]), text, flags=re.S)
        keys = ({i: k for i, (table, k, _) in PRIVACY.items() if table is None}
                if privacy else GATE_IDS)
        for identifier, key in keys.items():
            nodes = root.findall(f"bool[@name='{key}']")
            if len(nodes) != 1 or len(nodes[0]):
                continue
            pattern = rf'''<bool\s+name\s*=\s*(["']){re.escape(key)}\1\s*>\s*(true|false)\s*</bool>'''
            matches = list(re.finditer(pattern, masked))
            if len(matches) != 1 or matches[0][2] != (nodes[0].text or '').strip():
                continue
            states[identifier] = matches[0][2] == 'true'
            if desired is not None and identifier in desired:
                edits.append((*matches[0].span(2), str(desired[identifier]).lower()))
        if privacy:
            for identifier, (table, key, _) in PRIVACY.items():
                if table is None:
                    continue
                arrays = root.findall(f"string-array[@name='droidless_{table}_defaults']")
                if len(arrays) != 1:
                    continue
                nodes = [item for item in arrays[0].findall('item')
                         if (item.text or '').partition('=')[0].strip() == key]
                if len(nodes) != 1 or len(nodes[0]):
                    continue
                pattern = rf'<item>\s*{re.escape(key)}=([01])\s*</item>'
                matches = list(re.finditer(pattern, masked))
                if len(matches) != 1 or (nodes[0].text or '').strip() != key + '=' + matches[0][1]:
                    continue
                states[identifier] = matches[0][1] == '1'
                if desired is not None and identifier in desired:
                    edits.append((*matches[0].span(1), str(int(desired[identifier]))))
    if desired is None:
        return states
    if desired.keys() - states.keys():
        raise ValidationError('Missing, ambiguous or invalid product gate')
    for start, end, value in sorted(edits, reverse=True):
        text = text[:start] + value + text[end:]
    return text


if len({feature["id"] for feature in CATALOG}) != len(CATALOG):
    raise RuntimeError("duplicate form feature id")


class Customizer:
    def __init__(self, paths, root):
        self.paths = {name: Path(path) for name, path in paths.items()}
        self.root = Path(root)
        self._lock = threading.RLock()
        self._by_id = {feature["id"]: feature for feature in CATALOG}

    # ---- source readers -------------------------------------------------
    def _read(self, name):
        path = self.paths.get(name)
        if path is None or not path.exists():
            return ""
        return path.read_text(encoding="utf-8", errors="replace")

    def preload_summary(self):
        """Count source class entries, independently of device log availability."""
        def entries(name):
            lines = (line.strip() for line in self._read(name).splitlines())
            return [line for line in lines if line and not line.startswith('#')]

        try:
            prefixes = tuple(dict.fromkeys(entries('preload_policy')))
            classes = entries('preload_classes')
        except OSError:
            return {'available': False}
        if not prefixes or not classes:
            return {'available': False}
        # Overlapping prefixes contribute only once to the overall total.
        return {
            'available': True,
            'source_total': len(classes),
            'source_matches': sum(name.startswith(prefixes) for name in classes),
            'entries': [{'prefix': prefix,
                         'matches': sum(name.startswith(prefix) for name in classes)}
                        for prefix in prefixes],
        }

    def _optional_config_text(self):
        path = self.paths.get("config")
        if path is None or not path.exists():
            return ""
        return path.read_text(encoding="utf-8", errors="replace")

    @staticmethod
    def _strip_block(text, begin, end):
        pattern = re.compile(r"\n" + re.escape(begin) + r".*?" + re.escape(end) + r"\n", re.S)
        return pattern.sub("", text)

    @staticmethod
    def _denied_packages(text):
        denied = set()
        for raw in text.splitlines():
            item = raw.strip()
            if item and not item.startswith("#"):
                denied.add(item)
        return denied

    @staticmethod
    def _prop_values(text):
        values = {}
        pattern = re.compile(r"(?m)^\s*([A-Za-z0-9_.-]+)=([^\s\\#]+)")
        for match in pattern.finditer(text):
            raw = match.group(2).strip().lower()
            if raw in ("true", "false"):
                values[match.group(1)] = raw == "true"
            elif raw in ("1", "0"):
                values[match.group(1)] = raw == "1"
        return values

    @staticmethod
    def _xml_values(texts):
        values = {}
        pattern = re.compile(r"<(bool|integer)\s+name=\"([^\"]+)\">\s*([^<]+?)\s*</\1>")
        for text in texts:
            for match in pattern.finditer(text or ""):
                kind, key, raw = match.groups()
                if kind == "bool":
                    values[key] = raw.strip().lower() == "true"
                else:
                    try:
                        values[key] = int(raw.strip())
                    except ValueError:
                        pass
        return values

    def _current_xml_values(self):
        return self._xml_values((self._optional_config_text(), self._read("perf")))

    def _base_xml_values(self):
        perf = self._strip_block(self._read("perf"), BEGIN_XML, END_XML)
        return self._xml_values((self._optional_config_text(), perf))

    # ---- catalog --------------------------------------------------------
    def _keep_for(self, feature, denied, props, xml_values):
        if feature["safety"] == "Boot-critical":
            return True
        if feature["_packages"]:
            return not any(package in denied for package in feature["_packages"])
        if feature["_prop"]:
            key = feature["_prop"]
            if key in props:
                return bool(props[key])
            return bool(feature["_default_keep"])
        if feature["_xml"]:
            for key, kind, on, off, _invert in feature["_xml"]:
                value = xml_values.get(key)
                if value is None:
                    value = on if feature["_default_keep"] else off
                if kind == "bool":
                    if bool(value) != bool(on):
                        return False
                elif value != on:
                    return False
            return True
        return bool(feature["_default_keep"])

    def _provider_defaults(self, gates):
        try:
            root = ET.fromstring(self._read("defaults"))
        except ET.ParseError:
            root = None

        def value(tag, name):
            if root is None or root.tag != "resources":
                return None
            nodes = root.findall(f"{tag}[@name='{name}']")
            if len(nodes) == 1 and not len(nodes[0]):
                return (nodes[0].text or "").strip()
            return None

        globals_ = {}
        if root is not None and root.tag == "resources":
            arrays = root.findall("string-array[@name='droidless_global_defaults']")
            if len(arrays) == 1:
                for item in arrays[0].findall("item"):
                    name, sep, setting = (item.text or "").strip().partition("=")
                    if sep:
                        globals_[name] = setting if name not in globals_ else None
        telemetry_off = gates.get("cf-api-telemetry-services") is False
        return {
            "cf-cellular-on-demand": value("bool", "def_mobile_data_always_on") == "false",
            "cf-diskstats-idle-job": telemetry_off and globals_.get("enable_diskstats_logging") == "0",
            "cf-camera-stats-job": telemetry_off,
            "cf-default-ui": (value("fraction", "def_window_animation_scale") == "50%" and
                              value("fraction", "def_window_transition_scale") == "50%" and
                              globals_.get("animator_duration_scale") == "0.5" and
                              globals_.get("disable_window_blurs") == "1"),
            "cf-default-location": (value("integer", "def_location_mode") == "0" and
                                    value("bool", "def_networks_available_notification_on") == "false"),
            "idle-settings-hardening": (value("integer", "def_wifi_scan_always_available") == "0" and
                                        globals_.get("ble_scan_always_enabled") == "0" and
                                        bool(globals_.get("device_idle_constants"))),
        }

    def _legacy_defaults(self):
        # Only older products without a provider overlay use the oneshot.
        commands = [line.partition("#")[0].split() for line in self._read("settings").splitlines()]
        globals_ = {cmd[3]: cmd[4] for cmd in commands
                    if len(cmd) == 5 and cmd[:3] == ["settings", "put", "global"]}
        scales = ("window_animation_scale", "transition_animation_scale", "animator_duration_scale")
        return {
            "cf-cellular-on-demand": globals_.get("mobile_data_always_on") == "0",
            "cf-diskstats-idle-job": (globals_.get("enable_diskstats_logging") == "0" and
                                      any(cmd[:7] == "cmd jobscheduler cancel -u 0 android 1145656139".split()
                                          for cmd in commands)),
            "cf-camera-stats-job": any(
                cmd[:7] == "cmd jobscheduler cancel -u 0 android 13254266".split()
                for cmd in commands),
            "cf-default-ui": (globals_.get("disable_window_blurs") == "1" and
                              all(globals_.get(k) == "0.5" for k in scales)),
            "cf-default-location": (globals_.get("wifi_networks_available_notification_on") == "0" and
                                    "cmd location set-location-enabled false --user 0".split() in commands),
        }

    def _phone_defaults(self, gates):
        defaults = (self._provider_defaults(gates) if "defaults" in self.paths
                    else self._legacy_defaults())
        sync = self._xml_values([self._read("sync")])
        # Only report an unambiguous literal setting in this product file.
        # Do not guess the result of Make expansion or conflicting assignments.
        filters = re.findall(
            r"^[ \t]*PRODUCT_SYSTEM_SERVER_COMPILER_FILTER[ \t]*([:+?]?=)[ \t]*([^#\r\n]*)",
            self._read("product"), re.MULTILINE,
        )
        return {
            "cf-system-server-speed": (len(filters) == 1 and filters[0][0] in ("=", ":=")
                                       and filters[0][1].strip() == "speed"),
            "cf-system-server-preopt": _valid_speed_odex(self.paths.get("services_odex")),
            **defaults,
            "cf-default-sync": sync.get("config_syncstorageengine_masterSyncAutomatically") is False,
        }

    def features(self):
        with self._lock:
            denied = self._denied_packages(self._read("denylist"))
            props = self._prop_values(self._read("props"))
            xml_values = self._current_xml_values()
            gate_text = self._read("gates")
            gates = _gate_values(gate_text)
            timeout = _timeout_literal(gate_text)
            product = self._read('product')
            for identifier, pattern in PRODUCT_TOGGLES.items():
                match = _unique_literal(product, pattern)
                if match:
                    gates[identifier] = match[1] == 'true'
            defaults = self._phone_defaults(gates)
            gates.update(_gate_values(self._read("defaults"), privacy=True))
            apex_state = {}
            for key in APEXES:
                try:
                    apex_state.update(_payload(self._read(key), key))
                except (OSError, ValidationError):
                    continue  # unavailable, not an instruction to trim
            result = []
            for feature in CATALOG:
                identifier = feature["id"]
                unavailable = identifier in APEX_IDS and identifier not in apex_state
                if identifier in GATE_IDS or identifier in PRIVACY or identifier in PRODUCT_TOGGLES:
                    unavailable = identifier not in gates
                    keep = gates.get(identifier, False)
                elif identifier in APEX_IDS:
                    keep = apex_state.get(identifier, False)
                elif identifier in defaults:
                    keep = defaults[identifier]
                else:
                    keep = self._keep_for(feature, denied, props, xml_values)
                checked = (not keep) if feature["_invert_api"] else keep
                result.append({
                    "id": identifier,
                    "name": feature["name"],
                    "description": feature["description"],
                    "category": feature["category"],
                    "safety": feature["safety"],
                    "packages": list(feature["_packages"]),
                    "checked": checked,
                    "retain": keep,
                    "fixed": feature["_fixed"] or unavailable,
                    "unavailable": unavailable,
                    **({'timeout_ms': int(timeout[1]) if timeout else None}
                       if identifier == 'cf-auto-reboot' and timeout else {}),
                })
            return result

    # ---- validation and generation -------------------------------------
    def _normalize(self, selections, current_features):
        if not isinstance(selections, list):
            raise ValidationError("selection payload must be a JSON array")
        current = {item["id"]: item for item in current_features}
        keep_requested = any(isinstance(item, dict) and "keep" in item for item in selections)
        seen = set()
        normalized = []
        for item in selections:
            if not isinstance(item, dict):
                raise ValidationError("each selection must be an object")
            identifier = item.get("id")
            if not isinstance(identifier, str) or identifier not in current:
                raise ValidationError(f"unknown feature id: {identifier!r}")
            if identifier in seen:
                raise ValidationError(f"duplicate feature id: {identifier}")
            seen.add(identifier)
            feature = self._by_id[identifier]
            checked = item.get("checked", current[identifier]["checked"])
            if "checked" in item and not isinstance(checked, bool):
                raise ValidationError(f"checked must be boolean for {identifier}")
            keep = item.get("keep")
            if "keep" in item and not isinstance(keep, bool):
                raise ValidationError(f"keep must be boolean for {identifier}")
            if keep_requested and keep is None:
                keep = bool(current[identifier].get("retain", not checked))
            control = bool(keep) if keep is not None else bool(checked)
            if current[identifier]["fixed"] and control != current[identifier]["retain"]:
                raise ValidationError(f"read-only firmware setting: {identifier}")
            if (feature["safety"] == "Boot-critical"
                    and not current[identifier].get("unavailable") and not control):
                raise ValidationError(f"boot-critical feature cannot be removed: {identifier}")
            entry = {"id": identifier, "checked": bool(checked)}
            if keep is not None:
                entry["keep"] = bool(keep)
            if 'timeout_ms' in item:
                if (identifier != 'cf-auto-reboot' or current[identifier].get('timeout_ms') is None
                        or not _valid_timeout(item['timeout_ms'])):
                    raise ValidationError('Auto-reboot timeout must be 0 or 60000–604800000 ms')
                entry['timeout_ms'] = item['timeout_ms']
            normalized.append(entry)
        for identifier, item in current.items():
            if identifier in seen:
                continue
            entry = {"id": identifier, "checked": bool(item["checked"])}
            if keep_requested:
                entry["keep"] = bool(item.get("retain", not item["checked"]))
            normalized.append(entry)
        return normalized, keep_requested

    def _render_denylist(self, items, keep_mode, base):
        if keep_mode:
            controlled = {
                package
                for feature in CATALOG if feature["safety"] != "Boot-critical"
                for package in feature["_packages"]
            }
            kept_lines = [line for line in base.splitlines(keepends=True)
                          if line.strip() not in controlled]
            filtered = "".join(kept_lines)
            desired = []
            for item in items:
                if not item.get("keep", True):
                    feature = self._by_id[item["id"]]
                    if feature["safety"] != "Boot-critical":
                        desired.extend(feature["_packages"])
            desired = sorted(dict.fromkeys(desired))
            if not desired:
                return filtered
            block = "\n".join([BEGIN_DENYLIST, *desired, END_DENYLIST]) + "\n"
            return filtered + "\n" + block

        denied_base = self._denied_packages(base)
        desired = []
        for item in items:
            feature = self._by_id[item["id"]]
            if not feature["_packages"] or feature["safety"] == "Boot-critical":
                continue
            initial_checked = not any(p in denied_base for p in feature["_packages"])
            if item["checked"] != initial_checked and item["checked"]:
                desired.extend(feature["_packages"])
        desired = sorted(dict.fromkeys(desired))
        if not desired:
            return base
        block = "\n".join([BEGIN_DENYLIST, *desired, END_DENYLIST]) + "\n"
        return base + "\n" + block

    def _render_xml(self, items, base):
        values = self._base_xml_values()
        entries = {}
        for item in items:
            feature = self._by_id[item["id"]]
            for key, kind, on, off, invert in feature["_xml"]:
                if "keep" in item:
                    desired = (bool(item["keep"]) if kind == "bool"
                               else (on if item["keep"] else off))
                else:
                    control = bool(item["checked"])
                    if kind == "integer":
                        desired = on if control else off
                    else:
                        desired = (not control) if invert else control
                old_value = values.get(
                    key, on if feature["_default_keep"] else off
                )
                if desired != old_value:
                    entries[key] = (kind, desired)
        if not entries:
            return base
        lines = []
        for key, (kind, value) in entries.items():
            text = str(value).lower() if kind == "bool" else str(int(value))
            lines.append(f"    <{kind} name=\"{key}\">{text}</{kind}>")
        block = BEGIN_XML + "\n" + "\n".join(lines) + "\n" + END_XML + "\n"
        close = base.rfind("</resources>")
        if close < 0:
            raise ValidationError("config-perf.xml has no closing </resources>")
        return base[:close] + "\n" + block + base[close:]

    def _render_props(self, items, base):
        values = self._prop_values(base)
        groups = {}
        for item in items:
            feature = self._by_id[item["id"]]
            key = feature["_prop"]
            if not key:
                continue
            desired = bool(item["keep"]) if "keep" in item else bool(item["checked"])
            old_value = values.get(key, bool(feature["_default_keep"]))
            if desired != old_value:
                groups.setdefault(feature["_prop_group"], []).append(
                    (key, feature["_prop_on"] if desired else feature["_prop_off"]))
        if not groups:
            return base
        lines = [BEGIN_PROPS]
        for group, entries in groups.items():
            lines.append(f"{group} += \\")
            for index, (key, value) in enumerate(entries):
                suffix = " \\" if index < len(entries) - 1 else ""
                text = ("true" if value else "false") if isinstance(value, bool) else str(value)
                lines.append(f"    {key}={text}{suffix}")
        lines.append(END_PROPS)
        block = "\n".join(lines) + "\n"
        return base + "\n" + block

    def _process(self, selections, write):
        with self._lock:
            current = self.features()
            normalized, keep_mode = self._normalize(selections, current)

            actual = {
                "denylist": self._read("denylist"),
                "perf": self._read("perf"),
                "props": self._read("props"),
            }
            base = {
                "denylist": self._strip_block(actual["denylist"], BEGIN_DENYLIST, END_DENYLIST),
                "perf": self._strip_block(actual["perf"], BEGIN_XML, END_XML),
                "props": self._strip_block(actual["props"], BEGIN_PROPS, END_PROPS),
            }
            generated = {
                "denylist": self._render_denylist(normalized, keep_mode, base["denylist"]),
                "perf": self._render_xml(normalized, base["perf"]),
                "props": self._render_props(normalized, base["props"]),
            }
            names = {
                "denylist": "droidless_denylist.txt",
                "perf": "config-perf.xml",
                "props": "props.mk",
            }
            desired = {entry["id"]: entry.get("keep", entry["checked"]) for entry in normalized}
            gate_changes = {f['id']: desired[f['id']] for f in current
                            if f['id'] in GATE_IDS and f['retain'] != desired[f['id']]}
            if gate_changes:
                actual['gates'] = self._read('gates')
                generated['gates'] = _gate_values(actual['gates'], gate_changes)
                names['gates'] = GATE_PATH
            timeout_ms = next((f['timeout_ms'] for f in normalized if 'timeout_ms' in f), None)
            if timeout_ms is not None:
                actual.setdefault('gates', self._read('gates'))
                gate_text = generated.get('gates', actual['gates'])
                match = _timeout_literal(gate_text)
                if not match:
                    raise ValidationError('Missing or ambiguous auto-reboot timeout')
                generated['gates'] = _set_literal(gate_text, match, str(timeout_ms))
                names['gates'] = GATE_PATH
            for f in current:
                identifier = f['id']
                if identifier not in PRODUCT_TOGGLES or f['retain'] == desired[identifier]:
                    continue
                actual.setdefault('product', self._read('product'))
                product = generated.get('product', actual['product'])
                match = _unique_literal(product, PRODUCT_TOGGLES[identifier])
                if not match:
                    raise ValidationError(f'Missing or ambiguous product option: {identifier}')
                generated['product'] = _set_literal(product, match, str(desired[identifier]).lower())
                names['product'] = PRODUCT_PATH
            privacy_changes = {f['id']: desired[f['id']] for f in current
                               if f['id'] in PRIVACY and f['retain'] != desired[f['id']]}
            if privacy_changes:
                actual['defaults'] = self._read('defaults')
                generated['defaults'] = _gate_values(actual['defaults'], privacy_changes, privacy=True)
                names['defaults'] = DEFAULTS_PATH
            for key, (module, _, mapping, _) in APEXES.items():
                if not any(f["id"] in mapping and f["retain"] != desired[f["id"]] for f in current):
                    continue
                actual[key] = self._read(key)
                generated[key] = _payload(actual[key], key, desired)
                base_dir = "apps" if key == "nfc" else "modules"
                names[key] = f"packages/{base_dir}/{module}/apex/Android.bp"
            configs = {}
            changed_files = []
            for key, filename in names.items():
                before, after = actual[key], generated[key]
                diff_text = "".join(difflib.unified_diff(
                    before.splitlines(keepends=True),
                    after.splitlines(keepends=True),
                    fromfile="a/" + filename,
                    tofile="b/" + filename,
                ))
                changed = before != after
                if changed:
                    changed_files.append(filename)
                configs[filename] = {
                    "changed": changed,
                    "before": before,
                    "after": after,
                    "diff": diff_text,
                }
            kept = sum(1 for item in normalized
                       if item.get("keep", bool(item["checked"])))
            result = {
                "changed": bool(changed_files),
                "changed_files": changed_files,
                "configs": configs,
                "diff": {"configs": configs},
                "summary": {
                    "total": len(normalized),
                    "keep": kept,
                    "remove": len(normalized) - kept,
                    "changed_files": changed_files,
                },
            }
            if write:
                written = []
                backups = {}
                try:
                    for key, filename in names.items():
                        if generated[key] != actual[key]:
                            path = self.paths[key]
                            backups[path] = actual[key]
                            self._atomic_write(path, generated[key])
                            written.append(filename)
                    self._atomic_write(
                        self.paths["selections"],
                        json.dumps(normalized, indent=2, ensure_ascii=False) + "\n",
                    )
                except Exception:
                    for path, old in backups.items():
                        try:
                            self._atomic_write(path, old)
                        except Exception:
                            pass
                    raise
                result["written"] = written
            return result

    def preview(self, selections):
        return self._process(selections, write=False)

    def apply(self, selections):
        return self._process(selections, write=True)

    def export_config(self):
        with self._lock:
            configs = {
                "droidless_denylist.txt": self._read("denylist"),
                "config-perf.xml": self._read("perf"),
                "props.mk": self._read("props"),
            }
            if "gates" in self.paths:
                configs[GATE_PATH] = self._read("gates")
            if "defaults" in self.paths:
                configs[DEFAULTS_PATH] = self._read("defaults")
            if "product" in self.paths:
                configs[PRODUCT_PATH] = self._read("product")
            selections = []
            path = self.paths.get("selections")
            if path and path.exists():
                try:
                    selections = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    selections = []
            return {"configs": configs, "features": self.features(), "selections": selections}

    @staticmethod
    def _atomic_write(path, text):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        mode = None
        try:
            mode = path.stat().st_mode & 0o7777
        except OSError:
            pass
        fd, tmp_name = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            if mode is not None:
                os.chmod(tmp_name, mode)
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


class CustomizerHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_handler(app, root):
    root_path = Path(root)
    fallback_index = Path(__file__).resolve().with_name("index.html")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send_bytes(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, payload, status=200):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, body, "application/json; charset=utf-8")

        def _index(self):
            candidate = root_path / "index.html"
            path = candidate if candidate.is_file() else fallback_index
            if not path.is_file():
                self._send_json({"error": "index.html not found"}, 404)
                return
            self._send_bytes(200, path.read_bytes(), "text/html; charset=utf-8")

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            path = urlparse(self.path).path
            try:
                if path in ("/", "/index.html"):
                    self._index()
                elif path == "/api/preload":
                    self._send_json(app.preload_summary())
                elif path == "/api/features":
                    self._send_json(app.features())
                elif path == "/api/export":
                    self._send_json(app.export_config())
                elif path == "/api/health":
                    self._send_json({"ok": True, "features": len(CATALOG)})
                else:
                    self._send_json({"error": "not found"}, 404)
            except Exception as exc:
                self._send_json({"error": str(exc)}, 500)

        def do_POST(self):
            path = urlparse(self.path).path
            if path != "/api/apply":
                self._send_json({"error": "not found"}, 404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json({"error": "invalid Content-Length"}, 400)
                return
            if length < 0 or length > 4 * 1024 * 1024:
                self._send_json({"error": "payload too large"}, 413)
                return
            try:
                selections = json.loads(self.rfile.read(length).decode("utf-8"))
                result = app.apply(selections)
            except (ValidationError, ValueError, json.JSONDecodeError) as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
                return
            except Exception as exc:
                self._send_json({"ok": False, "error": str(exc)}, 500)
                return
            result["ok"] = True
            self._send_json(result)

    return Handler


def main():
    root = Path(__file__).resolve().parent
    source = Path("/var/lib/vz/droidless/src/aosp")
    paths = {
        "denylist": source / "device/droidless/droidless_denylist.txt",
        "gates": source / GATE_PATH,
        "preload_policy": source / "device/droidless/etc/droidless-preload-denylist.txt",
        "preload_classes": source / "frameworks/base/config/preloaded-classes",
        "defaults": source / DEFAULTS_PATH,
        "product": source / PRODUCT_PATH,
        "services_odex": (root.parent / "out/aosp/target/product/vsoc_x86_64"
                          / "system/framework/oat/x86_64/services.odex"),
        "sync": source / "device/droidless/overlay_cf/frameworks/base/core/res/res/values/droidless_sync.xml",
        "perf": source / "vendor/droidless/overlay/common/frameworks/base/core/res/res/values/config-perf.xml",
        "config": source / "vendor/droidless/overlay/common/frameworks/base/core/res/res/values/config.xml",
        "props": source / "vendor/droidless/config/props.mk",
        "ads": source / "packages/modules/AdServices/apex/Android.bp",
        "odp": source / "packages/modules/OnDevicePersonalization/apex/Android.bp",
        "health": source / "packages/modules/HealthFitness/apex/Android.bp",
        "nfc": source / "packages/apps/Nfc/apex/Android.bp",
        "selections": root / "selections.json",
        "snapshot": root / "export.json",
    }
    app = Customizer(paths, root)
    server = CustomizerHTTPServer(("0.0.0.0", 8090), make_handler(app, root))
    print("Droidless customizer listening on 0.0.0.0:8090", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
