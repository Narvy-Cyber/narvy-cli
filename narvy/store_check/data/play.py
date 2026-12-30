"""Google Play requirements. The source of each is the URL next to it."""
from __future__ import annotations

import datetime as _dt

RETRIEVED = "2026-10-04"

TARGET_SDK_URL = "https://developer.android.com/google/play/requirements/target-sdk"
TARGET_SDK_TIMELINE = [
    # (effective date, minimum targetSdk by form factor, extension date)
    (_dt.date(2025, 8, 31), {"phone": 35, "wear": 34, "automotive": 34, "tv": 34}, _dt.date(2025, 11, 1)),
    (_dt.date(2026, 8, 31), {"phone": 36, "wear": 35, "automotive": 35, "tv": 34}, _dt.date(2026, 11, 1)),
]

PAGE_SIZE_URL = "https://developer.android.com/guide/practices/page-sizes"
PAGE_SIZE_ENFORCED = _dt.date(2027, 2, 1)
PAGE_SIZE_TARGET_SDK = 35
PAGE_SIZE_ABIS = ("arm64-v8a", "x86_64")
PAGE_SIZE_ALIGN = 1 << 14

EXPORTED_URL = "https://developer.android.com/about/versions/12/behavior-changes-12#exported"

FGS_URL = "https://developer.android.com/about/versions/14/changes/fgs-types-required"
FGS_TYPES_URL = "https://developer.android.com/develop/background-work/services/fgs/service-types"
FGS_PLAY_URL = "https://support.google.com/googleplay/android-developer/answer/13392821"
FGS_FLAGS = {
    0x01: "dataSync",
    0x02: "mediaPlayback",
    0x04: "phoneCall",
    0x08: "location",
    0x10: "connectedDevice",
    0x20: "mediaProjection",
    0x40: "camera",
    0x80: "microphone",
    0x100: "health",
    0x200: "remoteMessaging",
    0x400: "systemExempted",
    0x800: "shortService",
    0x1000: "fileManagement",
    0x2000: "mediaProcessing",
    0x40000000: "specialUse",
}
FGS_PERMISSION = {
    "camera": "android.permission.FOREGROUND_SERVICE_CAMERA",
    "connectedDevice": "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE",
    "dataSync": "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
    "health": "android.permission.FOREGROUND_SERVICE_HEALTH",
    "location": "android.permission.FOREGROUND_SERVICE_LOCATION",
    "mediaPlayback": "android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK",
    "mediaProcessing": "android.permission.FOREGROUND_SERVICE_MEDIA_PROCESSING",
    "mediaProjection": "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "microphone": "android.permission.FOREGROUND_SERVICE_MICROPHONE",
    "phoneCall": "android.permission.FOREGROUND_SERVICE_PHONE_CALL",
    "remoteMessaging": "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING",
    "specialUse": "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
    "systemExempted": "android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED",
}

PERMISSIONS_POLICY_URL = "https://support.google.com/googleplay/android-developer/answer/16558241"
DECLARATION_FORM_URL = "https://support.google.com/googleplay/android-developer/answer/9214102"
_SMS_CALLLOG_URL = "https://support.google.com/googleplay/android-developer/answer/10208820"
_BG_LOC_URL = "https://support.google.com/googleplay/android-developer/answer/9799150"
_ALL_FILES_URL = "https://support.google.com/googleplay/android-developer/answer/10467955"
_QAP_URL = "https://support.google.com/googleplay/android-developer/answer/10158779"
_RIP_URL = "https://support.google.com/googleplay/android-developer/answer/12085295"
_FSI_URL = "https://support.google.com/googleplay/android-developer/answer/13392821"
_A11Y_URL = "https://support.google.com/googleplay/android-developer/answer/10964491"

DECLARED_PERMISSIONS = {
    # permission: (group label, policy URL, extra condition)
    "android.permission.READ_SMS": ("SMS", _SMS_CALLLOG_URL, None),
    "android.permission.SEND_SMS": ("SMS", _SMS_CALLLOG_URL, None),
    "android.permission.WRITE_SMS": ("SMS", _SMS_CALLLOG_URL, None),
    "android.permission.RECEIVE_SMS": ("SMS", _SMS_CALLLOG_URL, None),
    "android.permission.RECEIVE_WAP_PUSH": ("SMS", _SMS_CALLLOG_URL, None),
    "android.permission.RECEIVE_MMS": ("SMS", _SMS_CALLLOG_URL, None),
    "android.permission.READ_CALL_LOG": ("Call Log", _SMS_CALLLOG_URL, None),
    "android.permission.WRITE_CALL_LOG": ("Call Log", _SMS_CALLLOG_URL, None),
    "android.permission.PROCESS_OUTGOING_CALLS": ("Call Log", _SMS_CALLLOG_URL, None),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("Background location", _BG_LOC_URL, None),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("All files access", _ALL_FILES_URL, None),
    "android.permission.QUERY_ALL_PACKAGES": ("Package visibility", _QAP_URL, None),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("Request install packages", _RIP_URL, None),
    "android.permission.USE_FULL_SCREEN_INTENT": ("Full-screen intent", _FSI_URL, "target34"),
    "android.permission.USE_EXACT_ALARM": ("Exact alarm", PERMISSIONS_POLICY_URL, None),
    "android.permission.READ_MEDIA_IMAGES": ("Photo and video", PERMISSIONS_POLICY_URL, None),
    "android.permission.READ_MEDIA_VIDEO": ("Photo and video", PERMISSIONS_POLICY_URL, None),
}
HEALTH_PERMISSION_PREFIX = "android.permission.health."
HEALTH_URL = PERMISSIONS_POLICY_URL
ACCESSIBILITY_BIND = "android.permission.BIND_ACCESSIBILITY_SERVICE"
ACCESSIBILITY_URL = _A11Y_URL
VPN_BIND = "android.permission.BIND_VPN_SERVICE"
VPN_ACTION = "android.net.VpnService"
VPN_URL = "https://support.google.com/googleplay/android-developer/answer/12564964"

DEBUGGABLE_URL = "https://developer.android.com/studio/publish/preparing#publishing-configure"

# On by default up to targetSdk 27; ignored when a network security config exists.
CLEARTEXT_URL = "https://developer.android.com/privacy-and-security/security-config#CleartextTrafficPermitted"
CLEARTEXT_MANIFEST_URL = "https://developer.android.com/guide/topics/manifest/application-element#usesCleartextTraffic"


POLICY_2027_DATE = _dt.date(2027, 1, 27)
POLICY_DEADLINES_URL = "https://developer.android.com/distribute/play-policies"

CONTACTS_POLICY_URL = "https://support.google.com/googleplay/android-developer/answer/16935362"
CONTACTS_PREVIEW_URL = "https://support.google.com/googleplay/android-developer/answer/16909972"
CONTACT_PICKER_URL = "https://developer.android.com/about/versions/17/features/contact-picker"
CONTACTS_PERMISSION = "android.permission.READ_CONTACTS"
CONTACTS_TARGET_SDK = 37

LOCATION_POLICY_URL = "https://support.google.com/googleplay/android-developer/answer/17033915"
LOCATION_BUTTON_URL = "https://developer.android.com/guide/topics/permissions/private-alternatives/location-button"
FINE_LOCATION_PERMISSION = "android.permission.ACCESS_FINE_LOCATION"
LOCATION_BUTTON_TARGET_SDK = 37
ONLY_FOR_LOCATION_BUTTON_FLAG = 0x20000

FGS_GEOFENCING_URL = "https://support.google.com/googleplay/android-developer/answer/16965181"
GEOFENCE_API_URL = "https://developer.android.com/develop/sensors-and-location/location/geofencing"

CALL_LOG_VERIFICATION_URL = "https://support.google.com/googleplay/android-developer/answer/17225965"
CALL_LOG_PERMISSION = "android.permission.READ_CALL_LOG"


def target_requirement(as_of: _dt.date, form_factor: str):
    """(min_target, effective_date, extension_date), or None."""
    current = None
    for eff, mins, ext in TARGET_SDK_TIMELINE:
        if as_of >= eff:
            current = (mins[form_factor], eff, ext)
    return current
