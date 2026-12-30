"""Apple App Store requirements. The source of each is the URL next to it."""
from __future__ import annotations

import datetime as _dt

RETRIEVED = "2026-10-04"

SDK_REQ_URL = "https://developer.apple.com/news/upcoming-requirements/"
SDK_TIMELINE = [
    # (effective date, minimum SDK, minimum Xcode)
    (_dt.date(2024, 4, 29), 17, 15),
    (_dt.date(2025, 4, 24), 18, 16),
    (_dt.date(2026, 4, 28), 26, 26),
]


MIN_OS_URL = SDK_REQ_URL
MIN_OS_TIMELINE = [
    (_dt.date(2026, 9, 9), 13),
]


def min_os_requirement(as_of: _dt.date):
    cur = None
    for eff, v in MIN_OS_TIMELINE:
        if as_of >= eff:
            cur = (v, eff)
    return cur


def sdk_requirement(as_of: _dt.date):
    cur = None
    for eff, sdk, xcode in SDK_TIMELINE:
        if as_of >= eff:
            cur = (sdk, xcode, eff)
    return cur


# Categories and reason codes: https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitype
REQUIRED_REASON_URL = "https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api"
API_TYPE_URL = ("https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/"
                "nsprivacyaccessedapitypes/nsprivacyaccessedapitype")
PRIVACY_MANIFEST_URL = "https://developer.apple.com/documentation/bundleresources/privacy-manifest-files"
REQUIRED_REASON_ENFORCED = _dt.date(2024, 5, 1)

CAT_FILE_TIMESTAMP = "NSPrivacyAccessedAPICategoryFileTimestamp"
CAT_BOOT_TIME = "NSPrivacyAccessedAPICategorySystemBootTime"
CAT_DISK_SPACE = "NSPrivacyAccessedAPICategoryDiskSpace"
CAT_ACTIVE_KEYBOARDS = "NSPrivacyAccessedAPICategoryActiveKeyboards"
CAT_USER_DEFAULTS = "NSPrivacyAccessedAPICategoryUserDefaults"

REASONS = {
    CAT_FILE_TIMESTAMP: {"DDA9.1", "C617.1", "3B52.1", "0A2A.1"},
    CAT_BOOT_TIME: {"35F9.1", "8FFB.1", "3D61.1"},
    CAT_DISK_SPACE: {"85F4.1", "E174.1", "7D9E.1", "B728.1"},
    CAT_ACTIVE_KEYBOARDS: {"3EC4.1", "54BD.1"},
    CAT_USER_DEFAULTS: {"CA92.1", "1C8F.1", "C56D.1", "AC6B.1"},
}

# getattrlist and its variants are listed under two categories.
SYMBOLS = {
    "_NSFileCreationDate": (CAT_FILE_TIMESTAMP,),
    "_NSFileModificationDate": (CAT_FILE_TIMESTAMP,),
    "_NSURLContentModificationDateKey": (CAT_FILE_TIMESTAMP,),
    "_NSURLCreationDateKey": (CAT_FILE_TIMESTAMP,),
    "_getattrlistbulk": (CAT_FILE_TIMESTAMP,),
    "_stat": (CAT_FILE_TIMESTAMP,),
    "_fstat": (CAT_FILE_TIMESTAMP,),
    "_fstatat": (CAT_FILE_TIMESTAMP,),
    "_lstat": (CAT_FILE_TIMESTAMP,),
    "_getattrlist": (CAT_FILE_TIMESTAMP, CAT_DISK_SPACE),
    "_fgetattrlist": (CAT_FILE_TIMESTAMP, CAT_DISK_SPACE),
    "_getattrlistat": (CAT_FILE_TIMESTAMP, CAT_DISK_SPACE),
    "_mach_absolute_time": (CAT_BOOT_TIME,),
    "_NSURLVolumeAvailableCapacityKey": (CAT_DISK_SPACE,),
    "_NSURLVolumeAvailableCapacityForImportantUsageKey": (CAT_DISK_SPACE,),
    "_NSURLVolumeAvailableCapacityForOpportunisticUsageKey": (CAT_DISK_SPACE,),
    "_NSURLVolumeTotalCapacityKey": (CAT_DISK_SPACE,),
    "_NSFileSystemFreeSize": (CAT_DISK_SPACE,),
    "_NSFileSystemSize": (CAT_DISK_SPACE,),
    "_statfs": (CAT_DISK_SPACE,),
    "_statvfs": (CAT_DISK_SPACE,),
    "_fstatfs": (CAT_DISK_SPACE,),
    "_fstatvfs": (CAT_DISK_SPACE,),
    "_OBJC_CLASS_$_NSUserDefaults": (CAT_USER_DEFAULTS,),
}

# Any class can have a method of that name, so never a "fail" alone.
SELECTORS = {
    "systemUptime": (CAT_BOOT_TIME, "ProcessInfo.systemUptime"),
    "activeInputModes": (CAT_ACTIVE_KEYBOARDS, "UITextInputMode.activeInputModes"),
    "fileModificationDate": (CAT_FILE_TIMESTAMP, "UIDocument.fileModificationDate"),
}

SDK_LIST_URL = "https://developer.apple.com/support/third-party-SDK-requirements/"
LISTED_SDKS = (
    "Abseil", "AFNetworking", "Alamofire", "AppAuth", "BoringSSL", "openssl_grpc", "Capacitor",
    "Charts", "connectivity_plus", "Cordova", "device_info_plus", "DKImagePickerController",
    "DKPhotoGallery", "FBAEMKit", "FBLPromises", "FBSDKCoreKit", "FBSDKCoreKit_Basics",
    "FBSDKLoginKit", "FBSDKShareKit", "file_picker", "FirebaseABTesting", "FirebaseAuth",
    "FirebaseCore", "FirebaseCoreDiagnostics", "FirebaseCoreExtension", "FirebaseCoreInternal",
    "FirebaseCrashlytics", "FirebaseDynamicLinks", "FirebaseFirestore", "FirebaseInstallations",
    "FirebaseMessaging", "FirebaseRemoteConfig", "Flutter", "flutter_inappwebview",
    "flutter_local_notifications", "fluttertoast", "FMDB", "geolocator_apple",
    "GoogleDataTransport", "GoogleSignIn", "GoogleToolboxForMac", "GoogleUtilities", "grpcpp",
    "GTMAppAuth", "GTMSessionFetcher", "hermes", "image_picker_ios", "IQKeyboardManager",
    "IQKeyboardManagerSwift", "Kingfisher", "leveldb", "Lottie", "MBProgressHUD", "nanopb",
    "OneSignal", "OneSignalCore", "OneSignalExtension", "OneSignalOutcomes", "OpenSSL",
    "OrderedSet", "package_info", "package_info_plus", "path_provider", "path_provider_ios",
    "Promises", "Protobuf", "Reachability", "RealmSwift", "RxCocoa", "RxRelay", "RxSwift",
    "SDWebImage", "share_plus", "shared_preferences_ios", "SnapKit", "sqflite", "Starscream",
    "SVProgressHUD", "SwiftyGif", "SwiftyJSON", "Toast", "UnityFramework", "url_launcher",
    "url_launcher_ios", "video_player_avfoundation", "wakelock", "webview_flutter_wkwebview",
)

# Ignored on iOS 10+ when a more specific key is present.
ATS_URL = ("https://developer.apple.com/documentation/bundleresources/information-property-list/"
           "nsapptransportsecurity/nsallowsarbitraryloads")
ATS_OVERRIDE_KEYS = ("NSAllowsArbitraryLoadsForMedia", "NSAllowsArbitraryLoadsInWebContent",
                     "NSAllowsLocalNetworking")

USAGE_URL = "https://developer.apple.com/documentation/uikit/requesting-access-to-protected-resources"
# At least one must be present. Siri is left out: apps use it without the prompt.
ENTITLEMENT_USAGE_KEYS = {
    "com.apple.developer.healthkit": (("NSHealthShareUsageDescription", "NSHealthUpdateUsageDescription"),
                                      "https://developer.apple.com/documentation/healthkit/setting-up-healthkit"),
    "com.apple.developer.homekit": (("NSHomeKitUsageDescription",),
                                    "https://developer.apple.com/documentation/bundleresources/information-property-list/nshomekitusagedescription"),
    "com.apple.developer.nfc.readersession.formats": (("NFCReaderUsageDescription",),
                                                      "https://developer.apple.com/documentation/bundleresources/information-property-list/nfcreaderusagedescription"),
}
