"""Hand-built mobile build files for the build check's tests: an Android debug build with
everything wrong that a manifest can say, a clean release build, a network security config, a
signing certificate, and an iOS build with its plists. No real app: tests.axml_build writes the
compiled XML, plistlib the plists, cryptography a throwaway certificate. The keys are made up
and put together at run time, so no scanner reads them as real in this repo.

Uses: tests.axml_build, tests.upload_helpers, cryptography, plistlib.
Used by: tests/test_build_check.py.
"""

import base64
import datetime
import io
import json
import plistlib
import zipfile
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from tests.axml_build import Ref, apk, axml, binary_blob, launcher, link_filter, manifest
from tests.upload_helpers import zip_bytes

STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dcXyZ9"
GOOGLE = "AIza" + "SyA9fQ2xR7mL4pK8vT1zB6nH3cJ5dW0gYeU"
MARKER = "BUILD-BODY-MARKER-4471"
SUPABASE = "https://abcdefghijklmnopqrst.supabase.co"
NET_CONFIG = "res/xml/network_security_config.xml"


def jwt(payload: dict[str, Any]) -> str:
    def part(data: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    signature = part({"not": "a real signature", "for": payload["role"]})
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(payload)}.{signature}"


ANON = jwt({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "anon", "exp": 4102444800})
SERVICE = jwt({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "service_role"})


def cert(common_name: str) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Android"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )


def jar_signature(common_name: str) -> bytes:
    return pkcs7.serialize_certificates([cert(common_name)], serialization.Encoding.DER)


def net_config(*, cleartext: bool, user_certs: bool, domains: list[str] | None = None) -> bytes:
    anchors: list[Any] = (
        [("trust-anchors", {}, [("certificates", {"src": "system"}, [])])]
        if not user_certs
        else [
            (
                "trust-anchors",
                {},
                [("certificates", {"src": "system"}, []), ("certificates", {"src": "user"}, [])],
            )
        ]
    )
    extra: list[Any] = []
    if domains:
        extra.append(
            (
                "domain-config",
                {"cleartextTrafficPermitted": "true"},
                [("domain", {"includeSubdomains": "true"}, [d]) for d in domains],
            )
        )
    debug = (
        "debug-overrides",
        {},
        [("trust-anchors", {}, [("certificates", {"src": "user"}, [])])],
    )
    base = ("base-config", {"cleartextTrafficPermitted": "true" if cleartext else "false"}, anchors)
    return axml(("network-security-config", {}, [base, *extra, debug]))


def debug_apk() -> bytes:
    """A debug build with everything wrong that the manifest can say."""
    parts = [
        launcher(),
        ("service", {"android:name": "com.example.shop.SyncService", "android:exported": True}, []),
        (
            "receiver",
            {
                "android:name": "com.example.shop.PushReceiver",
                "android:exported": True,
                "android:permission": "com.google.android.c2dm.permission.SEND",
            },
            [],
        ),
        ("provider", {"android:name": "com.example.shop.Files", "android:exported": True}, []),
        ("service", {"android:name": "com.example.shop.Private", "android:exported": False}, []),
        (
            "activity",
            {"android:name": "com.example.shop.LinkActivity"},  # no exported: the filter opens it
            [
                link_filter([{"scheme": "shopapp"}, {"scheme": "https", "host": "shop.example"}]),
            ],
        ),
    ]
    made = manifest(
        {
            "android:debuggable": True,
            "android:allowBackup": True,
            "android:usesCleartextTraffic": True,
            "android:networkSecurityConfig": Ref(0x7F140001),
        },
        parts,
        ["android.permission.INTERNET", "android.permission.READ_SMS", "android.permission.CAMERA"],
    )
    return apk(
        made,
        {
            NET_CONFIG: net_config(cleartext=True, user_certs=True),
            "META-INF/CERT.EC": jar_signature("Android Debug"),
            "res/drawable/icon.png": b"\x89PNG" + b"\0" * 64,
        },
    )


def release_apk(files: dict[str, bytes | str] | None = None, **app_attrs: Any) -> bytes:
    made = manifest(
        {"android:allowBackup": False, **app_attrs},
        [
            launcher(),
            (
                "service",
                {"android:name": "com.example.shop.Private", "android:exported": False},
                [],
            ),
        ],
        ["android.permission.INTERNET"],
    )
    return apk(made, {"META-INF/CERT.EC": jar_signature("Shop Ltd"), **(files or {})})


def debug_apk_manifest() -> bytes:
    return zipfile.ZipFile(io.BytesIO(debug_apk())).read("AndroidManifest.xml")


def ipa_bytes(*, development: bool = True) -> bytes:
    info = {
        "CFBundleIdentifier": "com.example.shop",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleExecutable": "Shop",
        "MinimumOSVersion": "15.0",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True} if development else {},
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["shopapp"]}],
        "NSCameraUsageDescription": "" if development else "Scan a product's barcode to find it.",
        "NSLocationWhenInUseUsageDescription": "Show shops near you on the map.",
    }
    profile = {
        "Name": f"Dev profile {MARKER}",
        "TeamName": f"Jane Developer {MARKER}",
        "ProvisionedDevices": ["00008030-001A2B3C4D5E6F78"],
        "Entitlements": {"get-task-allow": development, "aps-environment": "development"},
    }
    google = {
        "API_KEY": GOOGLE,
        "DATABASE_URL": "https://ios-proj.firebaseio.com",
        "PROJECT_ID": "ios-proj",
    }
    app = "Payload/Shop.app/"
    return zip_bytes(
        {
            app + "Info.plist": plistlib.dumps(info, fmt=plistlib.FMT_BINARY),
            app + "embedded.mobileprovision": b"\x30\x82\x1f\x00"
            + plistlib.dumps(profile)
            + b"\x00\xa1",
            app + "GoogleService-Info.plist": plistlib.dumps(google),
            app + "main.jsbundle": f'var k="{STRIPE}";// {MARKER}\n',
            app + "Shop": binary_blob(f"{SUPABASE}/auth/v1", "http://localhost:8081", MARKER),
            app + "Frameworks/App.framework/App": binary_blob("https://flutter-ios.firebaseio.com"),
            app + "Assets.car": bytes(2048),
        }
    )
