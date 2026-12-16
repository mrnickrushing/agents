"""Build small but real Android App Bundles for tests: an aapt2 protobuf
manifest (XmlNode/XmlElement/XmlAttribute), native libs and a signature."""

import zipfile

ANDROID = "http://schemas.android.com/apk/res/android"


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _field(num, payload):
    return _varint((num << 3) | 2) + _varint(len(payload)) + payload


def _vint(num, n):
    return _varint(num << 3) + _varint(n)


def compiled(value):
    """A compiled Item: Primitive boolean (bool) or int decimal (int)."""
    if isinstance(value, bool):
        prim = _vint(8, int(value))
    else:
        prim = _vint(6, value)
    return _field(7, prim)


def _attr(name, value, compiled_value=None, ns_uri=None):
    ns = b""
    if name.startswith("android:"):
        name, ns = name[len("android:") :], _field(1, ANDROID.encode())
    elif ns_uri:
        ns = _field(1, ns_uri.encode())
    body = ns + _field(2, name.encode()) + _field(3, str(value).encode())
    if compiled_value is not None:
        body += _field(6, compiled(compiled_value))
    return body


def element(name, attrs=None, children=(), raw_attrs=()):
    """attrs: {name: value}; raw_attrs: pre-encoded attribute payloads."""
    body = _field(3, name.encode())
    for k, v in (attrs or {}).items():
        body += _field(4, _attr(k, v))
    for payload in raw_attrs:
        body += _field(4, payload)
    for child in children:
        body += _field(5, _field(1, child))
    return body


def manifest(
    package="com.example.game",
    version_code=12,
    target=36,
    permissions=(),
    application_attrs=None,
    components=(),
):
    kids = [
        element(
            "uses-sdk",
            {"android:minSdkVersion": 24, "android:targetSdkVersion": target},
        )
    ]
    kids += [element("uses-permission", {"android:name": p}) for p in permissions]
    kids.append(element("application", application_attrs or {}, components))
    root = element(
        "manifest",
        {
            "package": package,
            "android:versionCode": version_code,
            "android:versionName": "1.0",
        },
        kids,
    )
    return _field(1, root)


_SIGNER = {}


def sign(content):
    """A detached CMS signature over `content` with a throwaway self-signed
    key (what jarsigner writes as the .RSA block). Without openssl, a
    placeholder block: the audit then reports the block as unchecked."""
    import os
    import shutil
    import subprocess
    import tempfile

    openssl = shutil.which("openssl")
    if not openssl:
        return b"sig"
    if "dir" not in _SIGNER:
        _SIGNER["dir"] = tempfile.mkdtemp()
        d = _SIGNER["dir"]
        subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=test",
                "-days",
                "1",
                "-keyout",
                os.path.join(d, "k"),
                "-out",
                os.path.join(d, "c"),
            ],
            check=True,
            capture_output=True,
        )
    d = _SIGNER["dir"]
    src = os.path.join(d, "content")
    with open(src, "wb") as fh:
        fh.write(content)
    done = subprocess.run(
        [
            openssl,
            "cms",
            "-sign",
            "-binary",
            "-noattr",
            "-outform",
            "DER",
            "-signer",
            os.path.join(d, "c"),
            "-inkey",
            os.path.join(d, "k"),
            "-in",
            src,
        ],
        check=True,
        capture_output=True,
    )
    return done.stdout


def write_aab(
    path, manifest_bytes=None, abis=("arm64-v8a",), signed=True, payload=b"dex"
):
    """A bundle signed the way jarsigner lays it out: every file's digest in
    MANIFEST.MF, MANIFEST.MF's digest in UPLOAD.SF, and a signature block."""
    import base64
    import hashlib

    files = {
        "BundleConfig.pb": _field(1, _field(2, b"1.18.3")),
        "base/manifest/AndroidManifest.xml": manifest_bytes or manifest(),
        "base/dex/classes.dex": payload,
    }
    for abi in abis:
        files[f"base/lib/{abi}/libmain.so"] = b"so"
    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
        if signed:
            mf = b"Manifest-Version: 1.0\r\n\r\n"
            for name, data in files.items():
                digest = base64.b64encode(hashlib.sha256(data).digest())
                mf += (
                    b"Name: "
                    + name.encode()
                    + b"\r\nSHA-256-Digest: "
                    + digest
                    + b"\r\n\r\n"
                )
            sf_digest = base64.b64encode(hashlib.sha384(mf).digest())
            z.writestr("META-INF/MANIFEST.MF", mf)
            z.writestr(
                "META-INF/UPLOAD.SF",
                b"Signature-Version: 1.0\r\nSHA-384-Digest-Manifest: "
                + sf_digest
                + b"\r\n",
            )
            sf = (
                b"Signature-Version: 1.0\r\nSHA-384-Digest-Manifest: "
                + sf_digest
                + b"\r\n"
            )
            z.writestr("META-INF/UPLOAD.RSA", sign(sf))
