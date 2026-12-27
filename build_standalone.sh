#!/bin/bash
set -e

WORK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$WORK"
BUILD="$WORK/standalone_build_121"

LLVM="${LLVM:-$WORK/toolchain/llvm17/bin/clang}"
BUILTIN_INC="$WORK/toolchain/llvm17/lib/clang/17/include"
SDK="${SDK:-$WORK/toolchain/sdks/iPhoneOS16.5.sdk}"

# The author bundle has an optional pinned toolchain; GitHub's macOS runner
# uses the iPhoneOS SDK and clang shipped with Xcode.
if [ ! -x "$LLVM" ]; then
  LLVM="$(xcrun --sdk iphoneos --find clang)"
fi

if [ ! -d "$SDK" ]; then
  SDK="$WORK/toolchain/iPhoneOS16.5.sdk"
fi
if [ ! -d "$SDK" ]; then
  SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
fi
SDK_VERSION="$(xcrun --sdk iphoneos --show-sdk-version 2>/dev/null || true)"
if [ -z "$SDK_VERSION" ]; then SDK_VERSION="16.5"; fi
echo "Using SDK: $SDK"
echo "Using clang: $LLVM"
test -d "$SDK"

OUT="$BUILD/out"
APP="$OUT/Payload/CBN5GTool.app"
OBJ="$BUILD/obj"
rm -rf "$OUT" "$OBJ"
mkdir -p "$APP" "$OBJ"

COMMON_FLAGS=(
  -target arm64-apple-ios15.0
  -isysroot "$SDK"
  -O2
  -Wall
  -Wno-deprecated-declarations
  -Wno-unused-variable
  -Wno-unused-function
  -Wno-incompatible-pointer-types
  -Wno-arc-performSelector-leaks
  -Wno-incomplete-implementation
  -Wno-missing-prototypes
  -I"$SRC/CBN5GTool"
  -I"$SRC/Vendor/WQAccess"
)
if [ -d "$BUILTIN_INC" ]; then
  COMMON_FLAGS+=( -isystem "$BUILTIN_INC" )
fi
if [ -d "$WORK/stub_include" ]; then
  COMMON_FLAGS+=( -I"$WORK/stub_include" )
fi

echo "=== Compiling App sources (ARC) ==="
for name in main CBNTrace AppDelegate ViewController StandaloneEngine; do
  echo "-> $name.m"
  "$LLVM" "${COMMON_FLAGS[@]}" -Werror=unused-property-ivar -fobjc-arc -c "$SRC/CBN5GTool/$name.m" -o "$OBJ/$name.o"
done

echo "=== Compiling WQAccess library sources (ARC) ==="
"$LLVM" "${COMMON_FLAGS[@]}" -fobjc-arc -c "$SRC/Vendor/WQAccess/WQCore.m" -o "$OBJ/WQCore.o"
"$LLVM" "${COMMON_FLAGS[@]}" -fobjc-arc -c "$SRC/Vendor/WQAccess/WQLocalization.m" -o "$OBJ/WQLocalization.o"
for name in WQAccess WQHotdog WQLaunchServices; do
  echo "-> $name.m (-fobjc-arc)"
  "$LLVM" "${COMMON_FLAGS[@]}" -fobjc-arc -c "$SRC/Vendor/WQAccess/$name.m" -o "$OBJ/$name.o"
done

echo "=== Linking arm64 Mach-O ==="
"$LLVM" \
  -target arm64-apple-ios15.0 \
  -isysroot "$SDK" \
  "-Wl,-platform_version,ios,15.0,$SDK_VERSION" \
  -Wl,-dead_strip \
  "$OBJ/main.o" "$OBJ/CBNTrace.o" "$OBJ/AppDelegate.o" "$OBJ/ViewController.o" "$OBJ/StandaloneEngine.o" \
  "$OBJ/WQCore.o" "$OBJ/WQAccess.o" "$OBJ/WQHotdog.o" "$OBJ/WQLaunchServices.o" "$OBJ/WQLocalization.o" \
  -framework UIKit -framework Foundation -framework CoreTelephony -framework Security \
  -lsqlite3 -lobjc -lSystem \
  -o "$APP/CBN5GTool"

chmod +x "$APP/CBN5GTool"

python3 - "$SRC/CBN5GTool/Info.plist" "$APP/Info.plist" <<'PY'
import sys, plistlib
src, dst = sys.argv[1], sys.argv[2]
d = plistlib.load(open(src, "rb"))
d["CFBundleExecutable"] = "CBN5GTool"
d["CFBundleIdentifier"] = "com.cbn5g.helper.orbitb7636514"
d["CFBundleDisplayName"] = "运营商5GA助手"
d["CFBundleName"] = "运营商5GA助手"
d["CFBundleShortVersionString"] = "1.3.3"
d["CFBundleVersion"] = "13"
d["MinimumOSVersion"] = "15.0"
d["DTPlatformName"] = "iphoneos"
plistlib.dump(d, open(dst, "wb"), fmt=plistlib.FMT_XML)
PY
printf "APPL????" > "$APP/PkgInfo"

python3 - "$SRC/Resources" "$APP" <<'PY'
import sys, os, shutil
src, app = sys.argv[1], sys.argv[2]
copied = []
for f in sorted(os.listdir(src)):
    if f.endswith((".plist", ".der.pri", ".jpg", ".png")):
        shutil.copy2(os.path.join(src, f), os.path.join(app, f))
        copied.append(f)
print("Copied resources:", len(copied), copied)
PY

IPA_OUT="$BUILD/运营商5GA助手_1.3.3_unsigned.ipa"
python3 - "$OUT" "$IPA_OUT" <<'PY'
import sys, zipfile, os, hashlib
out_dir, out_ipa = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_ipa, "w", zipfile.ZIP_DEFLATED) as zf:
    for r, ds, fs in os.walk(os.path.join(out_dir, "Payload")):
        for f in sorted(fs):
            full = os.path.join(r, f)
            arc = os.path.relpath(full, out_dir).replace(os.sep, "/")
            zi = zipfile.ZipInfo.from_file(full, arc)
            zi.external_attr = (0o755 if f == "CBN5GTool" else 0o644) << 16
            with open(full, "rb") as fp:
                zf.writestr(zi, fp.read(), compress_type=zipfile.ZIP_DEFLATED)
b = open(out_ipa, "rb").read()
print("IPA built:", out_ipa, "size:", len(b), "sha256:", hashlib.sha256(b).hexdigest())
PY

python3 - "$APP" <<'PY'
import sys, struct, plistlib, os, hashlib
app = sys.argv[1]
b = open(os.path.join(app, "CBN5GTool"), "rb").read()
magic, cputype, cpusub, ftype = struct.unpack("<IIII", b[:16])
print(f"Mach-O: magic={hex(magic)} cputype={hex(cputype)} filetype={ftype} size={len(b)}")
assert magic == 0xfeedfacf and cputype == 0x100000c
pl = plistlib.load(open(os.path.join(app, "Info.plist"), "rb"))
print("App version:", pl["CFBundleShortVersionString"], "build:", pl["CFBundleVersion"])
assert pl["CFBundleShortVersionString"] == "1.3.3" and pl["CFBundleVersion"] == "13"
for f in ["cmcc_pri.der.pri", "cmcc_sig_common.plist", "cmcc_sig_override.plist", "cmcc_official_base.plist",
          "unicom_pri.der.pri", "telecom_pri.der.pri", "cbn_official_6162.der.pri", "donate_qr.jpg",
          "cmcc_official_742_clean.plist", "unicom_official_742_clean.plist", "telecom_official_742_clean.plist",
          "singtel_bundle_carrier.plist", "singtel_bundle_info.plist", "singtel_bundle_root_override.plist",
          "singtel_pri.der.pri", "singtel_sig_common.plist", "singtel_sig_override.plist", "singtel_official_clean.plist"]:
    assert os.path.isfile(os.path.join(app, f)), "Missing resource: " + f
singtel = plistlib.load(open(os.path.join(app, "singtel_official_clean.plist"), "rb"))
assert "52501" in singtel.get("SupportedSIMs", []), "Singtel baseline does not target PLMN 52501"
assert singtel.get("DerPriFileVersion") == "6.0.161", "Unexpected Singtel PRI version"
for name, sha in {
    "singtel_bundle_carrier.plist": "f6eb970f0440da0f2aa6657085ba1515984f8643788c08a315a3a122814c71b2",
    "singtel_bundle_info.plist": "cb650847a293d1cd0e9c6b281b6af669b96868849b2cfad4185412a301ec892e",
    "singtel_bundle_root_override.plist": "2d6bb315baf67f3ede00b57a97c1deee5fd2f770cf89a33732934377a5d277da",
    "singtel_pri.der.pri": "f77c4e300b6b871f0aa24585c15c3b6871bf56723fd96b3f6264b0bb511b56f2",
    "singtel_sig_common.plist": "44d94792d9b74bc34d2f49cb65e03b19e7af08d7d6d6ffc273a9af9aff054abe",
    "singtel_sig_override.plist": "5811ff16244bf4c6297e0453dbef25c006e1e3468890ef7eb95a2ac83a6a0036",
}.items():
    actual = hashlib.sha256(open(os.path.join(app, name), "rb").read()).hexdigest()
    assert actual == sha, "Singtel resource SHA256 mismatch: " + name
print("All required resources verified in .app bundle.")
PY
