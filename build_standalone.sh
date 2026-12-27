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

# Singtel's verified clean baseline is the deep merge of its 74.0 carrier
# dictionary and the iPhone 17 V53/V54/V57 override. Generate it from the
# checked-in source files so the runtime never carries a stale merged plist.
python3 - "$APP" <<'PY'
import sys, os, plistlib
app = sys.argv[1]
carrier = plistlib.load(open(os.path.join(app, "singtel_bundle_carrier.plist"), "rb"))
override = plistlib.load(open(os.path.join(app, "singtel_bundle_root_override.plist"), "rb"))
def merge(base, update):
    out = dict(base)
    for key, value in update.items():
        if isinstance(out.get(key), dict) and isinstance(value, dict):
            out[key] = merge(out[key], value)
        else:
            out[key] = value
    return out
clean = merge(carrier, override)
plistlib.dump(clean, open(os.path.join(app, "singtel_official_clean.plist"), "wb"), fmt=plistlib.FMT_XML)
print("Generated Singtel 74.0 merged carrier + V53 override baseline.")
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
assert singtel.get("DerPriFileVersion") == "6.2.161", "Unexpected Singtel PRI version"
assert singtel.get("DerPriFileName") == "overrides_V53_V54_V57.der.pri", "Unexpected Singtel PRI filename"
assert singtel.get("Show5GSwitch") is True and singtel.get("Show5GStandaloneSwitch") is True
assert singtel.get("DataIndicatorOverrideForNRMmwave") == "NRPlus"
singtel_info = plistlib.load(open(os.path.join(app, "singtel_bundle_info.plist"), "rb"))
assert singtel_info.get("CFBundleVersion") == "74.0", "Unexpected Singtel carrier bundle version"
for name, sha in {
    "singtel_bundle_carrier.plist": "cd78f6b7c0d5c3f6b72a100371b9402627815a533a341e7ca4b139d5e0178980",
    "singtel_bundle_info.plist": "6f9b26d55caae4a171b18b9971d87dae971540369f97e96d303112e6ebafd44d",
    "singtel_bundle_root_override.plist": "4e2ed719d335356e3d5e0dd83f5ab79ecc9c082a3daeb21157d595a4d3d9c881",
    "singtel_pri.der.pri": "7e0c1d8276aeda3b5383c98ef6f12fc39bd287592db5e970966fbf37bc2d70c5",
    "singtel_sig_common.plist": "7e1b99fa32682efeaa6a52ade4f5157f9610faddf66de11141e100618b344258",
    "singtel_sig_override.plist": "ca6523d67bdf5dfdd7fecc13f6e51c12438ba03fbc8446ce8cb777a78bd8c9e9",
}.items():
    actual = hashlib.sha256(open(os.path.join(app, name), "rb").read()).hexdigest()
    assert actual == sha, "Singtel resource SHA256 mismatch: " + name
print("All required resources verified in .app bundle.")
PY
