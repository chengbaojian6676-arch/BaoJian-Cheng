# Singtel 52501 resource set

The Singtel carrier resources in `Resources/` come from the public
`V53_V54_V57OS` carrier bundle archive for `27.2-24B5110a`:

<https://github.com/VCTGomes/ios-carrier-bundle/tree/main/carrier-bundles/27.2-24B5110a.V53_V54_V57OS/SingTel_sg.bundle>

The bundle `Info.plist` reports carrier version `73.0.0`. Its carrier plist
lists `52501` in `SupportedSIMs`, and its V53 override declares PRI version
`6.0.161` with `overrides_V53_V54_V57.der.pri`. The bundled
`singtel_official_clean.plist` is the recursive merge of the carrier plist and
V53 override so the carrier and IMS parameters stay together.

The app keeps the Singtel PRI and signature files in `Singtel5GA.bundle`, uses
the declared PRI version, and targets the Singtel `73.0` overlay. It does not
label this resource set as the Chinese carriers' `6.2.162` / `74.0.2` set.

The runtime resource SHA256 allowlist is in `CBN5GTool/StandaloneEngine.m`.
The macOS build script checks those hashes and confirms that the merged
baseline includes PLMN `52501` and PRI version `6.0.161` before the artifact is
uploaded.
