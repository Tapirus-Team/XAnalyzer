// Conservative protector fingerprints. ASCII only: yara-x rejects non-ASCII sources.
// These are evidence, not a verdict: a hit must be corroborated by PE structure.

rule XA_Protector_VMP
{
    meta:
        description = "VMProtect section names"
        family = "vmp"
    strings:
        $s1 = ".vmp0"
        $s2 = ".vmp1"
        $s3 = ".vmp2"
    condition:
        uint16(0) == 0x5A4D and any of ($s*)
}

rule XA_Protector_Themida
{
    meta:
        description = "Themida/WinLicense markers"
        family = "themida"
    strings:
        $s1 = ".themida"
        $s2 = ".winlice"
        $s3 = "Themida"
        $s4 = "WinLicense"
    condition:
        uint16(0) == 0x5A4D and any of ($s*)
}

rule XA_Protector_TVM
{
    meta:
        description = "Tencent TVM section"
        family = "tvm"
    strings:
        $s1 = ".tvm0"
    condition:
        any of ($s*)
}

rule XA_Protector_UPX
{
    meta:
        description = "UPX packed executable"
        family = "upx"
    strings:
        $s1 = "UPX0"
        $s2 = "UPX1"
        $s3 = "UPX!"
    condition:
        uint16(0) == 0x5A4D and any of ($s*)
}
