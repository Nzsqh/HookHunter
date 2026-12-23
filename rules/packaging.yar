rule PyInstaller_Bundle
{
    meta:
        description = "Packaged with PyInstaller; embedded scripts are compressed and not visible here"
        severity = "info"
    strings:
        $magic = { 4D 45 49 0C 0B 0A 0B 0E }
        $bootloader = "_MEIPASS" ascii
    condition:
        $magic or $bootloader
}

rule UPX_Packed
{
    meta:
        description = "Packed with UPX; most strings are compressed and not visible here"
        severity = "info"
    strings:
        $section0 = "UPX0" ascii
        $section1 = "UPX1" ascii
        $signature = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
