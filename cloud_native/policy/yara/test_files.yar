rule TestFiles_AWS_Example_Key
{
    meta:
        description = "AWS documentation example access key (used as fake secret in test_files)"
    strings:
        $key = "AKIAIOSFODNN7EXAMPLE"
        $secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    condition:
        any of them
}

rule TestFiles_Hello_World_ELF
{
    meta:
        description = "Statically linked hello world from binary/executable"
    strings:
        $hello = "Hello world"
    condition:
        uint32(0) == 0x464C457F and $hello
}

rule TestFiles_Trojan_Source_Bidi
{
    meta:
        description = "Unicode bidi override characters in source code (CVE-2021-42574)"
    strings:
        $rlo = { E2 80 AE }
        $lri = { E2 81 A6 }
        $rli = { E2 81 A7 }
    condition:
        any of them
}
