rule test_files_canary
{
    meta:
        description = "test_files detection pipeline test: matches detection/yara/match.txt"
        author = "test_files"
    strings:
        // the canary as hex, so this rule file does not match itself
        $canary = { 54 45 53 54 2D 46 49 4C 45 53 2D 44 45 54 45 43 54 49 4F 4E 2D 43 41 4E 41 52 59 2D 37 66 33 61 }
    condition:
        $canary at 38 and filesize < 4KB
}
