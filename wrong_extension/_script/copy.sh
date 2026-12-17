#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p mismatch deceptive_name

cp ../image/type/blue_200x200.png mismatch/png_named_as.jpg
cp ../image/type/brown_wood_gavel_with_block_on_black_bkgnd_1024x723.jpg mismatch/jpg_named_as.png
cp ../archive_compressed/compressed/2_files_lorem.zip mismatch/zip_named_as.docx
cp ../binary/executable/c_hello_world_windows_pe_x86_64.exe mismatch/exe_named_as.jpg
cp ../binary/executable/c_hello_world_linux_elf_x86_64 mismatch/elf_named_as.txt
cp ../image/edge_case/svg_with_script.svg mismatch/svg_with_script_named_as.png
cp ../text/read/lorem.pdf mismatch/pdf_named_as.txt
cp ../text/txt/lorem_small_oneline.txt mismatch/text_named_as.exe
cp ../text/doc/lorem.docx mismatch/docx_named_as.zip
printf '<html><body><script>alert("test_files")</script></body></html>\n' > mismatch/html_named_as.png
: > mismatch/empty_named_as.pdf

exe=../binary/executable/c_hello_world_windows_pe_x86_64.exe
cp "$exe" deceptive_name/invoice.pdf.exe
cp "$exe" 'deceptive_name/photo.jpg                                        .exe'
# U+202E RIGHT-TO-LEFT OVERRIDE: displays as invoice_exe.pdf
cp "$exe" "deceptive_name/invoice_$(printf '\342\200\256')fdp.exe"
cp ../image/type/blue_200x200.png deceptive_name/no_extension
cp ../image/type/blue_200x200.png deceptive_name/UPPERCASE.PNG
cp ../image/type/blue_200x200.png deceptive_name/mixed_case.JpG
cp ../image/type/blue_200x200.png deceptive_name/.hidden.png
chmod 644 mismatch/* deceptive_name/*
