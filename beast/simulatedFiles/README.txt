BEAST simulated sample files

Generics contains bundled non-executable samples.
Generics\Our Generics contains your replacements selected by file type.
named artifacts contains your replacements selected by complete filename.

Use one custom generic per type. JPG/JPEG/JPE, HTML/HTM, TIF/TIFF,
TXT/TEXT, and TAR.GZ/TGZ are alias groups. Duplicate custom types are errors.

evil.exe in named artifacts matches evil.exe at any hostname or directory.
It does not match evil2.exe or filename.exe.

Your own generic EXE can be placed in Our Generics. Without a replacement,
executable requests receive the script's 10-byte constant. There is no
bundled executable sample. Unknown types receive a separate 10-byte constant.

Do not put documentation in either replacement folder: every regular file
there is treated as a candidate sample. Subdirectories are not scanned.
