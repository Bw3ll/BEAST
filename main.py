#!/usr/bin/python3.9
import sys
import os

# Directory containing main.py  ->  C:\Github\BEAST
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# Directory that contains the *actual* beast package
# i.e. where 'beast\__init__.py' and 'beast_main.py' live.
# In your layout that is: C:\Github\BEAST\beast\beast\__init__.py
PACKAGE_ROOT = os.path.join(SCRIPT_DIR, "beast")  # C:\Github\BEAST\beast


# Ensure PACKAGE_ROOT is searched *before* the script dir or site-packages
if PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, PACKAGE_ROOT)

from beast import BeastMain
import beast


print("DEBUG beast file:", getattr(beast, "__file__", None))
print("DEBUG beast path:", getattr(beast, "__path__", None))
print("DEBUG sys.path[0:5]:", sys.path[:5])

if not __debug__:
    sys.stdout.reconfigure(line_buffering=False) # This is a massive performance optimization


import argparse

if __name__ == "__main__":
    import beast
    print(beast.__path__)

    try:
        parser = argparse.ArgumentParser(prog='Sharem',
      formatter_class=argparse.RawDescriptionHelpFormatter,
      epilog='''
         \rExamples:
  python sharem.py -r32 shellcode.bin
  python sharem.py -r64 shellcode.txt
  python sharem.py -r shellcode.txt
  python sharem.py -pe revshell.exe
  python sharem.py -d c:\\shellcodedirectory
  python sharem.py -c c:\\configpath\\config.cfg -r32 shellcode.bin


Additional information:
  PE architecture is auto detected on Windows. But on Linux it's 32bit only.
  Shellcodes could be .txt, .bin, or without extension.
  The .txt is an ascii representation of raw bytes.
  If -d argument is used, the shellcode will be processed as 32 and 64 bit since the architecture is unknown.

         ''')

        # group = parser.add_mutually_exclusive_group(required=True)
        # group.add_argument('-pe', type=str, help="Reads PE file only.")
        # group.add_argument('-r',type=str, help="Read shellcode architecture from the config file")
        # group.add_argument('-r64',  type=str, help="Reads 64-bit shellcode only")
        # group.add_argument('-r32', type=str, help="Reads 32-bit shellcode only.")
        # group.add_argument('-d', type=str, required=False, help="Parse shellcodes or pe files from a given directory.")



        group = parser.add_mutually_exclusive_group(required=True)
        group.add_argument('-pe', type=str, help="Reads PE file only.")
        group.add_argument('-z', type=str, help="Reads PE file from ZIP archive in memory.")
        group.add_argument('-Z', dest='zInfected', type=str, help="Reads PE from ZIP/RAR archive in memory using password infected.")
        group.add_argument('-r', type=str, help="Read shellcode architecture from the config file")
        group.add_argument('-r64', type=str, help="Reads 64-bit shellcode only")
        group.add_argument('-r32', type=str, help="Reads 32-bit shellcode only.")
        group.add_argument('-d', type=str, required=False, help="Parse shellcodes or pe files from a given directory.")

        parser.add_argument('-p', type=str, required=False, help="ZIP password for -z.")
        parser.add_argument('-c', type=str, required=False, help="Read config file from a given path.")
        parser.add_argument('--malArg', default='', metavar='WINDOWS_ARGUMENT_TEXT', help='Raw command-line arguments passed to the emulated PE.')

        # parser.add_argument('-c', type=str, required=False, help="Read config file from a given path.")


        # SharemMain(parser)    
        args = parser.parse_args()

        BeastMain(args)


    except KeyboardInterrupt as ke:
        exit()
