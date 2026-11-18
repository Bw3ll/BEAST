"""Optional rebuild of the helper from adjacent C source. Installation does not compile."""
import argparse
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig', default='zig', help='Path to Zig with cc and lld-link')
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    source = here / 'direct_chain.c'
    with tempfile.TemporaryDirectory(prefix='beast-helper-build-') as temporary:
        build = Path(temporary)
        outputs = []
        if sys.platform.startswith('linux') and platform.machine().lower() in ('x86_64', 'amd64'):
            output = build / 'beast_chain_linux64.so'
            subprocess.run(['gcc', '-std=c99', '-O2', '-fPIC', '-shared', '-nostdlib',
                            '-fvisibility=hidden', str(source), '-o', str(output)], check=True)
            outputs.append(output)
        for target, bits in (('x86_64', 64), ('x86', 32)):
            obj = build / ('chain%d.obj' % bits)
            output = build / ('beast_chain_win%d.dll' % bits)
            subprocess.run([args.zig, 'cc', '-target', target + '-windows-msvc', '-O2',
                            '-fno-stack-protector', '-fno-sanitize=all', '-c', str(source),
                            '-o', str(obj)], check=True)
            subprocess.run([args.zig, 'lld-link', '/nologo', '/dll', '/noentry', '/nodefaultlib',
                            '/machine:' + ('x64' if bits == 64 else 'x86'), '/out:' + str(output),
                            '/implib:' + str(build / ('chain%d.lib' % bits)), str(obj)], check=True)
            outputs.append(output)
        for output in outputs:
            shutil.copy2(output, here / output.name)
            print('* Built', output.name)
