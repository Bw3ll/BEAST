import argparse
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile


def build(zig):
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix='beast-helper-build-') as temporary:
        buildDir = Path(temporary)
        outputs = []
        for source, stem in (('direct_chain.c', 'beast_chain'), ('prepared_count.c', 'beast_count')):
            if sys.platform.startswith('linux') and platform.machine().lower() in ('x86_64', 'amd64'):
                output = buildDir / (stem + '_linux64.so')
                subprocess.run(['gcc', '-std=c11', '-O3', '-fPIC', '-shared', '-Wall', '-Wextra', '-Werror',
                                str(here / source), '-o', str(output)], check=True)
                outputs.append(output)
            for target, bits in (('x86_64', 64), ('x86', 32)):
                obj = buildDir / (stem + str(bits) + '.obj')
                output = buildDir / (stem + '_win%d.dll' % bits)
                subprocess.run([zig, 'cc', '-target', target + '-windows-msvc', '-O3', '-std=c11',
                                '-Wall', '-Wextra', '-Werror', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all',
                                '-c', str(here / source), '-o', str(obj)], check=True)
                subprocess.run([zig, 'lld-link', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/timestamp:0',
                                '/machine:' + ('x64' if bits == 64 else 'x86'), '/out:' + str(output),
                                '/implib:' + str(buildDir / (stem + str(bits) + '.lib')), str(obj)], check=True)
                outputs.append(output)
        for output in outputs:
            shutil.copy2(output, here / output.name)
            print('* Built', output.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Optional rebuild from adjacent C source. The installer uses prebuilt binaries.')
    parser.add_argument('--zig', default='zig')
    args = parser.parse_args()
    build(args.zig)
