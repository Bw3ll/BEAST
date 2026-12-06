from setuptools import setup, find_packages
import os
import re

NAME = "beast"
VERSION = "0.0"
REQUIREMENTS = [
    #"ssdeep>=3.4",
    "capstone",
    "Cython==0.29.27",
    "colorama>=0.4.4",
    "pycos>=4.12.1",
    "dispy==4.15.0",
    "numpy>=1.19.5",
    "future",
    "netifaces>=0.11.0",
    "pefile",
    "psutil>=5.8.0",
    "pypiwin32>=223 ; platform_system=='Windows'",
    "toml>=0.9.6",
    "unicorn>=3.0.0",
    "textwrap3>=0.9.2",
    "dnspython>=2.6.1",
    "cryptography>=50.0.2",
    "asn1crypto>=1.5.1",
    # "mini-racer>=0.14.1",   #### need version of python for this....
    "urllib3"

]

# c:\beast\BEAST>py -m pip install mini-racer==0.14.1
# WARNING: Ignoring invalid distribution -ip (c:\python39\lib\site-packages)
# ERROR: Ignored the following versions that require a different python version: 0.13.0 Requires-Python >=3.10; 0.13.1 Req
# uires-Python >=3.10; 0.13.2 Requires-Python >=3.10; 0.14.0 Requires-Python >=3.10; 0.14.1 Requires-Python >=3.10
# ERROR: Could not find a version that satisfies the requirement mini-racer==0.14.1 (from versions: 0.7.0, 0.8.0, 0.8.1, 0
# .9.0, 0.10.0, 0.11.0, 0.11.1, 0.12.0, 0.12.1, 0.12.2, 0.12.3, 0.12.4)
# ERROR: No matching distribution found for mini-racer==0.14.1

setup(
    name=NAME,
    author='Beast',
    description='Beast',
    version=VERSION,
    long_description="Words",
    url='https://github.com/',
    include_package_data=True,
    package_data={'beast.beast': ['DLLs/x86/mfc.json', 'Supplied_System_DLLs/BEAST_DLL_GUIDE.md', ]},
    packages=find_packages(),
    install_requires=REQUIREMENTS,
    classifiers=[
        "Programming Language :: Python :: 3",
    ],
    python_requires='>=3.6',
)

