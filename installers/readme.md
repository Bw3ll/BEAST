# Install Instructions

## Windows
BEAST is installed as a local Python package, so that we have access to it in other projects. This allows parts of BEAST to be imported.

1. Git is required for installation of BEAST. 
It can be installed from https://git-scm.com/download/win. After installion restart computer and continue with BEAST install.

2. Run .bat file. It will call the setup.py file.

3. Do
```py -m pip list``` or  ```python3 -m pip list``` to verify that that BEAST is installed locally as a package. It must be installed as a package to work.


## Linux
1. ```chmod +x linux_installer.sh``` Enable Execution of the Installer
2. ```sudo ./linux_installer.sh``` Execute the Installer
3. Add DLL Files