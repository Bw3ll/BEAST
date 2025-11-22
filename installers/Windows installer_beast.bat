@echo off
setlocal
pushd "%~dp0"

git clone https://github.com/Bw3ll/ssdeep-windows-32_64.git ssdeep
py -m pip install .\ssdeep\
py -m pip install -e ..\beast\

popd
endlocal
