import json
import ntpath
import os
import traceback
from datetime import datetime
from beast.beast.DLLs.emu_helpers.handles import Handle


def isWindowsPath(path):
    try:
        path = ntpath.normcase(ntpath.normpath(path or ""))
        if path.startswith(("\\??\\", "\\\\?\\", "\\\\.\\")):
            path = path[4:]
        windowsRoots = {ntpath.normcase(ntpath.normpath(value)).rstrip("\\") for value in (os.environ.get("SystemRoot") or r"C:\Windows", os.environ.get("WINDIR") or r"C:\Windows", r"\SystemRoot", r"%SystemRoot%", r"%WINDIR%")}
        return "windows" in path.split("\\") or any(path == root or path.startswith(root + "\\") for root in windowsRoots)
    except Exception as e:
        print(e, traceback.format_exc())
        raise


def recordBinaryArtifact(data, fileName="", **metadata):
    if isWindowsPath(metadata.get("sourcePath") or fileName):
        return None
    data = bytes(data)
    captureId = Handle.nextBinaryArtifactId
    Handle.nextBinaryArtifactId += 1
    Handle.binaryArtifacts[captureId] = {"data": data, "fileName": fileName, **metadata}
    return captureId


def exportBinaryArtifacts(outputPath, archiveExecutable=None, binaryPath=None, binaryData=None):
    try:
        import pyzipper
        outputPath = os.path.abspath(outputPath)
        binaryName = ntpath.basename(os.fsdecode(binaryPath)) if binaryPath is not None else ""
        if not binaryName or binaryName in (".", ".."):
            raise ValueError("pass binaryPath with the filename of the binary being analyzed")
        binaryName = ntpath.splitext(binaryName)[0]
        timestamp = datetime.now().strftime("%d%m%Y_%H%M%S")
        if outputPath.lower().endswith(".zip"):
            parent = os.path.dirname(outputPath)
        else:
            parent = outputPath
        archiveName = binaryName + "_" + timestamp
        os.makedirs(parent, exist_ok=True)
        number = 1
        while True:
            suffix = "" if number == 1 else "_" + str(number)
            outputPath = os.path.join(parent, archiveName + suffix + ".zip")
            try:
                destination = open(outputPath, "xb")
            except FileExistsError:
                number += 1
                continue
            break
        try:
            with destination, pyzipper.AESZipFile(destination, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES, allowZip64=True) as archive:
                archive.setpassword(b"infected")
                archive.setencryption(pyzipper.WZ_AES, nbits=256)
                manifest = []
                usedMembers = set()
                for captureId, entry in Handle.binaryArtifacts.items():
                    original = ntpath.basename(entry.get("fileName") or "artifact.bin")
                    safeName = "".join(char if char.isalnum() or char in "._-" else "_" for char in original)[:120] or "artifact.bin"
                    member = safeName
                    number = 2
                    while member in usedMembers:
                        name, extension = ntpath.splitext(safeName)
                        member = name + "_" + str(number) + extension
                        number += 1
                    usedMembers.add(member)
                    data = memoryview(entry["data"])
                    with archive.open(member, "w", force_zip64=True) as captured:
                        for offset in range(0, len(data), 1024 * 1024):
                            captured.write(data[offset:offset + 1024 * 1024])
                    manifest.append({"captureId": captureId, "member": member, "size": len(data), **{key: value for key, value in entry.items() if key != "data"}})
                archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=True, indent=2).encode("utf-8"))
        except Exception:
            os.remove(outputPath)
            raise
        return outputPath
    except Exception as error:
        print(error, traceback.format_exc())
        raise
