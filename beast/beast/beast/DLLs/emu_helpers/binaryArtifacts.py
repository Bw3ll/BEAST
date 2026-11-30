from beast.beast import peDiagnostics
import json
import hashlib
import ntpath
import os
import traceback
from itertools import chain
from datetime import datetime
from beast.beast.DLLs.emu_helpers.handles import Handle


guestFiles = None
captureMemory = False


class GuestFileCaptures(dict):
    def __init__(self):
        super().__init__()
        self.dumpRecords = {}

    def rememberDump(self, handle, row, transaction):
        if isWindowsPath(handle.path):
            return
        key = ntpath.normcase(ntpath.normpath(handle.path))
        digest = hashlib.sha256(handle.data.files[handle.name]).digest()
        self.dumpRecords.setdefault(key, []).append((digest, row, transaction))

    def matchingDumps(self, entry):
        candidates = self.dumpRecords.get(ntpath.normcase(ntpath.normpath(entry.get('sourcePath') or '')))
        if not candidates:
            return ()
        digest = hashlib.sha256(entry['data']).digest()
        return [row for expected, row, transaction in candidates if digest == expected and (transaction is None or transaction['outcome'] == 'committed')]


def runWithArtifactCapture(run, data, vb, fullPath, PE_path, n, sBy, em):
    global guestFiles, captureMemory
    Handle.binaryArtifacts.clear()
    guestFiles = GuestFileCaptures() if getattr(em, 'saveBinaryArtifacts', False) else None
    captureMemory = guestFiles is not None and getattr(em, 'captureMemoryArtifacts', False)
    try:
        return run(data, vb, fullPath, PE_path, n, sBy, em)
    finally:
        guestFiles = None
        captureMemory = False



def withArtifactCapture(run):
    from functools import partial, update_wrapper
    return update_wrapper(partial(runWithArtifactCapture, run), run)



def rememberGuestFile(node, name):
    if guestFiles is None or getattr(node, 'transactionVersion', None) is not None:
        return
    data = node.files.get(name)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return
    parts = [name]
    while node.parentDir is not None:
        parts.append(node.name)
        node = node.parentDir
    path = ntpath.join(node.name.rstrip('\\') + '\\', *reversed(parts))
    if not isWindowsPath(path):
        guestFiles[ntpath.normcase(path)] = {'fileName': name, 'sourcePath': path, 'artifactType': 'guestFile', 'data': data if isinstance(data, bytes) else bytes(data)}



def saveRunArtifacts(em, binaryPath):
    if guestFiles is None:
        return
    from beast.beast.reportPaths import ReportPaths
    results = getattr(em, 'finalResults', None)
    reportPaths = ReportPaths(getattr(results, 'sourcePath', None) or binaryPath, getattr(results, 'reportRoot', None))
    try:
        archivePath = exportBinaryArtifacts(reportPaths.textDirectory(), binaryPath=binaryPath, outputIsDirectory=True)
    except Exception as error:
        print('* Could not save the ZIP in', reportPaths.textDirectory(), '-', error)
    else:
        print('Artifacts ZIP:', archivePath)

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
    if guestFiles is None:
        return None
    if isWindowsPath(metadata.get("sourcePath") or fileName):
        return None
    data = bytes(data)
    captureId = Handle.nextBinaryArtifactId
    Handle.nextBinaryArtifactId += 1
    Handle.binaryArtifacts[captureId] = {"data": data, "fileName": fileName, **metadata}
    return captureId


@peDiagnostics.measured("ZIP export")
def exportBinaryArtifacts(outputPath, archiveExecutable=None, binaryPath=None, binaryData=None, *, outputIsDirectory=False):
    if guestFiles is None:
        return None
    try:
        import pyzipper
        outputPath = os.path.abspath(outputPath)
        binaryName = ntpath.basename(os.fsdecode(binaryPath)) if binaryPath is not None else ""
        if not binaryName or binaryName in (".", ".."):
            raise ValueError("pass binaryPath with the filename of the binary being analyzed")
        binaryName = ntpath.splitext(binaryName)[0]
        timestamp = datetime.now().strftime("%d%m%Y_%H%M%S")
        if not outputIsDirectory and outputPath.lower().endswith(".zip"):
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
                dumpLinks = []
                usedMembers = set()
                resourceFiles = {ntpath.normcase(ntpath.normpath(entry['sourcePath'])): entry['data'] for entry in Handle.binaryArtifacts.values() if entry.get('reason') == 'EndUpdateResource' and entry.get('sourcePath')}
                files = ((None, entry) for path, entry in guestFiles.items() if entry['data'] != resourceFiles.get(path))
                for captureId, entry in chain(Handle.binaryArtifacts.items(), files):
                    original = ntpath.basename(entry.get("fileName") or "artifact.bin")
                    safeName = "".join(char if char.isalnum() or char in "._-" else "_" for char in original)[:120] or "artifact.bin"
                    safeName = safeName.strip('. ') or 'artifact.bin'
                    kind = entry.get('artifactType')
                    if kind == 'printSpool':
                        folder = 'print/'
                    elif kind == 'guestFile' or entry.get('reason') == 'EndUpdateResource':
                        folder = 'files/'
                    elif kind == 'executionProvenance':
                        folder = 'other/'
                    else:
                        folder = 'memory/'
                    member = folder + safeName
                    number = 2
                    while member.casefold() in usedMembers:
                        name, extension = ntpath.splitext(safeName)
                        member = folder + name + "_" + str(number) + extension
                        number += 1
                    usedMembers.add(member.casefold())
                    data = memoryview(entry["data"])
                    with archive.open(member, "w", force_zip64=True) as captured:
                        for offset in range(0, len(data), 1024 * 1024):
                            captured.write(data[offset:offset + 1024 * 1024])
                    if isinstance(guestFiles, GuestFileCaptures) and (kind == 'guestFile' or entry.get('reason') == 'EndUpdateResource'):
                        dumpLinks.extend((row, member) for row in guestFiles.matchingDumps(entry))
                    manifest.append({"captureId": captureId, "member": member, "size": len(data), **{key: value for key, value in entry.items() if key != "data"}})
                archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=True, indent=2).encode("utf-8"))
        except BaseException:
            os.remove(outputPath)
            raise
        for row, member in dumpLinks:
            row['capture'] = {'archive': os.path.basename(outputPath), 'member': member}
        fileCount = sum(item['member'].startswith('files/') for item in manifest)
        memoryCount = sum(item['member'].startswith('memory/') for item in manifest)
        if peDiagnostics.current() is not None:
            print(f'* Archived {fileCount} guest files, {memoryCount} memory objects, {len(manifest) - fileCount - memoryCount} other entries.')
        return outputPath
    except Exception as error:
        print(error, traceback.format_exc())
        raise
