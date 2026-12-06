from __future__ import annotations
from tkinter import Variable
import ntpath
import sys
from beast.beast.parseconf import Configuration
from .handles import Handle,HandleType,HandlesDict
from . import binaryArtifacts
from .sharem_artifacts import Artifacts_regex
import re
import urllib3
import hashlib
from typing import Union
import struct
import traceback
import re
import urllib.parse
from .handles import HandleOperationError
import uuid
import datetime
from .handles import *
from .sim_values import *
from .reverseLookUps import *
# from ...helper.structHelpers import *
# from .structures import *
from ... import state as st
from unicorn import UcError
from struct import pack, unpack
import os
import datetime
import stat

_path_type = Union[list[str], str]

class Dir_nodes:
    def __init__(self, nameString: str, parent: Dir_nodes = None):
        self.name = nameString
        self.parentDir = parent
        self.watchRoot = getattr(parent,'watchRoot',parent) if parent is not None else self
        self.childrenDir: dict[str, Dir_nodes] = {}
        self.files: dict[str, str] = {}
        # ^ lists of files, it is sorted by {name of the file: and data, if there is no data defualts to EMPTY}
class Directory_system:
    def __init__(self):
        #drive letter is grabbed from the config
        self.rootDir = None
        self.usersDir = None
        self.windowsDir = None
        self.currentDir = None 
        self.currentDirPath = None
        self.users = ['Administrator']
        self.deletedFiles = []
    
    ################################
    ## Initize the file system
    ################################
    def InitializeFileSystem(self):
        #Allow drive letter change from the config

        driveLetter = Configuration().simulatedValues_drive_letter
        self.currentDir = Configuration().simulatedValues_start_directory
        self.rootDir = Dir_nodes(driveLetter)
        # self.currentDir = self.rootDir

        for name in ('Microsoft', 'Program Files', 'Program Files(x86)', 'ProgramData', 'Users', 'Windows', 'TEMP'):
            self.rootDir.childrenDir.update(self.CreateNewFolder(name, self.rootDir))
        ##can have the possiblilty of multiple users

        self.users = Configuration().simulatedValues_users
        self.usersDir = self.rootDir.childrenDir.get('Users')
        self.usersDir.childrenDir.update(self.CreateUsers(self.usersDir))
        #create the default windows folder
        
        self.windowsDir = self.rootDir.childrenDir.get('Windows')
        self.windowsDir.childrenDir.update(self.CreateWindowsFolder(self.windowsDir))
        self.currentDirPath = self.setCurrentDir(self.currentDir, 1)
        self.seedFiles()

    def resolveMountPath(self, path):
        full = ntpath.normpath(ntpath.join(self.currentDirPath.rstrip('\\') + '\\', path))
        mounts = getattr(self, 'volumeMounts', {})
        for index in range(16):
            key = next((key for key in sorted(mounts, key=len, reverse=True) if full.casefold().startswith(key) or full.casefold() == key.rstrip('\\')), None)
            if key is None:
                return full
            full = ntpath.normpath(ntpath.join(mounts[key], full[len(key):]))
        raise HandleOperationError(0xC000000D, 'volume mount cycle', 87)

    def shortName(self, node, name):
        names = list(node.childrenDir) + list(node.files)
        if name not in names:
            return name
        assigned = getattr(node, 'shortNames', None)
        if assigned is None:
            assigned = node.shortNames = {}
        for removed in list(assigned):
            if removed not in names:
                del assigned[removed]
        occupied = {value.upper() for value in names} | {value.upper() for value in assigned.values()}
        allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&"
        for entry in names:
            if entry in assigned:
                continue
            stem, separator, extension = entry.upper().rpartition('.')
            if not separator:
                stem, extension = entry.upper(), ''
            simple = 1 <= len(stem) <= 8 and len(extension) <= 3 and all(char in allowed for char in stem + extension)
            if simple:
                assigned[entry] = entry.upper()
                continue
            stem = ''.join(char for char in stem if char in allowed) or '_'
            extension = ''.join(char for char in extension if char in allowed)[:3]
            number = 1
            while True:
                tail = '~' + str(number)
                if len(tail) > 7:
                    raise HandleOperationError(0xC0000035, 'short-name namespace exhausted', 183)
                candidate = stem[:8 - len(tail)] + tail + ('.' + extension if extension else '')
                if candidate not in occupied:
                    break
                number += 1
            assigned[entry] = candidate
            occupied.add(candidate)
        return assigned[name]

    def resolvePathNames(self, path, short=False):
        drive, tail = ntpath.splitdrive(path)
        if self.rootDir is None or drive.casefold() != self.rootDir.name.rstrip('\\').casefold():
            return path
        node = self.rootDir
        parts = tail.split('\\')
        result = []
        for part in parts:
            if not part:
                result.append(part)
                continue
            if node is None:
                result.append(part)
                continue
            names = list(node.childrenDir) + list(node.files)
            selected = next((name for name in names if name.casefold() == part.casefold()), None)
            if selected is None:
                selected = next((name for name in names if self.shortName(node, name).casefold() == part.casefold()), None)
            if selected is None:
                result.append(part)
                node = None
                continue
            result.append(self.shortName(node, selected) if short else selected)
            node = node.childrenDir.get(selected)
        return drive.upper() + '\\'.join(result)

    def imageSourcePaths(self, info, extra=()):
        name = ntpath.basename(str(getattr(info, 'peName', '') or getattr(info, 'modName', '')))
        paths = set()
        for source in (getattr(info, 'path', None), getattr(info, 'absPath', None), *extra):
            if source:
                path = str(source)
                if name and ntpath.basename(path).casefold() != name.casefold():
                    path = ntpath.join(path, name)
                paths.add(ntpath.normcase(self.resolveMountPath(path)))
        return paths

    def ensureImageFile(self, em, path):
        from ... import peInfo
        if self.rootDir is None:
            return False
        fullPath, node, name, error = self.resolveFileEntry(path)
        key = ntpath.normcase(ntpath.normpath(fullPath))
        linked = getattr(self.rootDir, 'imageFilePaths', set())
        if key in linked or error not in (0, 3) or not error and name in node.files and node.files[name] != 'EMPTY':
            return False
        process = getattr(em, 'process', None)
        modules = getattr(process, 'peDict', {}) if process is not None else peInfo.peDict
        seen = set()
        for info in modules.values():
            if id(info) in seen:
                continue
            seen.add(id(info))
            extra = ()
            if info is modules.get('main'):
                extra = (getattr(process, 'startup', {}).get('imagePath'),)
                if process is None or getattr(getattr(process, 'execution', None), 'primary', False):
                    extra += (getattr(st, 'fullPath', None),)
            if key not in self.imageSourcePaths(info, extra):
                continue
            data = None
            for source in (getattr(getattr(info, 'pe', None), '__data__', None), getattr(info, 'data', None)):
                try:
                    view = memoryview(source)
                except (TypeError, ValueError, BufferError):
                    continue
                if len(view) >= 64 and bytes(view[:2]) == b'MZ':
                    data = view
                    break
            if data is None:
                fileFailure(0xC0000034, 'loaded image source bytes are unavailable', 2)
            if len(data) > fileMaxBytes:
                fileFailure(0xC0000017, 'loaded image exceeds fileMaxBytes', 8)
            parent = self.rootDir
            parts = [part for part in ntpath.splitdrive(fullPath)[1].split('\\') if part]
            drive = ntpath.splitdrive(fullPath)[0]
            if drive.casefold() != self.rootDir.name.rstrip('\\').casefold():
                return False
            for part in parts[:-1]:
                child = next((value for item, value in parent.childrenDir.items() if item.casefold() == part.casefold()), None)
                if child is None:
                    if any(item.casefold() == part.casefold() for item in parent.files):
                        fileFailure(0xC000003A, 'loaded image parent conflicts with a file', 3)
                    child = Dir_nodes(part, parent)
                    parent.childrenDir[part] = child
                parent = child
            self.writeFileBytes(fullPath, bytes(data))
            linked.add(key)
            self.rootDir.imageFilePaths = linked
            return True
        return False

    def isSeedFile(self, path):
        if self.rootDir is None:
            return False
        fullPath, node, name, error = self.resolveFileEntry(path)
        return not error and bool(getattr(node, 'fileMetadata', {}).get(name, {}).get('seedSource', False))

    def seedFiles(self):
        loader = SimFileSeedLoader(self)
        self.seedReport = loader.load()
    def resolveFileEntry(self, path):

        if not path or "\x00" in path:
            return "", None, "", 123
        path = path.replace("/", "\\")
        if path.startswith("\\\\?\\"):
            path = path[4:]
            if any(part in (".", "..") for part in path.split("\\")):
                return path, None, "", 50
        if path.startswith("\\\\") or path.upper().startswith("UNC\\"):
            return path, None, "", 50
        if path.endswith("\\"):
            return path, None, "", 5
        currentPath = self.currentDirPath
        if currentPath.endswith(":"):
            currentPath += "\\"
        fullPath = self.resolveMountPath(path)
        drive, tail = ntpath.splitdrive(fullPath)
        if drive.casefold() != self.rootDir.name.rstrip("\\").casefold():
            return fullPath, None, "", 3
        parts = [part for part in tail.split("\\") if part]
        if not parts:
            return fullPath, None, "", 5
        if any(part.endswith((".", " ")) or any(ord(char) < 32 or char in '<>:"|?*' for char in part) for part in parts):
            return fullPath, None, "", 123
        node = self.rootDir
        for part in parts[:-1]:
            node = next((child for name, child in node.childrenDir.items() if name.casefold() == part.casefold()), None)
            if node is None:
                return fullPath, None, parts[-1], 3
        if any(name.casefold() == parts[-1].casefold() for name in node.childrenDir):
            return fullPath, None, parts[-1], 5
        fileName = next((name for name in node.files if name.casefold() == parts[-1].casefold()), parts[-1])
        return fullPath, node, fileName, 0

    def CreateUsers(self,usersDir):
        usersFolder = {}
        usersFolder.update(self.CreateNewFolder('Default',usersDir))
        usersFolder.update(self.CreateNewFolder('Public',usersDir))
        #userName derived from config
        usersFolder.update(self.CreateNewFolder('Administrator',usersDir))
        for username in self.users:
        #    username =details_dict.get(each)
        #    username = str(username)
            usersFolder.update(self.CreateNewFolder(username,usersDir))
        for each in usersFolder:
            uFolder = usersFolder.get(each)
            self.CreateUsersCommonFolders(uFolder)
        return usersFolder
    
    def CreateWindowsFolder(self,windowsDir):
        #add more folders if needed later
        windowsFolder = {}
        windowsFolder.update(self.CreateNewFolder('System32',windowsDir))
        windowsFolder.update(self.CreateNewFolder('SysWOW64',windowsDir))
        windowsFolder.update(self.CreateNewFolder('Temp',windowsDir))
        return windowsFolder
    
    def CreateUsersCommonFolders(self, user):
        for path in ('AppData/Roaming/Microsoft/Windows/Start Menu/Programs/StartUp', 'AppData/Local', 'Desktop', 'Documents', 'Downloads', 'Favorites', 'Links', 'Pictures', 'Music', 'Saved Games', 'Videos'):
            parent = user
            for part in path.split('/'):
                if part not in parent.childrenDir:
                    parent.childrenDir.update(self.CreateNewFolder(part, parent))
                parent = parent.childrenDir[part]
                
    def getFileDependencies(self,config):
        #get the inputted files from the user that the shellcode depends on
        #!!DOES NOT WORK CURRENTLY!!
        print(1)
    ################################
    ## Api Functions
    ################################

    def readFileBytes(self, path):

        if not path or "\x00" in path:
            raise FileNotFoundError(path)
        path = path.replace("/", "\\")
        if path.startswith("\\\\?\\"):
            path = path[4:]
        fullPath = self.resolveMountPath(path)
        drive, tail = ntpath.splitdrive(fullPath)
        if drive.casefold() != self.rootDir.name.rstrip("\\").casefold():
            raise FileNotFoundError(fullPath)
        parts = [part for part in tail.split("\\") if part]
        if not parts:
            raise FileNotFoundError(fullPath)
        node = self.rootDir
        for part in parts[:-1]:
            node = next((child for name, child in node.childrenDir.items() if name.casefold() == part.casefold()), None)
            if node is None:
                raise FileNotFoundError(fullPath)
        name = next((name for name in node.files if name.casefold() == parts[-1].casefold()), None)
        if name is None:
            raise FileNotFoundError(fullPath)
        _, _, data = self.readFile(node, name)
        if isinstance(data, str):
            if data == "EMPTY":
                raise ValueError("SimFileSystem has placeholder data, not file contents: " + fullPath)
            data = data.encode("utf-8", errors="surrogateescape")
        elif not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("unsupported SimFileSystem file-data type: " + type(data).__name__)
        return fullPath, bytes(data)

    def setCurrentDir(self, dirSTR: str, typePath) -> str:
        dirSTR = self.convertPath(dirSTR)

        #Absolute Path
        if (typePath != 0):
            self.currentDir = (self.getNodeAbsolute(self.rootDir,dirSTR,1))
            #create folder(s) and set the current directory
            if(self.currentDir == None):
                self.recurseCreateFolder(self.rootDir,dirSTR)
                self.currentDir = (self.getNodeAbsolute(self.rootDir,dirSTR,1))
            #return the absolute path
            path_list = []
            path_list = self.getPath(self.currentDir,path_list)
            path_list = "\\".join(path_list)
            return path_list
        # Relative Path
        else:#what does T do ?!
            t = 0
            for each in dirSTR:
                if(each == '..'):
                    t+=1
            
            if self.getNodeRelative(self.currentDir,dirSTR) is not None:
                self.currentDir = (self.getNodeRelative(self.currentDir,dirSTR))
            else:
                return ''
            
            # TODO: check if the folder does not exist, otherwise, consider creating it
            # maybe just return some error value through if it does not work instead
            path_list = []
            path_list = self.getPath(self.currentDir,path_list)
            path_list = "\\".join(path_list)
            return path_list

    def createFile(self, path, fileName, fileData='EMPTY'):
        path = self.convertPath(path)
        folderNode = self.findAndCreateFolder(path)
        print(f"[createFile] key={fileName!r} len={len(fileData)} type={type(fileData).__name__}")
        try:
            folderNode.files.update({fileName: fileData})
        except:
            hashedData = hashlib.md5(fileData)
            hashedData = hashedData.hexdigest()
            folderNode.files.update({fileName: hashedData})
        if binaryArtifacts.guestFiles is not None:
            binaryArtifacts.rememberGuestFile(folderNode, fileName)
        
    def writeFile(self,path,fileName,fileData = 'EMPTY'):
        path = self.convertPath(path)
        folderNode = self.findAndCreateFolder(path)
        folderNode.files.update({fileName:fileData})
        if binaryArtifacts.guestFiles is not None:
            binaryArtifacts.rememberGuestFile(folderNode, fileName)

    def moveFile(self,origin,destination,replace):
        #overwrite the file in the destination folder.
        if(replace == 0x1):
            origin = self.convertPath(origin)
            destination = self.convertPath(destination)
            fileName = origin[-1]
            destFileName = destination[-1]
            folderOrigin = self.findAndCreateFolder(origin[:-1])
            folderDest = self.findAndCreateFolder(destination[:-1])

            #get file data if it exists, otherwise create the file and put our sample data within it.
            fileData = folderOrigin.files.get(fileName)
            if(fileData == None):
                self.createFile(origin[:-1],fileName)
                fileData = folderOrigin.files.get(fileName)

            #if the file exists, and option 0x1 is turned on
            
            folderDest.files.update({destFileName:fileData})
            del folderOrigin.files[fileName]

        #rename the file if there is a duplicate in the dest folder
        else:
            origin = self.convertPath(origin)
            destination = self.convertPath(destination)
            fileName = origin[-1]
            destFileName = destination[-1]
            folderOrigin = self.findAndCreateFolder(origin[:-1])
            folderDest = self.findAndCreateFolder(destination[:-1])

            #check if the file exists and rename the destinationFile
            destFileName = self.checkFileDuplicate(folderDest,destFileName)


            #get file data if it exists, otherwise create the file and put our sample data within it.
            fileData = folderOrigin.files.get(fileName)
            if(fileData == None):
                self.createFile(origin[:-1],fileName)
                fileData = folderOrigin.files.get(fileName)

            folderDest.files.update({destFileName:fileData})
            del folderOrigin.files[fileName]
        
        return '\\'.join(destination), '\\'.join(origin),fileName,destFileName

    def copyFile(self, origin, destination):
        sourcePath = self.resolveMountPath(origin)
        targetPath = self.resolveMountPath(destination)
        if sourcePath.casefold() == targetPath.casefold():
            fileFailure(0xC0000043, 'cannot copy a file over itself', 32)
        sourcePath, contents = self.readFileBytes(sourcePath)
        self.writeFileBytes(targetPath, contents)
        return ntpath.basename(targetPath), ntpath.basename(sourcePath), targetPath, sourcePath

    def deleteFile(self, path, pendingOnOpen=False):
        from .handles import HandleOperationError, HandlesDict
        fullPath, folder, filename, error = self.resolveFileEntry(path)
        if error:
            raise HandleOperationError(0xC000003A, 'cannot resolve file for deletion', error)
        checkTransactionFile(folder, filename, True)
        if filename not in folder.files:
            raise HandleOperationError(0xC0000034, 'file does not exist', 2)
        if getattr(folder, 'fileAttributes', {}).get(filename, 0) & 1:
            raise HandleOperationError(0xC0000022, 'file is read-only', 5)
        if any(getattr(handle, 'fileShare', 7) & 4 == 0 and handle.data is folder and handle.name.casefold() == filename.casefold() for handle in HandlesDict.values()):
            raise HandleOperationError(0xC0000043, 'file was not shared for deletion', 32)
        from .emuSubsystems import DirectoryRecords, FileIdentity
        pending = getattr(folder, 'deleteOnCloseFiles', set())
        if filename.casefold() in pending:
            raise HandleOperationError(0xC0000056, 'file is pending deletion', 5)
        if pendingOnOpen and not getattr(folder.files, 'groups', {}).get(filename):
            held = any(h.data is folder and h.name.casefold() == filename.casefold() and h.owners for h in HandlesDict.values())
            mapped = any(obj.get('fileNode') is folder and obj.get('fileName', '').casefold() == filename.casefold() for obj in Handle.sectionObjects.values())
            if held or mapped:
                fileMetadata(folder, filename)
                folder.fileMetadata[filename]['deleteByName'] = True
                folder.deleteOnCloseFiles = pending
                pending.add(filename.casefold())
                return fullPath, filename
        FileIdentity.unlink(folder,filename)
        DirectoryRecords.changed(folder,filename,2,1)
        data = folder.files.pop(filename)
        getattr(folder, 'fileAttributes', {}).pop(filename, None)
        getattr(folder, 'fileMetadata', {}).pop(filename, None)
        self.deletedFiles.append({filename:data})
        from .. import hookAPIs
        hookAPIs.art.files_delete.append(fullPath)
        hookAPIs.art.path_artifacts.append(fullPath)
        return fullPath, filename

    def readFile(self,node,filename):
        if(filename in node.files):
            filedata = node.files.get(filename)
        else:
            filedata = 'File did not exist when shellcode tried to read'
        path = []
        path = self.getPath(node,path)
        
        return '\\'.join(path),filename, filedata

    def moveFolder(self,origin,destination,replace):
        origin = self.convertPath(origin)
        destination = self.convertPath(destination)
        folderOrigin = self.findAndCreateFolder(origin)
        folderDest = self.findAndCreateFolder(destination)
        folderOrigin.parentDir = folderDest
        return '\\'.join(destination), '\\'.join(origin)

    def internetDownloadOld(self,origin,dest):
        dest = self.convertPath(dest)
        if(len(dest) == 1):
            fileName = dest
            dest = self.convertPath(self.currentDirPath)
        else:
            fileName = dest[-1]
            dest = dest[:-1]
        # print(fileName,dest)
        #check that the user wants to download files
        conf = Configuration()
        if conf.simulatedValues_download_files:
            #move the manager to somewhere else that we can turn on and off with the config useage.
            http = urllib3.PoolManager(num_pools=1)
            r = http.request('GET',origin)
            #check the status code
            if(r.status == 200):
                hashedData = hashlib.md5(r.data)
                hashedData = hashedData.hexdigest()
                # print(len(r.data))
                self.createFile(path=dest,fileName=fileName,fileData=r.data)
            else:
                # print(r.status)
                #error retrieving the file, give them a dummy data file
                self.createFile(dest,fileName)
                hashedData = ''
        else:
            #create the file with dummy data
            # print('download is disabled')
            self.createFile(dest,fileName)
            hashedData = ''
            statusCode = ''

            
        return '\\'.join(dest),fileName,hashedData,r.status
    
    def internetDownload(self, origin, dest, response=None, writeDetail=None):
        self.internetDownloadError = 0
        self.internetDownloadMessage = ""
        directory, fileName, status = "", "", ""
        try:
            fullPath = ntpath.normpath(ntpath.join(self.currentDirPath, dest))
            directory, fileName = ntpath.split(fullPath)
            if not Configuration().simulatedValues_download_files:
                self.internetDownloadError = 5
                self.internetDownloadMessage = "internet file downloads are disabled in Configuration"
                return directory, fileName, "", status
            if response is None:
                self.internetDownloadError = 87
                self.internetDownloadMessage = "internetDownload requires an already-fetched response; fetch through the shared network backend first"
                return directory, fileName, "", status
            if not isinstance(response, dict) or "status" not in response or "body" not in response:
                raise TypeError("download response must contain status and body")
            if type(response["status"]) is not int or not 100 <= response["status"] <= 599:
                raise TypeError("download response status must be an HTTP status code")
            status, body = response["status"], response["body"]
            if not isinstance(body, (bytes, bytearray, memoryview)):
                raise TypeError("download response body must contain bytes")
            if not 200 <= status < 300:
                self.internetDownloadError = 2 if status in (404, 410) else 5 if status in (401, 403) else 12030
                self.internetDownloadMessage = "HTTP " + str(status)
                return directory, fileName, "", status
            limit = getattr(self, "internetDownloadLimit", 800 * 1024 * 1024)
            if (body.nbytes if isinstance(body, memoryview) else len(body)) > limit:
                self.internetDownloadError = 223
                self.internetDownloadMessage = "download exceeds the configured byte limit"
                return directory, fileName, "", status
            fullPath = self.writeFileBytes(dest, b"", False, True)
            directory, fileName = ntpath.split(fullPath)
            body = bytes(body)
            digest = hashlib.md5(body).hexdigest()
            self.writeFileBytes(fullPath, body, writeDetail=writeDetail)
            return directory, fileName, digest, status
        except (OSError, ValueError, TypeError) as error:
            self.internetDownloadError = 3 if isinstance(error, (FileNotFoundError, NotADirectoryError)) else 80 if isinstance(error, FileExistsError) else 5 if isinstance(error, (IsADirectoryError, PermissionError)) else 123 if isinstance(error, ValueError) else 87 if isinstance(error, TypeError) else 12030
            self.internetDownloadMessage = str(error)
            print("[FILESYSTEM DOWNLOAD FAILED]", origin, "file:", dest, self.internetDownloadError, self.internetDownloadMessage)
            print(error, traceback.format_exc())
            return directory, fileName, "", status
        except Exception as e:
            print(e, traceback.format_exc())
            raise

    
    def createInternetCachePath(self, origin=""):
        directory = ntpath.normpath(getattr(self, "internetCacheDirectory", ntpath.join(self.rootDir.name + "\\", "BEAST_UrlCache")))
        drive, tail = ntpath.splitdrive(directory)
        if drive.casefold() != self.rootDir.name.rstrip("\\").casefold():
            raise FileNotFoundError(directory)

        node = self.rootDir
        for part in (part for part in tail.split("\\") if part):
            if any(name.casefold() == part.casefold() for name in node.files):
                raise NotADirectoryError(directory)
            child = next((child for name, child in node.childrenDir.items() if name.casefold() == part.casefold()), None)
            if child is None:
                child = Dir_nodes(part, node)
                node.childrenDir[part] = child
            node = child

        baseName = urllib.parse.unquote(urllib.parse.urlsplit(origin).path.rsplit("/", 1)[-1]) if origin else ""
        baseName = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", baseName).rstrip(" .") or "download.bin"
        stem, extension = ntpath.splitext(baseName)
        stem = stem[:96].rstrip(" .") or "download"
        extension = extension[:16].rstrip(" .")

        if re.match(r"^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)", stem, re.I):
            stem = "_" + stem

        while True:
            self.internetCacheIndex = getattr(self, "internetCacheIndex", 0) + 1
            fileName = stem + "[" + str(self.internetCacheIndex) + "]" + extension
            if not any(name.casefold() == fileName.casefold() for name in node.files) and not any(name.casefold() == fileName.casefold() for name in node.childrenDir):
                return ntpath.join(directory, fileName)


    def writeFileBytes(self, path, data, failIfExists=False, validateOnly=False, writeDetail=None):

        if not path or "\x00" in path:
            raise ValueError("invalid simulated file name")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("file data must contain bytes")
        path = path.replace("/", "\\")
        if path.startswith("\\\\?\\"):
            path = path[4:]
        if path.endswith("\\"):
            raise IsADirectoryError(path)
        fullPath = ntpath.normpath(ntpath.join(self.currentDirPath, path))
        fullPath = self.resolvePathNames(fullPath)
        drive, tail = ntpath.splitdrive(fullPath)
        if drive.casefold() != self.rootDir.name.rstrip("\\").casefold():
            raise FileNotFoundError(fullPath)
        parts = [part for part in tail.split("\\") if part]
        if not parts:
            raise IsADirectoryError(fullPath)
        if any(part in (".", "..") or part.endswith((".", " ")) or any(char in part for char in '<>:"|?*') for part in parts):
            raise ValueError("invalid simulated file name: " + fullPath)
        node = self.rootDir
        for part in parts[:-1]:
            node = next((child for name, child in node.childrenDir.items() if name.casefold() == part.casefold()), None)
            if node is None:
                raise FileNotFoundError(fullPath)
        if any(name.casefold() == parts[-1].casefold() for name in node.childrenDir):
            raise IsADirectoryError(fullPath)
        name = next((name for name in node.files if name.casefold() == parts[-1].casefold()), None)
        if name is not None and failIfExists:
            raise FileExistsError(fullPath)
        if not validateOnly:
            if writeDetail is not None and name is not None:
                previous = node.files[name]
                if isinstance(previous, (bytes, bytearray)):
                    writeDetail['previousSize'] = len(previous)
                elif isinstance(previous, memoryview):
                    writeDetail['previousSize'] = previous.nbytes
                elif isinstance(previous, str) and previous != 'EMPTY':
                    writeDetail['previousSize'] = len(previous.encode('utf-8', errors='surrogateescape'))
            node.files[name if name is not None else parts[-1]] = bytes(data)
            touchFileMetadata(node, name if name is not None else parts[-1], True, name is None)
            if writeDetail is not None:
                writeDetail['disposition'] = 'created' if name is None else 'overwritten'
        return fullPath

    def findFirstFile(self,path):
        path = self.convertPath(path)
        # print(path)
        if('*' in path or '?' in path):
            print(1)
            #do search with wild cards
            #will have to use Regex searching for this to make like easier
        else:
            node = self.rootDir
            return (self.findFileRecurse(path,node))

    ################################
    ## Helper Functions
    ################################

    def pathExists(self, path: _path_type):
        if not path:
            return False
        path = self.convertPath(path)

        # Check if a folder exists at the path
        folder = self.findFolder(path)
        if folder is not None:
            return True
        
        # Check if a file exists at the path
        
        # First, check if the parent folder exists
        folder = self.findFolder(path[:-1])
        if folder is None: # If it does not exist, then the file doesn't exist either
            return False
        
        for fileName in folder.files: # Must loop through as there is no guarantee that keys will be lowercase
            if fileName.lower() == path[-1].lower():
                return True
            
        return False



    #removed auto creation mechanisms, they are still present in comments. 
    def findFileRecurse(self, path, node: Dir_nodes):
        #look for the first node in the path, unless it is the C:\ Drive
        if(self.rootDir.name in path[0]):
            path = path[1:]
        nodeToLookFor = path[0]

        
        #If the the path is the final object return the file if it is found in the directory. If it is not found, create the file and return the default file data
        if(len(path) == 1):
            for eachFile in node.files:
                if(eachFile == path[0]):
                    return node, eachFile, node.files.get(eachFile)
            #create the file
        #go through the file system and then find the file node that will contain the file
            # node.files.update({path[0]:'EMPTY'})
            # return node,path[0],node.files.get(path[0])
            return None, None, None
        
        if not node:
            return None, None, None
        
        for each in node.childrenDir:
            if(each == nodeToLookFor):
                childNode = node.childrenDir.get(each)
                return self.findFileRecurse(path[1:],childNode)
        #if the folder does not exist, create it here, along with the file needed
        # filename = path[-1]
        # node = self.recurseCreateFolder(node,path[:-1])
        # node.files.update({path[-1]:'EMPTY'})
        return None, None, None #node,filename,node.files.get(filename)

    def findFileRegex(self,path):
        print(1)

    def findAndCreateFolder(self,path):
        path = self.convertPath(path)
        if(len(path) == 1 and path[0].lower() == self.rootDir.name.lower()):
            return self.rootDir
        folder = self.findFolder(path)
        if(folder == None):
            folder = self.recurseCreateFolder(self.rootDir,path)
        return folder

    def CreateNewFolder(self, folderName: str, ParentFolder: Dir_nodes):
        return {folderName: Dir_nodes(folderName, ParentFolder)}
        
    def recurseCreateFolder(self,dirNode,path,i = 1):
        path = self.convertPath(path)
        #make sure we are not going over the path
        if(i >= len(path)):
            return dirNode
        else:
        #check if the child exists and if not create it.
            if(path[i] not in dirNode.childrenDir):
                dirNode.childrenDir.update(self.CreateNewFolder(path[i],dirNode))
                return self.recurseCreateFolder(dirNode.childrenDir.get(path[i]),path,i+1)
            else:
                return self.recurseCreateFolder(dirNode.childrenDir.get(path[i]),path,i+1)
            
    def recurseFindFolder(self, dirNode: Dir_nodes, path: _path_type, i: int = 1):
        path = self.convertPath(path)
        
        #make sure we are not going over the path
        if(i >= len(path)):
            return dirNode
        else:
        #check if the child exists and if not, none.
            if(path[i] not in dirNode.childrenDir):
                return None
            else:
                return self.recurseFindFolder(dirNode.childrenDir.get(path[i]), path, i+1)

    def getNodeAbsolute(self, dirNode: Dir_nodes, path: list[str], t: int = 0) -> Union[Dir_nodes, None]:
        #find the nth element of the path
        for eachChild in dirNode.childrenDir:
            child = dirNode.childrenDir[eachChild]

            #found part of the correct path
            if child.name.lower() == path[t].lower():
                return child if t == len(path) - 1 else self.getNodeAbsolute(child, path, t+1)
        
        return None


    def getNodeRelative(self, dirNode, path: list[str]):
        #assuming that the currentDir has been set, as a node
        if path[0] == '..':
            parent = dirNode.parentDir
            path.remove('..')
            return self.getNodeRelative(parent, path)
        #assume dir does not exist
        else:
            return self.recurseFindFolder(dirNode, path, 0)
    
    def getPath(self,dirNode,returnList):
        if(dirNode.parentDir == None):
            if("\\" in dirNode.name):
                returnList.insert(0,dirNode.name[0:-1])
            else:
                returnList.insert(0,dirNode.name)
            return returnList
        else:
            returnList.insert(0,dirNode.name)
            return self.getPath(dirNode.parentDir,returnList)
        
    def detectDuplicateFileHandles(self,node,handle):
        #on creation detect if there is a duplicate file name and then rename it accordingly append '(N)' where n is the number of times it is duplicated starting at 1
        count = 0

        for eachFile in node.files:
            if(eachFile == handle.name):
                count = count + 1
        if(count > 0):
            try:
                splitName = handle.name.split(".")
                newFileName =  splitName[0] +"("+str(count)+")."+ splitName[1]
            except:
                newFileName =  handle.name +"("+str(count)+")"
                
            return newFileName
        else:
            return handle.name

    def checkFileDuplicate(self,node,fileName):
        #on creation detect if there is a duplicate file name and then rename it accordingly append '(N)' where n is the number of times it is duplicated starting at 1
        count = 0

        for eachFile in node.files:
            if(eachFile == fileName):
                count = count + 1
        if(count > 0):
            try:
                splitName = fileName.split(".")
                newFileName =  splitName[0] +"("+str(count)+")."+ splitName[1]
            except:
                newFileName =  fileName +"("+str(count)+")"
                
            return newFileName
        else:
            return fileName

    def findFolder(self, path: _path_type):
        path = self.convertPath(path)
        if not path:
            return self.currentDir
        if path[0] == '..':
            return self.getNodeRelative(self.currentDir, path)
        elif path[0] == '.':
            return self.getNodeRelative(self.currentDir, path)
        else:
            return self.getNodeAbsolute(self.rootDir, path, 1)
        
    def convertPath(self, path: _path_type) -> list[str]:
        if isinstance(path,str):
            #normalize a path to oly be a single \,( \\ -> \, / -> \ )
            if('/' in path):
                pathSplit = path.split('/')
            elif('\\\\' in path):
                pathSplit = path.split('\\\\')
            else:
                pathSplit = path.split('\\')
        else:
            pathSplit = path
        for each in pathSplit:
            if (each == ''):
                pathSplit.remove(each)
        return pathSplit

    def fileOrFolder(self,path):
        REGEX = Artifacts_regex()
        REGEX.initializeRegex()
        if re.search(REGEX.find_totalFiles,path):
            return 1
        else:
            return 0
    
    def countDuplicateFiles(self, node, filename):
        count = 1
        for each in node.files:
            if(each == filename):
                count = count + 1
        return count



    def altFileName(self, filename, node):
        return self.shortName(node, filename)


    ################################
    ## Output Functions
    ################################
    def printALL(self, dirNode: Dir_nodes, indent = 0):
        if(indent == 0):
            print(self.rootDir.name)
            if(len(self.rootDir.files) != 0):
                print("*F*"+str(self.rootDir.files))
            indent+=1
        for each in dirNode.childrenDir:
            print(('  ')*indent+each)
            child = dirNode.childrenDir.get(each)
            if(len(child.files) != 0):
                for files in child.files:
                    print((' '*indent+"*F*"+str(child.files)))
            self.printALL(child,indent+1)

    def outputFilesCreated(self,config):
        #check if output is enabled or not.
        print(1)
        #output the files to the output directory given in the config


def ensureImageSearchParent(em, directory):
    from ... import peInfo
    process = getattr(em, 'process', None)
    modules = getattr(process, 'peDict', {}) if process is not None else peInfo.peDict
    filesystem = fileSystemFor(em)
    target = ntpath.normcase(ntpath.normpath(fileFullPath(em, directory)))
    candidates = []
    startup = getattr(process, 'startup', {}) if process is not None else {}
    if startup.get('imagePath'):
        candidates.append(startup['imagePath'])
    if process is None or getattr(getattr(process, 'execution', None), 'primary', False):
        candidates.append(getattr(st, 'fullPath', ''))
    for info in modules.values():
        name = ntpath.basename(str(getattr(info, 'peName', '') or getattr(info, 'modName', '')))
        for field in ('path', 'absPath'):
            value = str(getattr(info, field, '') or '')
            if value:
                candidates.append(ntpath.join(value, name) if name and ntpath.basename(value).casefold() != name.casefold() else value)
    seen = set()
    for path in candidates:
        if not path:
            continue
        path = fileFullPath(em, path)
        key = ntpath.normcase(ntpath.normpath(path))
        if key in seen or ntpath.dirname(key) != target:
            continue
        seen.add(key)
        filesystem.ensureImageFile(em, path)


def transactionRegistry():
	from beast.beast.DLLs import hookAPIs
	root = hookAPIs.SimFileSystem.rootDir
	if not hasattr(root, 'transactions'):
		root.transactions = {}
		root.transactionLocks = {}
	return root

def transactionAccess(access):
	access &= 0xFFFFFFFF
	for generic, specific in ((0x80000000, 0x120001), (0x40000000, 0x12007E), (0x20000000, 0x120018), (0x10000000, 0x1F007F), (0x02000000, 0x1F007F)):
		if access & generic:
			access = access & ~generic | specific
	if not access or access & ~0x1F007F:
		raise HandleOperationError(0xC0000022, 'invalid transaction access', 5)
	return access

def createTransactionHandle(transaction, access, inherit=False):
	from .handles import Handle, HandleType, handleAccessNames
	access = transactionAccess(access)
	handle = Handle(HandleType.Transaction, data=transaction, name=transaction['description'] or 'Transaction')
	handle.grantedAccess = access
	handle.inherit = bool(inherit)
	handle.validAccess = 0x1F007F
	handle.genericAccess = {0x80000000: 0x120001, 0x40000000: 0x12007E, 0x20000000: 0x120018, 0x10000000: 0x1F007F, 0x02000000: 0x1F007F}
	handle.accessNames = {**handleAccessNames, 1: 'TRANSACTION_QUERY_INFORMATION', 2: 'TRANSACTION_SET_INFORMATION', 4: 'TRANSACTION_ENLIST', 8: 'TRANSACTION_COMMIT', 16: 'TRANSACTION_ROLLBACK', 32: 'TRANSACTION_PROPAGATE', 64: 'TRANSACTION_RIGHT_RESERVED1'}
	handle.onClose = releaseTransactionHandle
	handle.onDuplicate = retainTransactionHandle
	retainTransactionHandle(handle)
	return handle

def retainTransactionHandle(handle):
	handle.data['handles'].add(handle.value)

def releaseTransactionHandle(handle):
	transaction = handle.data
	transaction['handles'].discard(handle.value)
	if not transaction['handles']:
		if transaction['state'] == 'active':
			endFileTransaction(transaction, False, 'lastHandleClosed')
		transaction['registry'].transactions.pop(transaction['uow'], None)

def createFileTransaction(em, access, inherit, options, isolation, isolationFlags, timeout, description, uow=None, name=None):
	from .handles import HandleOperationError
	access = transactionAccess(access)
	if options & ~1 or isolation or isolationFlags:
		raise HandleOperationError(0xC000000D, 'invalid transaction options or reserved isolation values', 87)
	if len(description.encode('utf-16le')) > 128:
		raise HandleOperationError(0xC000000D, 'transaction description exceeds 64 UTF-16 characters', 87)
	root = transactionRegistry()
	uow = uow or uuid.uuid4().bytes_le
	if uow in root.transactions or name and any(item['name'] == name for item in root.transactions.values()):
		raise HandleOperationError(0xC0000035, 'transaction identifier already exists', 183)
	transaction = {'kind': 'transaction', 'registry': root, 'uow': uow, 'name': name, 'description': description, 'state': 'active', 'handles': set(), 'versions': {}, 'directories': [], 'em': em, 'deadline': None if timeout is None else em.currentTimeMs() + timeout}
	from .. import hookAPIs
	from .sharem_artifacts import FileTransactionArtifacts
	handle = createTransactionHandle(transaction, access, inherit)
	transaction['artifacts'] = FileTransactionArtifacts(hookAPIs.art, str(uuid.UUID(bytes_le=uow)), description)
	root.transactions[uow] = transaction
	return handle

def getFileTransaction(value, access=0, active=True):
	from .handles import getHandle, HandleType, HandleOperationError
	handle = getHandle(value)
	if handle.type != HandleType.Transaction or not isinstance(handle.data, dict) or handle.data.get('kind') != 'transaction':
		raise HandleOperationError(0xC0000024, 'handle is not a transaction', 6)
	if access & ~handle.grantedAccess:
		raise HandleOperationError(0xC0000022, 'transaction handle lacks required access', 5)
	transaction = handle.data
	if active:
		checkFileTransaction(transaction)
	return transaction

def checkFileTransaction(transaction):
	from .handles import HandleOperationError
	if transaction['state'] == 'active' and transaction['deadline'] is not None and transaction['em'].currentTimeMs() >= transaction['deadline']:
		endFileTransaction(transaction, False, 'timeout')
	if transaction['state'] != 'active':
		raise HandleOperationError(0xC0190003, 'transaction is no longer active', 6701)
def transactionFileNode(node, name, transaction=None, writing=False):
	from .handles import HandleOperationError
	from beast.beast.DLLs import hookAPIs
	if transaction is None and hookAPIs.SimFileSystem.rootDir is None:
		return node, name
	root = transactionRegistry()
	key = (id(node), name.casefold())
	owner = root.transactionLocks.get(key)
	if owner is not None:
		try:
			checkFileTransaction(owner)
		except HandleOperationError:
			owner = None
	if writing and owner is not None and owner is not transaction:
		raise HandleOperationError(0xC0190001, 'file is locked by another transaction', 6800)
	if transaction is None:
		return node, name
	checkFileTransaction(transaction)
	version = transaction['versions'].get(key)
	if version is None:
		shadow = Dir_nodes(node.name, node.parentDir)
		exists = name in node.files
		data = node.files.get(name)
		if isinstance(data, (bytearray, memoryview)):
			data = bytes(data)
		if exists:
			shadow.files[name] = data
		shadow.fileAttributes = {name: getattr(node, 'fileAttributes', {}).get(name, 0x80)}
		if exists:
			fileMetadata(node, name)
		shadow.fileMetadata = {name: dict(node.fileMetadata[name])} if exists else {}
		version = {'transaction': transaction, 'node': node, 'name': name, 'shadow': shadow, 'exists': exists, 'before': data, 'attributes': shadow.fileAttributes[name], 'dirty': False, 'key': key, 'deleted': False}
		shadow.transactionVersion = version
		transaction['versions'][key] = version
	if not version['dirty'] and root.transactionLocks.get(key) is not transaction:
		version['exists'] = name in node.files
		version['before'] = node.files.get(name)
		version['attributes'] = getattr(node, 'fileAttributes', {}).get(name, 0x80)
		version['shadow'].fileAttributes[name] = version['attributes']
		if version['exists']:
			fileMetadata(node, name)
			version['shadow'].fileMetadata[name] = dict(node.fileMetadata[name])
		if version['exists']:
			version['shadow'].files[name] = node.files[name]
		else:
			version['shadow'].files.pop(name, None)
	if writing:
		if not version['dirty']:
			metadata = version['shadow'].fileMetadata.get(name, {})
			if 'sparseClusters' in metadata:
				metadata['sparseClusters'] = set(metadata['sparseClusters'])
		root.transactionLocks[key] = transaction
	return version['shadow'], version['name']

def checkTransactionFile(node, name, writing=False):
	from .handles import HandleOperationError
	version = getattr(node, 'transactionVersion', None)
	if version is not None:
		transaction = version['transaction']
		try:
			checkFileTransaction(transaction)
		except HandleOperationError as error:
			raise HandleOperationError(0xC0190028, 'transacted file handle is no longer valid', 6815) from error
		transactionFileNode(version['node'], version['name'], transaction, writing)
		if getattr(node, 'transactionReadSnapshot', False) and (version['dirty'] or transaction['registry'].transactionLocks.get(version['key']) is transaction):
			node.files[name] = version['shadow'].files[name]
			node.fileMetadata[name] = dict(version['shadow'].fileMetadata[name])
		if writing:
			version['dirty'] = True
		return
	transactionFileNode(node, name, None, writing)

def endFileTransaction(transaction, commit, automatic=False):
	from .handles import HandleOperationError, Handle, HandlesDict
	if transaction['state'] != 'active':
		raise HandleOperationError(0xC0190016 if transaction['state'] == 'committed' else 0xC0190015, 'transaction has already completed', 6705 if transaction['state'] == 'committed' else 6704)
	registryKeys = transaction.get('registryKeys')
	registryChanges = registryKeys.changes() if commit and registryKeys else ()
	versions = list(transaction['versions'].values())
	if not automatic:
		for section in Handle.sectionObjects.values():
			version = getattr(section.get('fileNode'), 'transactionVersion', None)
			if version and version['transaction'] is transaction and not section.get('imageInfo') and (section['handles'] or section['viewCount']):
				raise HandleOperationError(0xC0000243, 'flush and close transacted data mappings before completing the transaction', 1224)
	if commit:
		for version in versions:
			if not version['dirty']:
				continue
			node, name = version['node'], version['name']
			if (name in node.files) != version['exists'] or node.files.get(name) != version['before'] or getattr(node, 'fileAttributes', {}).get(name, 0x80) != version['attributes']:
				raise HandleOperationError(0xC0190001, 'committed file changed during transaction', 6800)
			if version['deleted'] and any(getattr(handle.data, 'transactionVersion', None) is version and handle.owners for handle in HandlesDict.values()):
				raise HandleOperationError(0xC0000043, 'close file handles before committing a transactional deletion', 32)
		for node, name, directory in transaction['directories']:
			liveChildren = any(v['node'] is directory and v['dirty'] and not v['deleted'] for v in versions)
			if node.childrenDir.get(name) is not directory or directory.childrenDir or liveChildren or any(not transaction['versions'].get((id(directory), item.casefold()), {}).get('deleted') for item in directory.files):
				raise HandleOperationError(0xC0000101, 'directory is not empty at commit', 145)
		directoryChanges = []
		for directory, entry in transaction.get('directoryMetadata', {}).items():
			before = entry['before']
			after = fileMetadata(entry['shadow'], '', True)
			current = fileMetadata(directory, '', True)
			changes = {field: after[field] for field in ('creation', 'access', 'write', 'change', 'attributes') if before[field] != after[field]}
			if any(current[field] != before[field] for field in changes):
				raise HandleOperationError(0xC0190001, 'directory metadata changed during transaction', 6800)
			directoryChanges.append((directory, changes))
		for version in versions:
			if not version['dirty']:
				continue
			node, name, shadow = version['node'], version['name'], version['shadow']
			if version['deleted']:
				node.files.pop(name, None)
				getattr(node, 'fileAttributes', {}).pop(name, None)
				getattr(node, 'fileMetadata', {}).pop(name, None)
			else:
				node.files[name] = shadow.files[name]
				if binaryArtifacts.guestFiles is not None:
					binaryArtifacts.rememberGuestFile(node, name)
				if not hasattr(node, 'fileAttributes'):
					node.fileAttributes = {}
				node.fileAttributes[name] = shadow.fileAttributes.get(name, 0x80)
				if not hasattr(node, 'fileMetadata'):
					node.fileMetadata = {}
				if name in getattr(shadow, 'fileMetadata', {}):
					node.fileMetadata[name] = dict(shadow.fileMetadata[name])
		for directory, changes in directoryChanges:
			if 'attributes' in changes:
				directory.directoryAttributes = changes.pop('attributes')
			directory.fileMetadata[''].update(changes)
		for node, name, directory in transaction['directories']:
			node.childrenDir.pop(name)
	if registryKeys:
		registryKeys.finish(commit, registryChanges, automatic or 'explicit')
	transaction['state'] = 'committed' if commit else 'aborted'
	for key in list(transaction['registry'].transactionLocks):
		if transaction['registry'].transactionLocks[key] is transaction:
			del transaction['registry'].transactionLocks[key]
	transaction['artifacts'].finish(commit, automatic or 'explicit')
	return 0

def deleteTransactionFile(path, transaction, validateOnly=False, moving=False):
	from beast.beast.DLLs import hookAPIs
	from .handles import HandleOperationError, HandlesDict
	fullPath, node, name, error = hookAPIs.SimFileSystem.resolveFileEntry(path)
	if error:
		raise HandleOperationError(0xC000003A, 'cannot resolve transacted file', error)
	shadow, name = transactionFileNode(node, name, transaction)
	if name not in shadow.files or shadow.transactionVersion['deleted']:
		raise HandleOperationError(0xC0000034, 'transacted file does not exist', 2)
	if shadow.fileAttributes.get(name, 0) & 1:
		raise HandleOperationError(0xC0000022, 'transacted file is read-only', 5)
	if any(getattr(handle, 'fileShare', 7) & 4 == 0 and getattr(handle.data, 'transactionVersion', {}).get('node', handle.data) is node and handle.name.casefold() == name.casefold() for handle in HandlesDict.values()):
		raise HandleOperationError(0xC0000043, 'file was not shared for deletion', 32)
	owner = transaction['registry'].transactionLocks.get(shadow.transactionVersion['key'])
	if owner is not None and owner is not transaction:
		raise HandleOperationError(0xC0190001, 'file is locked by another transaction', 6800)
	if validateOnly:
		return 1
	transactionFileNode(node, name, transaction, True)
	shadow.transactionVersion['dirty'] = True
	shadow.transactionVersion['deleted'] = True
	if not moving:
		transaction['artifacts'].namespace('delete', fullPath, node, name, shadow)
	return 1

def moveTransactionFile(source, destination, flags, transaction):
	from beast.beast.DLLs import hookAPIs
	from .handles import HandleOperationError
	if flags & ~9:
		raise HandleOperationError(0xC00000BB, 'only same-volume file moves and MOVEFILE_REPLACE_EXISTING/WRITE_THROUGH are supported', 50)
	fullPath, node, name, error = hookAPIs.SimFileSystem.resolveFileEntry(source)
	if error:
		raise HandleOperationError(0xC000003A, 'cannot resolve move source', error)
	shadow, name = transactionFileNode(node, name, transaction)
	if name not in shadow.files or shadow.transactionVersion['deleted']:
		raise HandleOperationError(0xC0000034, 'move source does not exist', 2)
	path, target, targetName, error = hookAPIs.SimFileSystem.resolveFileEntry(destination)
	if error:
		raise HandleOperationError(0xC000003A, 'cannot resolve move destination', error)
	if node is target and name.casefold() == targetName.casefold():
		return 1
	targetShadow, targetName = transactionFileNode(target, targetName, transaction)
	replacing = targetName in targetShadow.files and not targetShadow.transactionVersion['deleted']
	if replacing:
		if not flags & 1:
			raise HandleOperationError(0xC0000035, 'move destination already exists', 183)
		deleteTransactionFile(destination, transaction, True)
	owner = transaction['registry'].transactionLocks.get(targetShadow.transactionVersion['key'])
	if owner is not None and owner is not transaction:
		raise HandleOperationError(0xC0190001, 'move destination is locked by another transaction', 6800)
	deleteTransactionFile(source, transaction, moving=True)
	transactionFileNode(target, targetName, transaction, True)
	targetShadow.files[targetName] = shadow.files[name]
	targetShadow.fileAttributes[targetName] = shadow.fileAttributes.get(name, 0x80)
	targetShadow.transactionVersion['dirty'] = True
	targetShadow.transactionVersion['deleted'] = False
	fileMetadata(shadow, name)
	targetShadow.fileMetadata[targetName] = dict(shadow.fileMetadata[name])
	transaction['artifacts'].namespace('move', fullPath, node, name, shadow, path, (target, targetName, targetShadow, False), replacing)
	return 1

def removeTransactionDirectory(path, transaction):
	from .handles import HandleOperationError
	checkFileTransaction(transaction)
	fullPath, parent, name, directory = resolveTransactionDirectory(path)
	if parent is None:
		raise HandleOperationError(0xC0000022, 'root directory cannot be removed', 5)
	if directory.childrenDir or any(not transaction['versions'].get((id(directory), item.casefold()), {}).get('deleted') for item in directory.files):
		raise HandleOperationError(0xC0000101, 'directory is not empty', 145)
	if (parent, name, directory) not in transaction['directories']:
		transaction['directories'].append((parent, name, directory))
		transaction['artifacts'].namespace('removeDirectory', fullPath, parent, name, directory)
	return 1

def resolveTransactionDirectory(path):
	from beast.beast.DLLs import hookAPIs
	from .handles import HandleOperationError
	fs = hookAPIs.SimFileSystem
	fullPath = ntpath.normpath(ntpath.join(fs.currentDirPath, path))
	drive, tail = ntpath.splitdrive(fullPath)
	if drive.casefold() != fs.rootDir.name.rstrip('\\').casefold():
		raise HandleOperationError(0xC000003A, 'directory drive is not present', 3)
	node = fs.rootDir
	parent = None
	name = ''
	for component in (item for item in tail.split('\\') if item):
		name = next((item for item in node.childrenDir if item.casefold() == component.casefold()), None)
		if name is None:
			raise HandleOperationError(0xC000003A, 'directory does not exist', 3)
		parent, node = node, node.childrenDir[name]
	return fullPath, parent, name, node


def fileFailure(status, message, winError):
    from .handles import HandleOperationError
    raise HandleOperationError(status, message, winError)

def fileSystemFor(em):
    from beast.beast.DLLs import hookAPIs
    runtime = getattr(getattr(em, 'process', None), 'execution', None)
    filesystem = hookAPIs.SimFileSystem if getattr(runtime, 'primary', False) else getattr(runtime, 'fileSystem', hookAPIs.SimFileSystem)
    if filesystem.rootDir is not None:
        filesystem.rootDir.fileTimeSource = em.currentFileTime
    return filesystem

# def fileSystemFor(em):
#     from beast.beast.DLLs import hookAPIs
#     runtime = getattr(getattr(em, 'process', None), 'execution', None)
#     return hookAPIs.SimFileSystem if getattr(runtime, 'primary', False) else getattr(runtime, 'fileSystem', hookAPIs.SimFileSystem)
def resolveGuestFileName(uc, em, path, opening=False):
    fs = fileSystemFor(em)
    if getattr(fs,'dosLinks',None) or getattr(fs,'detachedVolumeRoots',None) or path.lower().startswith(('\\\\?\\volume{', '\\device\\harddiskvolume', '\\dosdevices\\', '\\??\\')):
        from .emuSubsystems import FileSupport
        return FileSupport(uc,em).expandDevice(path,opening)
    return path

def fileFullPath(em, path, expanded=False):
    import ntpath
    fs = fileSystemFor(em)
    if fs.rootDir is None or not path or '\0' in path:
        fileFailure(0xC0000033, 'invalid simulated pathname', 123)
    if not expanded:
        path = resolveGuestFileName(None,em,path)
    path = path.replace('/', '\\')
    for prefix in ('\\\\?\\', '\\??\\', '\\DosDevices\\'):
        if path.startswith(prefix):
            path = path[len(prefix):]
            break
    if path.startswith('\\\\'):
        fileFailure(0xC00000BB, 'UNC shares are not modeled', 50)
    fullPath = fs.resolveMountPath(path) 
    drive, tail = ntpath.splitdrive(fullPath)
    if drive.casefold() != fs.rootDir.name.rstrip('\\').casefold():
        fileFailure(0xC000003A, 'drive is not present', 3)
    if any(any(ord(char) < 32 or char in '<>:"|?*' for char in part) for part in tail.split('\\') if part):
        fileFailure(0xC0000033, 'invalid pathname component', 123)
    return drive.upper() + (tail or '\\')

def fileEntry(em, path, transaction=None, expanded=False):
    import ntpath
    fullPath = fileFullPath(em, path, expanded)
    filesystem = fileSystemFor(em)
    filesystem.ensureImageFile(em, fullPath)
    node = filesystem.rootDir
    parts = [part for part in ntpath.splitdrive(fullPath)[1].split('\\') if part]
    if transaction is not None:
        checkFileTransaction(transaction)
    for index, part in enumerate(parts):
        directoryName = next((name for name in node.childrenDir if name.casefold() == part.casefold()), None)
        if directoryName is not None:
            if transaction is not None and any(parent is node and name == directoryName for parent, name, directory in transaction['directories']):
                fileFailure(0xC000003A, 'directory was removed in this transaction', 3)
            node = node.childrenDir[directoryName]
            continue
        if index != len(parts) - 1:
            fileFailure(0xC000003A, 'parent directory does not exist', 3)
        names = list(node.files)
        if transaction is not None:
            names.extend(version['name'] for version in transaction['versions'].values() if version['node'] is node)
        name = next((name for name in names if name.casefold() == part.casefold()), part)
        node, name = transactionFileNode(node, name, transaction)
        if name not in node.files or getattr(node, 'transactionVersion', {}).get('deleted'):
            fileFailure(0xC0000034, 'file does not exist', 2)
        return fullPath, node, name, False
    return fullPath, node, '', True

def fileClock(node=None):
    if node is not None:
        while node.parentDir is not None:
            node = node.parentDir
        source = getattr(node, 'fileTimeSource', None)
        if source is not None:
            return source()
    import time
    return time.time_ns() // 100 + 116444736000000000
    
def applyFileTimes(value, changes):
    handle, node, name, directory = fileHandleEntry(value, 0x100)
    if not directory:
        checkTransactionFile(node, name, True)
    fileMetadata(node, name, directory)
    node.fileMetadata[name].update(changes)
    node.fileMetadata[name]['change'] = fileClock()
    return 1


def setFileTimes(uc, em, value, creation, access, write):
    from beast.beast import processThreads
    handle, node, name, directory = fileHandleEntry(value, 0x100)
    changes = {}
    for address, key in ((creation, 'creation'), (access, 'access'), (write, 'write')):
        if address:
            processThreads.checkThreadBuffer(uc, em, address, 8, 1)
            stamp = int.from_bytes(uc.mem_read(address, 8), 'little')
            if stamp not in (0, 0xFFFFFFFFFFFFFFFF):
                changes[key] = stamp
            elif stamp == 0xFFFFFFFFFFFFFFFF:
                setattr(handle, 'preserve' + key.title() + 'Time', True)
    return applyFileTimes(value, changes)


def fileMetadata(node, name='', directory=False):
    if not hasattr(node, 'fileMetadata'):
        node.fileMetadata = {}
    key = '' if directory else name
    if key not in node.fileMetadata:
        root = node
        while root.parentDir is not None:
            root = root.parentDir
        root.nextFileId = getattr(root, 'nextFileId', 15) + 1
        stamp = fileClock(node)
        node.fileMetadata[key] = {'id': root.nextFileId, 'creation': stamp, 'access': stamp, 'write': stamp, 'change': stamp}
    result = dict(node.fileMetadata[key])
    result['attributes'] = (getattr(node, 'directoryAttributes', 0x10) | 0x10) if directory else getattr(node, 'fileAttributes', {}).get(name, 0x80)
    data = node.files.get(name, b'') if not directory else b''
    result['size'] = len(data.encode('utf-8', errors='surrogateescape')) if isinstance(data, str) and data != 'EMPTY' else 0 if data == 'EMPTY' else len(data)
    result['allocation'] = (result['size'] + 4095) & ~4095
    result['links'] = len(getattr(node.files, 'groups', {}).get(name, (None,)))
    if 'sparseClusters' in result:
        result['allocation'] = 4096 * len(result['sparseClusters'])
    result['directory'] = directory
    return result

def touchFileMetadata(node, name, writing=False, created=False):
    fileMetadata(node, name)
    stamp = fileClock(node)
    metadata = node.fileMetadata[name]
    if created:
        metadata['creation'] = stamp
        metadata['access'] = stamp
    if writing:
        metadata.pop('cachedSigning', None)
        if binaryArtifacts.guestFiles is not None:
            binaryArtifacts.rememberGuestFile(node, name)
        metadata['write'] = stamp
        metadata['change'] = stamp
    else:
        metadata['access'] = stamp
    from .emuSubsystems import DirectoryRecords
    DirectoryRecords.changed(node, name, 1 if created else 3, 1 if created else 24 if writing else 32)

def fileHandleEntry(value, required=0):
    from .handles import getHandle, HandleType, mapHandleAccess
    handle = getHandle(value)
    if handle.type not in (HandleType.CreateFileA, HandleType.CreateFileW, HandleType.CreateFile2) or getattr(handle, 'fileDevice', ''):
        fileFailure(0xC0000008, 'operation requires a disk file or directory handle', 6)
    if required & ~mapHandleAccess(handle, getattr(handle, 'grantedAccess', getattr(handle, 'fileAccess', 0))):
        fileFailure(0xC0000022, 'file handle lacks required access', 5)
    directory = getattr(handle, 'fileDirectory', False)
    if not directory:
        if not hasattr(handle.data, 'files') or handle.name not in handle.data.files:
            fileFailure(0xC0000008, 'file handle has no backing file', 6)
        checkTransactionFile(handle.data, handle.name)
    elif getattr(handle, 'fileTransaction', None) is not None:
        checkFileTransaction(handle.fileTransaction)
        if required in (0, 8, 0x10, 0x80, 0x100):
            transaction = handle.fileTransaction
            versions = transaction.setdefault('directoryMetadata', {})
            node = handle.data
            entry = versions.get(node)
            if entry is None:
                before = fileMetadata(node, '', True)
                shadow = Dir_nodes(node.name, node.parentDir)
                shadow.fileMetadata = {'': dict(node.fileMetadata[''])}
                shadow.directoryAttributes = before['attributes']
                entry = {'transaction': transaction, 'node': node.parentDir, 'name': node.name, 'shadow': shadow, 'before': before}
                shadow.transactionVersion = entry
                versions[node] = entry
            return handle, entry['shadow'], '', True
    return handle, handle.data, '' if directory else handle.name, directory

def fileWildcard(name, pattern, sensitive=False):
    if not sensitive:
        name, pattern = name.upper(), pattern.upper()
    if pattern == '*.*':
        pattern = '*'
    states = {(0, 0)}
    seen = set()
    while states:
        i, j = states.pop()
        if (i, j) in seen:
            continue
        seen.add((i, j))
        if i == len(pattern):
            if j == len(name):
                return True
            continue
        char = pattern[i]
        if char in '*<':
            states.add((i + 1, j))
            if j < len(name) and (char == '*' or name[j] != '.' or '.' in name[j + 1:]):
                states.add((i, j + 1))
        elif char in '?>':
            if j == len(name) or name[j] == '.':
                states.add((i + 1, j))
            elif j < len(name):
                states.add((i + 1, j + 1))
        elif char == '"':
            if j == len(name):
                states.add((i + 1, j))
            elif name[j] == '.':
                states.add((i + 1, j + 1))
        elif j < len(name) and char == name[j]:
            states.add((i + 1, j + 1))
        elif char == '.' and j == len(name) and all(item == '*' for item in pattern[i + 1:]):
            states.add((len(pattern), j))
    return False

def fileDirectoryEntries(node, pattern='*', transaction=None, sensitive=False, directoriesOnly=False):
    if transaction is not None:
        checkFileTransaction(transaction)
    rows = []
    if node.parentDir is not None:
        rows.extend([('.', node, '', True), ('..', node.parentDir, '', True)])
    rows.extend((name, child, '', True) for name, child in node.childrenDir.items() if transaction is None or not any(parent is node and removed == name for parent, removed, directory in transaction['directories']))
    names = list(node.files)
    if transaction is not None:
        names.extend(version['name'] for version in transaction['versions'].values() if version['node'] is node and version['name'] not in names)
    if not directoriesOnly:
        for name in names:
            view, leaf = transactionFileNode(node, name, transaction)
            if leaf in view.files and not getattr(view, 'transactionVersion', {}).get('deleted'):
                rows.append((name, view, leaf, False))
    return [(name, view, leaf, directory) for name, view, leaf, directory in rows if fileWildcard(name, pattern, sensitive)]




def fileAttributeBytes(metadata):
    size = metadata['size']
    return struct.pack('<IQQQII', metadata['attributes'], metadata['creation'], metadata['access'], metadata['write'], size >> 32, size & 0xFFFFFFFF)

def fileFindBytes(row, wide, basic=False):
    from beast.beast.DLLs import hookAPIs
    name, node, leaf, directory = row
    metadata = fileMetadata(node, leaf, directory)
    encoding = 'utf-16-le' if wide else hookAPIs._codepage_to_python_enc(0)
    capacity = 520 if wide else 260
    text = (name + '\0').encode(encoding, errors='replace')
    if len(text) > capacity:
        fileFailure(0xC0000106, 'directory entry exceeds WIN32_FIND_DATA filename capacity', 206)
    return fileAttributeBytes(metadata) + bytes(8) + text.ljust(capacity, b'\0') + bytes(28 if wide else 14) + (b'' if wide else bytes(2))

def findFirstFile(uc, em, pathAddress, output, wide, level=0, search=0, searchFilter=0, flags=0, transactionValue=0):
    from beast.beast.DLLs import hookAPIs
    from beast.beast import processThreads
    path = readSimFilePath(uc, pathAddress, wide) if pathAddress else ''
    if not path or path.endswith(('\\', '/')) or level not in (0, 1) or search not in (0, 1) or searchFilter or flags & ~7:
        fileFailure(0xC000000D, 'invalid directory search parameters', 87)
    if flags & 4:
        fileFailure(0xC00000BB, 'on-disk-only enumeration is not modeled', 50)
    directoryPath, pattern = ntpath.split(path.replace('/', '\\'))
    transaction = getFileTransaction(transactionValue, 1) if transactionValue else None
    ensureImageSearchParent(em, directoryPath or '.')
    fullPath, node, leaf, directory = fileEntry(em, directoryPath or '.', transaction)
    if not directory:
        fileFailure(0xC0000103, 'search parent is not a directory', 267)
    processThreads.checkThreadBuffer(uc, em, output, 592 if wide else 320)
    rows = fileDirectoryEntries(node, pattern, transaction, bool(flags & 1), search == 1)
    if not rows:
        fileFailure(0xC0000034, 'no files match the search', 2)
    payload = fileFindBytes(rows[0], wide, level == 1)
    handle = Handle(HandleType.FindFile, data={'rows': rows, 'index': 1, 'basic': level == 1, 'transaction': transaction}, name=pattern, path=fullPath)
    uc.mem_write(output, payload)
    return handle.value

def findNextFile(uc, em, value, output, wide):
    from .handles import getHandle
    from beast.beast import processThreads
    handle = getHandle(value)
    if handle.type != HandleType.FindFile:
        fileFailure(0xC0000008, 'not a directory search handle', 6)
    processThreads.checkThreadBuffer(uc, em, output, 592 if wide else 320)
    cursor = handle.data
    if cursor['transaction'] is not None:
        checkFileTransaction(cursor['transaction'])
    if cursor['index'] >= len(cursor['rows']):
        fileFailure(0x80000006, 'no more files', 18)
    payload = fileFindBytes(cursor['rows'][cursor['index']], wide, cursor['basic'])
    uc.mem_write(output, payload)
    cursor['index'] += 1
    return 1

def findClose(uc, em, value):
    from .handles import getHandle
    handle = getHandle(value)
    if handle.type not in (HandleType.FindFile, HandleType.FileLinkEnumeration) or not handle.relinquishHandle():
        fileFailure(0xC0000008, 'invalid directory search handle', 6)
    return 1

def queryFileAttributes(uc, em, pathAddress, wide, output=0, level=None):
    from beast.beast.DLLs import hookAPIs
    from beast.beast import processThreads
    if level is not None and level != 0:
        fileFailure(0xC0000003, 'invalid file attribute information level', 87)
    path = readSimFilePath(uc, pathAddress, wide) if pathAddress else ''
    from .emuSubsystems import NativeFileProbes
    metadata = NativeFileProbes(uc, em).metadata(path)
    if level is None:
        return metadata['attributes']
    processThreads.checkThreadBuffer(uc, em, output, 36)
    uc.mem_write(output, fileAttributeBytes(metadata))
    return 1

def setFileAttributes(uc, em, pathAddress, attributes, wide):
    from beast.beast.DLLs import hookAPIs
    fullPath, node, name, directory = fileEntry(em, readSimFilePath(uc, pathAddress, wide) if pathAddress else '')
    if attributes & ~0x71B7:
        fileFailure(0xC000000D, 'unsupported file attribute bits', 87)
    before = fileMetadata(node, name, directory)
    encrypted = bool(before.get('efsUser'))
    attributes &= 0x31A7
    attributes = ((attributes & ~0x80) | (0x4000 if encrypted else 0)) or 0x80
    if directory:
        node.directoryAttributes = (attributes & ~0x80) | 0x10
    else:
        checkTransactionFile(node, name, True)
        if not hasattr(node, 'fileAttributes'):
            node.fileAttributes = {}
        node.fileAttributes[name] = attributes
    hookAPIs.art.recordMetadata(fullPath, directory, before, {'attributes': node.directoryAttributes if directory else attributes})
    node.fileMetadata[name]['change'] = fileClock(node)
    from .emuSubsystems import DirectoryRecords
    if not directory or node.parentDir:
        DirectoryRecords.changed(node.parentDir if directory else node,node.name if directory else name,3,4)
    return 1

def queryFileTimes(uc, em, value, creation, access, write):
    from beast.beast import processThreads
    handle, node, name, directory = fileHandleEntry(value, 0x80)
    metadata = fileMetadata(node, name, directory)
    for address in (creation, access, write):
        if address:
            processThreads.checkThreadBuffer(uc, em, address, 8)
    for address, key in ((creation, 'creation'), (access, 'access'), (write, 'write')):
        if address:
            uc.mem_write(address, metadata[key].to_bytes(8, 'little'))
    return 1


def setFileTimes(uc, em, value, creation, access, write):
    from beast.beast import processThreads
    handle, node, name, directory = fileHandleEntry(value, 0x100)
    changes = {}
    for address, key in ((creation, 'creation'), (access, 'access'), (write, 'write')):
        if address:
            processThreads.checkThreadBuffer(uc, em, address, 8, 1)
            stamp = int.from_bytes(uc.mem_read(address, 8), 'little')
            if stamp not in (0, 0xFFFFFFFFFFFFFFFF):
                changes[key] = stamp
            elif stamp == 0xFFFFFFFFFFFFFFFF:
                setattr(handle, 'preserve' + key.title() + 'Time', True)
    if not directory:
        checkTransactionFile(node, name, True)
    before = fileMetadata(node, name, directory)
    node.fileMetadata[name].update(changes)
    node.fileMetadata[name]['change'] = fileClock(node)
    from .. import hookAPIs
    hookAPIs.art.recordMetadata(handle.path, directory, before, changes, node)
    return 1


def queryFileHandle(uc, em, value, output):
    from beast.beast import processThreads
    handle, node, name, directory = fileHandleEntry(value)
    metadata = fileMetadata(node, name, directory)
    volume = fileVolume(em)
    data = fileAttributeBytes(metadata)
    data = data[:28] + struct.pack('<I', volume['serial']) + data[28:] + struct.pack('<III', metadata['links'], metadata['id'] >> 32, metadata['id'] & 0xFFFFFFFF)
    processThreads.checkThreadBuffer(uc, em, output, len(data))
    uc.mem_write(output, data)
    return 1

def queryFileSize(uc, em, value, output, large=False):
    from beast.beast import processThreads
    handle, node, name, directory = fileHandleEntry(value)
    if directory:
        fileFailure(0xC00000BA, 'cannot obtain directory stream size', 5)
    size = fileMetadata(node, name)['size']
    if output or large:
        processThreads.checkThreadBuffer(uc, em, output, 8 if large else 4)
        uc.mem_write(output, (size if large else size >> 32).to_bytes(8 if large else 4, 'little'))
    return 1 if large else size & 0xFFFFFFFF

def setFileEnd(uc, em, value, position=None):
    handle, node, name, directory = fileHandleEntry(value, 2)
    position = handle.filePos if position is None else position
    if directory or position < 0:
        fileFailure(0xC000000D, 'invalid end-of-file position', 87)
    if position > fileMaxBytes:
        fileFailure(0xC000007F, 'file size exceeds fileMaxBytes', 112)
    if any(section.get('fileNode') is node and section.get('fileName') == name and section.get('viewCount') for section in Handle.sectionObjects.values()):
        fileFailure(0xC0000243, 'file has mapped views', 1224)
    data = simFileContents(handle)
    checkTransactionFile(node, name, True)
    node.files[name] = data[:position] + bytes(max(0, position - len(data)))
    clusters = getattr(node, 'fileMetadata', {}).get(name, {}).get('sparseClusters')
    if clusters is not None:
        clusters.intersection_update(range((position+4095)//4096))
    touchFileMetadata(node, name, True)
    from .. import hookAPIs
    hookAPIs.art.recordFileResize(handle.path, len(data), position, 'setEndOfFile', node)
    return 1


def removeFileDirectory(uc, em, pathAddress, wide):
    from beast.beast.DLLs import hookAPIs
    fullPath, node, name, directory = fileEntry(em, readSimFilePath(uc, pathAddress, wide) if pathAddress else '')
    if not directory:
        fileFailure(0xC0000103, 'target is not a directory', 267)
    if node.parentDir is None:
        fileFailure(0xC0000022, 'cannot remove volume root', 5)
    if node.childrenDir or node.files:
        fileFailure(0xC0000101, 'directory is not empty', 145)
    if any(getattr(handle, 'fileDirectory', False) and handle.data is node and not getattr(handle, 'fileShare', 0) & 4 for handle in HandlesDict.values()):
        fileFailure(0xC0000043, 'directory is not shared for deletion', 32)
    if fileFullPath(em, '.').casefold() == fullPath.casefold():
        fileFailure(0xC0000022, 'cannot remove the current directory', 16)
    from .emuSubsystems import DirectoryRecords
    DirectoryRecords.changed(node.parentDir,node.name,2,2)
    del node.parentDir.childrenDir[node.name]
    hookAPIs.art.directories_removed.append(fullPath)
    return 1

def openFileDirectory(uc, em, path, access, share, disposition, flags, security=None, transaction=None, expanded=False):
    from .emuSubsystems import NativeFileProbes
    entry = NativeFileProbes.mountEntry(em, path) if flags & 0x200000 else None
    fullPath, node, name, directory = entry or fileEntry(em, path, transaction, expanded)
    if not directory:
        return None
    if not flags & 0x02000000 or disposition != 3:
        fileFailure(0xC0000022, 'directory handles require OPEN_EXISTING and FILE_FLAG_BACKUP_SEMANTICS', 5)
    from .emuSubsystems import SecurityDescriptors
    access = SecurityDescriptors(uc, em).checkFileOpen(node, '', access, True)
    for other in HandlesDict.values():
        if getattr(other, 'fileDirectory', False) and other.data is node:
            from beast.beast.DLLs import hookAPIs
            requested, existing = fileAccessBits(access), fileAccessBits(other.fileAccess)
            if any((requested[index] and not other.fileShare & bit) or (existing[index] and not share & bit) for index, bit in enumerate((1, 2, 4))):
                fileFailure(0xC0000043, 'directory sharing conflict', 32)
    handle = Handle(HandleType.CreateFileW, data=node, name=node.name, path=fullPath)
    handle.fileDirectory, handle.fileAccess, handle.fileShare, handle.fileFlags = True, access, share, flags
    handle.fileTransaction = transaction
    handle.fileQueryState = {}
    handle.fileIoState = {'signaled': True}
    handle.inherit = bool(security.bInheritHandle) if security is not None else False
    return handle.value

def fileDirectoryRecord(row, informationClass, index):
    offsets = {1: 64, 2: 68, 3: 94, 12: 12, 37: 104, 38: 80, 60: 88, 63: 114}
    if informationClass not in offsets:
        fileFailure(0xC0000003, 'unsupported directory information class', 87)
    name, node, leaf, directory = row
    metadata = fileMetadata(node, leaf, directory)
    text = name.encode('utf-16-le', errors='surrogatepass')
    data = bytearray(offsets[informationClass] + len(text))
    struct.pack_into('<II', data, 0, 0, index)
    if informationClass == 12:
        struct.pack_into('<I', data, 8, len(text))
    else:
        struct.pack_into('<QQQQQQII', data, 8, metadata['creation'], metadata['access'], metadata['write'], metadata['change'], metadata['size'], metadata['allocation'], metadata['attributes'], len(text))
        if informationClass in (37, 38):
            struct.pack_into('<Q', data, 96 if informationClass == 37 else 72, metadata['id'])
        elif informationClass in (60, 63):
            data[72:88] = metadata['id'].to_bytes(16, 'little')
    data[offsets[informationClass]:] = text
    return data

def fileIoSetup(uc, em, handle, ioStatus, eventValue, routine, native=False):
    from beast.beast import processThreads, processSync, processExecution
    processThreads.checkThreadBuffer(uc, em, ioStatus, em.arch // 4)
    if native and (eventValue or routine) and (not getattr(handle, 'fileFlags', 0) & 0x40000000 or getattr(handle, 'nativeFileOptions', 0) & 0x30):
        fileFailure(0xC000000D, 'event/APC completion requires an asynchronous file handle', 87)
    if eventValue:
        processSync.getSyncObject(eventValue, 'Event', 2)
    if routine:
        processThreads.checkThreadBuffer(uc, em, routine, 1, 4)
        processExecution.ensureInitialThread(uc, em)
    if not hasattr(handle, 'fileIoState'):
        handle.fileIoState = {'signaled': True}

def fileIoComplete(uc, em, handle, ioStatus, eventValue, routine, context, status, information):
    from beast.beast.DLLs import hookAPIs
    from beast.beast import processSync, processExecution, processApc
    writeNativeIoStatus(uc, em, ioStatus, status, information)
    handle.fileIoState['signaled'] = True
    if eventValue:
        processSync.changeSyncEvent(uc, em, eventValue, True)
    if routine:
        processApc.enqueueThreadApc(processExecution.ensureInitialThread(uc, em), routine, (context, ioStatus, 0))
    return status

def writeNativeIoStatus(uc, em, address, status, information):
    from ... import processThreads
    width = em.arch // 8
    processThreads.checkThreadBuffer(uc, em, address, width * 2)
    uc.mem_write(address, (status & 0xFFFFFFFF).to_bytes(width, 'little') + information.to_bytes(width, 'little'))

def logNativeIoStatus(uc, em, address, fileCreate=False):
    from ... import processNative, processThreads
    from ...helper.structHelpers import getLookUpVal
    width = em.arch // 8
    processThreads.checkThreadBuffer(uc, em, address, width * 2, 1)
    status = int.from_bytes(uc.mem_read(address, 4), 'little')
    count = int.from_bytes(uc.mem_read(address + width, width), 'little')
    information = getLookUpVal(count, {0: 'FILE_SUPERSEDED', 1: 'FILE_OPENED', 2: 'FILE_CREATED', 3: 'FILE_OVERWRITTEN', 4: 'FILE_EXISTS', 5: 'FILE_DOES_NOT_EXIST'}) if fileCreate else hex(count)
    return processNative.creationNamedLog(address, [('NTSTATUS', 'Status', getLookUpVal(status, ReverseLookUps.NTSTATUS)), ('ULONG_PTR', 'Information', information)])

def queryDirectoryFile(uc, em, value, eventValue, routine, context, ioStatus, output, length, informationClass, single, patternAddress, restart, flags=0):
    from beast.beast import processThreads, processNative
    handle, node, name, directory = fileHandleEntry(value, 1)
    if not directory:
        fileFailure(0xC0000103, 'query requires a directory handle', 267)
    if flags & ~0x13 or flags & 0x10 and getattr(handle, 'fileTransaction', None) is not None:
        fileFailure(0xC00000BB, 'unsupported directory query flags', 50)
    offsets = {1: 64, 2: 68, 3: 94, 12: 12, 37: 104, 38: 80, 60: 88, 63: 114}
    if informationClass not in offsets:
        fileFailure(0xC0000003, 'unsupported directory information class', 87)
    processThreads.checkThreadBuffer(uc, em, output, length)
    fileIoSetup(uc, em, handle, ioStatus, eventValue, routine, True)
    cursor = {} if flags & 0x10 else getattr(handle, 'fileQueryState', {})
    first = not cursor
    if first and length < offsets[informationClass]:
        fileFailure(0xC0000004, 'directory buffer is shorter than the fixed record', 122)
    if first:
        pattern = processNative.readNativeUnicode(uc, em, patternAddress) if patternAddress else '*'
        if not pattern or any(char in pattern for char in '\\/\0:'):
            fileFailure(0xC0000033, 'invalid directory mask', 123)
        cursor.update({'pattern': pattern, 'index': 0, 'rows': []})
    if first or restart:
        cursor['rows'] = fileDirectoryEntries(node, cursor['pattern'], getattr(handle, 'fileTransaction', None))
        cursor['index'] = 0
    if not flags & 0x10:
        handle.fileQueryState = cursor
    index = cursor['index']
    payload = bytearray()
    previous = None
    status = 0
    if index >= len(cursor['rows']):
        status = 0xC000000F if first and not cursor['rows'] else 0x80000006
    while index < len(cursor['rows']):
        record = fileDirectoryRecord(cursor['rows'][index], informationClass, index)
        start = (len(payload) + 7) & ~7
        if start + len(record) > length:
            if not payload and first:
                payload = record[:length]
                status = 0x80000005
            break
        if previous is not None:
            struct.pack_into('<I', payload, previous, start - previous)
        payload.extend(bytes(start - len(payload)))
        payload.extend(record)
        previous = start
        index += 1
        if single:
            break
    if payload:
        uc.mem_write(output, bytes(payload))
    if not flags & 0x10:
        cursor['index'] = index
    return fileIoComplete(uc, em, handle, ioStatus, eventValue, routine, context, status, len(payload))

def fileVolume(em, path=None, requireRoot=False):
    from beast.beast import state
    from .sim_values import emuSimVals
    fs = fileSystemFor(em)
    rootPath = fs.rootDir.name.rstrip('\\').upper() + '\\'
    if path is not None:
        fullPath, node, name, directory = fileEntry(em, path)
        if not directory or requireRoot and fullPath.rstrip('\\').casefold() != rootPath.rstrip('\\').casefold():
            fileFailure(0xC0000103, 'volume query requires the volume root' if requireRoot else 'disk query requires a directory', 267)
    settings = getattr(state, 'volumeSettings', {})
    total = max(4096, int(emuSimVals.drive_size)) // 4096 * 4096
    free = min(total, max(0, int(settings.get('freeBytes', min(120 * 1024 ** 3, total // 2))))) // 4096 * 4096
    filesystem = str(settings.get('fileSystem', 'NTFS'))
    flags = 6
    if filesystem.upper() == 'NTFS':
        flags |= 8 | 0x40 | 0x400000
        if settings.get('efsEnabled', True):
            flags |= 0x20000
    return {'root': rootPath, 'label': str(getattr(fs.rootDir, 'volumeLabel', settings.get('label', 'Windows'))), 'serial': int(settings.get('serial', 0xB3A57001)) & 0xFFFFFFFF, 'fileSystem': filesystem, 'flags': flags, 'maximumComponent': 255, 'total': total, 'free': free, 'sector': 512, 'sectorsPerCluster': 8, 'deviceNumber': 0, 'partitionNumber': 1}

def queryFileVolume(uc, em, rootAddress, labelAddress, labelSize, serialAddress, maximumAddress, flagsAddress, fsAddress, fsSize, wide):
    from beast.beast.DLLs import hookAPIs
    from beast.beast import processThreads
    path = readSimFilePath(uc, rootAddress, wide) if rootAddress else None
    volume = fileVolume(em, path, True)
    encoding = 'utf-16-le' if wide else hookAPIs._codepage_to_python_enc(0)
    writes = []
    for address, capacity, text in ((labelAddress, labelSize, volume['label']), (fsAddress, fsSize, volume['fileSystem'])):
        if address:
            payload = (text + '\0').encode(encoding, errors='replace')
            if len(payload) > capacity * (2 if wide else 1):
                fileFailure(0xC0000023, 'volume name buffer is too short', 234)
            writes.append((address, payload))
    writes.extend((address, volume[key].to_bytes(4, 'little')) for address, key in ((serialAddress, 'serial'), (maximumAddress, 'maximumComponent'), (flagsAddress, 'flags')) if address)
    for address, payload in writes:
        processThreads.checkThreadBuffer(uc, em, address, len(payload))
    for address, payload in writes:
        uc.mem_write(address, payload)
    return 1

def queryDiskSpace(uc, em, rootAddress, outputs, wide, extended=False):
    from beast.beast.DLLs import hookAPIs
    from beast.beast import processThreads
    path = readSimFilePath(uc, rootAddress, wide) if rootAddress else None
    volume = fileVolume(em, path, not extended)
    values = (volume['free'], volume['total'], volume['free']) if extended else (volume['sectorsPerCluster'], volume['sector'], volume['free'] // 4096, volume['total'] // 4096)
    for address in outputs:
        if address or not extended:
            processThreads.checkThreadBuffer(uc, em, address, 8 if extended else 4)
    for address, value in zip(outputs, values):
        if address:
            uc.mem_write(address, value.to_bytes(8 if extended else 4, 'little'))
    return 1

def queryDriveType(uc, em, address, wide):
    from beast.beast.DLLs import hookAPIs
    from .handles import HandleOperationError
    path = readSimFilePath(uc, address, wide) if address else None
    try:
        fileVolume(em, path, True)
        return 3
    except HandleOperationError:
        return 1

def queryDriveStrings(uc, em, capacity, output, wide):
    from beast.beast import processThreads
    payload = (fileVolume(em)['root'] + '\0\0').encode('utf-16-le' if wide else 'ascii')
    count = len(payload) // (2 if wide else 1)
    if capacity < count:
        return count
    processThreads.checkThreadBuffer(uc, em, output, len(payload))
    uc.mem_write(output, payload)
    return count - 1

def openFileDevice(em, path, access, share, disposition, flags, security, transaction):
    from .emuSubsystems import DeviceInterfaces, DeviceSupport
    interfacePath = DeviceInterfaces.storagePath(path)
    normalized = (interfacePath or path).replace('/', '\\').upper()
    tapeName = normalized.removeprefix('\\\\.\\').removeprefix('\\\\?\\').removeprefix('\\DEVICE\\')
    if tapeName.startswith('TAPE') and tapeName[4:].isdigit() and tapeName!=normalized:
        from .emuSubsystems import VirtualTape
        return VirtualTape.open(em,tapeName,access,share,disposition,flags,security,transaction)
    if normalized.startswith(('\\\\.\\PIPE\\', '\\\\?\\PIPE\\', '\\DEVICE\\NAMEDPIPE\\')):
        if transaction is not None:
            raise HandleOperationError(0xC00000BB, 'transacted named pipes are unsupported', 50)
        return NamedPipe.open(em, path, access, disposition, flags, bool(security and security.bInheritHandle))
    if normalized.startswith('\\\\.\\MAILSLOT\\'):
        from .emuSubsystems import Mailslots
        return Mailslots(em).open(path, access, disposition, flags)
    serial = normalized.removeprefix('\\\\.\\').rstrip(':')
    if serial.startswith('COM') and serial[3:].isdigit() and int(serial[3:]) > 0:
        ports = getattr(em, 'serialPorts', ())
        if serial not in ports:
            fileFailure(0xC0000034, 'serial port is not configured', 2)
        if disposition != 3 or transaction is not None:
            fileFailure(0xC000000D, 'serial device requires OPEN_EXISTING', 87)
        handle = Handle(HandleType.CreateFileW, data={'device': serial, 'fileType': 2}, name=serial, path=path)
        handle.fileDevice, handle.fileAccess, handle.fileShare, handle.fileFlags = serial, access, share, flags
        handle.data.update(dcb=DeviceSupport(em).defaultDcb(serial), rx=bytearray(), tx=bytearray())
        handle.inherit = bool(security and security.bInheritHandle)
        handle.commBreak, handle.fileIoState = False, {'signaled': True}
        return handle.value
    if not normalized.startswith(('\\\\.\\', '\\DEVICE\\')) and normalized != 'PHYSICALDRIVE0':
        return None
    drive = fileVolume(em)['root'][:2]
    names = {'\\\\.\\PHYSICALDRIVE0': 'Disk', 'PHYSICALDRIVE0': 'Disk', '\\DEVICE\\HARDDISK0\\DR0': 'Disk', '\\\\.\\' + drive: 'Volume', '\\DEVICE\\HARDDISKVOLUME1': 'Volume'}
    kind = names.get(normalized)
    if kind is None:
        if normalized.startswith(('\\\\.\\', '\\DEVICE\\')):
            fileFailure(0xC0000034, 'device is not modeled', 2)
        return None
    if disposition != 3 or transaction is not None:
        fileFailure(0xC000000D, 'device requires ordinary OPEN_EXISTING', 87)
    handle = Handle(HandleType.CreateFileW, data={'device': kind, 'fileType': 1}, name=path, path=path)
    handle.fileDevice, handle.fileAccess, handle.fileShare, handle.fileFlags = kind, access, share, flags
    handle.fileIoState = {'signaled': True}
    handle.inherit = bool(security.bInheritHandle) if security is not None else False
    return handle.value

def fileDevicePayload(em, handle, code, request):
    volume = fileVolume(em)
    geometry = struct.pack('<qIIII', volume['total'] // (255 * 63 * 512), 12, 255, 63, 512)
    if code in (0x70048, 0x74004):
        # Extend the existing one-disk/one-volume model. Its volume extent
        # begins at zero and spans 'total'; do not invent a second geometry.
        wholeDisk = handle.fileDevice == 'Disk'
        partitionNumber = 0 if wholeDisk else volume['partitionNumber']
        partitionType = 0 if wholeDisk else 0x07
        recognized = int(not wholeDisk)
        if code == 0x74004:
            return struct.pack('<qqIIBBBB4x', 0, volume['total'], 0,
                               partitionNumber, partitionType, 0, recognized, 0), False
        payload = bytearray(144)
        struct.pack_into('<I4xqqIB', payload, 0, 0, 0, volume['total'],
                         partitionNumber, 0)
        struct.pack_into('<BBBxI', payload, 32, partitionType, 0, recognized, 0)
        return bytes(payload), False
    if code == 0x7405C:
        return struct.pack('<q', volume['total']), False
    if code == 0x70000:
        return geometry, False
    if code == 0x700A0:
        return geometry + struct.pack('<q', volume['total']), False
    if code == 0x2D5140:
        return struct.pack('<III4xqq', 32, 32, 512, volume['total'] // 512, volume['total']), False
    if code == 0x2D1080:
        return struct.pack('<III', 7, 0, 0xFFFFFFFF if handle.fileDevice == 'Disk' else 1), False
    if code in (0x2D4800, 0x2D0800, 0x74800):
        return struct.pack('<I', 1), False
    if code == 0x70024:
        return b'', False
    if code == 0x560000 and handle.fileDevice == 'Volume':
        return struct.pack('<I4xI4xqq', 1, 0, 0, volume['total']), False
    if code != 0x2D1400:
        fileFailure(0xC0000010, 'control code is not supported for this device', 1)
    if len(request) < 8:
        fileFailure(0xC000000D, 'STORAGE_PROPERTY_QUERY is too short', 87)
    propertyId, queryType = struct.unpack_from('<II', request)
    if queryType not in (0, 1):
        fileFailure(0xC00000BB, 'storage query type is not supported', 50)
    if propertyId not in (0, 1, 6, 7, 8):
        fileFailure(0xC00000BB, 'storage property is not supported', 50)
    if queryType == 1:
        return b'', False
    if propertyId == 0:
        strings = b'BEAST\0Virtual Disk\0' + b'1.0\0' + ('%08X' % volume['serial']).encode('ascii') + b'\0'
        payload = struct.pack('<II4BIIIIII', 40, 36 + len(strings), 0, 0, 0, 1, 36, 42, 55, 59, 3, 0) + strings
    elif propertyId == 1:
        payload = struct.pack('<IIIII4BBxHHBB', 32, 32, 0x100000, 257, 0, 0, 0, 1, 0, 3, 1, 0, 0, 0)
    elif propertyId == 6:
        payload = struct.pack('<IIIIIII', 28, 28, 0, 0, 512, 512, 0)
    else:
        payload = struct.pack('<IIB3x', 12, 12, 0)
    return payload, True


def fileDeviceTransfer(uc, em, value, code, inputAddress, inputSize, output, capacity):
    from .handles import getHandle, mapHandleAccess
    from beast.beast import processThreads
    handle = getHandle(value)
    if code in (0x9003c, 0x900a8):
        from .emuSubsystems import NativeFileProbes
        return NativeFileProbes.controlTransfer(uc, em, value, code, output, capacity)
    if code == 0x900c4:
        from .emuSubsystems import FileIdentity
        return FileIdentity.markSparse(uc, em, value, inputAddress, inputSize)
    if getattr(handle, 'fileDevice', '') not in ('Disk', 'Volume'):
        fileFailure(0xC0000010, 'handle is not a modeled storage device', 1)
    required = ((code >> 14) & 3)
    access = mapHandleAccess(handle, getattr(handle, 'grantedAccess', handle.fileAccess))
    if required & ~access:
        fileFailure(0xC0000022, 'device control requires additional file access', 5)
    if inputSize:
        processThreads.checkThreadBuffer(uc, em, inputAddress, inputSize, 1)
    if capacity:
        processThreads.checkThreadBuffer(uc, em, output, capacity)
    request = bytes(uc.mem_read(inputAddress, inputSize)) if inputSize else b''
    payload, descriptor = fileDevicePayload(em, handle, code, request)
    if code in (0x2D4800, 0x2D0800, 0x74800) and not capacity:
        payload = b''
    if capacity < len(payload) and not (descriptor and capacity >= 8):
        fileFailure(0xC0000023, 'device output buffer is too short', 122)
    payload = payload[:capacity]
    if payload:
        uc.mem_write(output, payload)
    return len(payload)

def deviceIoControl(uc, em, value, code, inputAddress, inputSize, output, capacity, countAddress, overlapped):
    from .handles import getHandle, HandleOperationError
    from beast.beast import processThreads, processSync
    handle = getHandle(value)
    if not countAddress and not overlapped:
        fileFailure(0xC000000D, 'synchronous control requires lpBytesReturned', 87)
    if countAddress:
        processThreads.checkThreadBuffer(uc, em, countAddress, 4)
        uc.mem_write(countAddress, bytes(4))
    eventValue = 0
    if overlapped:
        width = em.arch // 8
        processThreads.checkThreadBuffer(uc, em, overlapped, 32 if width == 8 else 20)
        eventValue = int.from_bytes(uc.mem_read(overlapped + width * 2 + 8, width), 'little') & ~1
        fileIoSetup(uc, em, handle, overlapped, eventValue, 0)
    elif getattr(handle, 'fileFlags', 0) & 0x40000000:
        fileFailure(0xC000000D, 'overlapped device requires OVERLAPPED', 87)
    try:
        count = fileDeviceTransfer(uc, em, value, code, inputAddress, inputSize, output, capacity)
    except HandleOperationError as error:
        if overlapped:
            fileIoComplete(uc, em, handle, overlapped, eventValue, 0, 0, error.status, getattr(error, 'information', 0))
        if countAddress and getattr(error, 'information', 0):
            uc.mem_write(countAddress, error.information.to_bytes(4, 'little'))
        raise
    if countAddress:
        uc.mem_write(countAddress, count.to_bytes(4, 'little'))
    if overlapped:
        fileIoComplete(uc, em, handle, overlapped, eventValue, 0, 0, 0, count)
    else:
        handle.fileIoState = {'signaled': True}
    return 1

def nativeDeviceIoControl(uc, em, value, eventValue, routine, context, ioStatus, code, inputAddress, inputSize, output, capacity):
    from .handles import getHandle, HandleOperationError
    handle = getHandle(value)
    fileIoSetup(uc, em, handle, ioStatus, eventValue, routine, True)
    try:
        count = fileDeviceTransfer(uc, em, value, code, inputAddress, inputSize, output, capacity)
        status = 0
    except HandleOperationError as error:
        status, count = error.status, getattr(error, 'information', 0)
    return fileIoComplete(uc, em, handle, ioStatus, eventValue, routine, context, status, count)

def queryVolumeInformation(uc, em, value, ioStatus, output, length, informationClass):
    from .handles import getHandle
    from beast.beast import processThreads
    handle = getHandle(value)
    if getattr(handle, 'fileDevice', '') not in ('Disk', 'Volume'):
        fileHandleEntry(value)
    volume = fileVolume(em)
    if informationClass == 1:
        label = volume['label'].encode('utf-16-le')
        payload = struct.pack('<qIIBx', 0, volume['serial'], len(label), 0) + label
        fixed = 18
    elif informationClass == 3:
        payload = struct.pack('<qqII', volume['total'] // 4096, volume['free'] // 4096, 8, 512)
        fixed = len(payload)
    elif informationClass == 4:
        payload = struct.pack('<II', 7, 0x20)
        fixed = len(payload)
    elif informationClass == 5:
        name = volume['fileSystem'].encode('utf-16-le')
        payload = struct.pack('<III', volume['flags'], 255, len(name)) + name
        fixed = 12
    elif informationClass == 7:
        payload = struct.pack('<qqqII', volume['total'] // 4096, volume['free'] // 4096, volume['free'] // 4096, 8, 512)
        fixed = len(payload)
    elif informationClass == 11:
        payload = struct.pack('<IIIIIII', 512, 512, 512, 512, 3, 0, 0)
        fixed = len(payload)
    else:
        fileFailure(0xC0000003, 'unsupported filesystem information class', 87)
    processThreads.checkThreadBuffer(uc, em, output, length)
    fileIoSetup(uc, em, handle, ioStatus, 0, 0)
    if length < fixed:
        return fileIoComplete(uc, em, handle, ioStatus, 0, 0, 0, 0xC0000004, 0)
    count = min(length, len(payload))
    uc.mem_write(output, payload[:count])
    return fileIoComplete(uc, em, handle, ioStatus, 0, 0, 0, 0x80000005 if length < len(payload) else 0, count)

def fileInformationBytes(em, value, informationClass):
    from .handles import mapHandleAccess
    handle, node, name, directory = fileHandleEntry(value)
    metadata = fileMetadata(node, name, directory)
    basic = struct.pack('<QQQQI4x', metadata['creation'], metadata['access'], metadata['write'], metadata['change'], metadata['attributes'])
    from .emuSubsystems import NativeFileProbes
    eaSize = NativeFileProbes.eaSize(metadata.get('extendedAttributes', {}))
    pending = name.casefold() in getattr(node, 'deleteOnCloseFiles', ())
    standard = struct.pack('<QQIBB2x', metadata['allocation'], metadata['size'], metadata['links'], pending, int(directory))
    text = ntpath.splitdrive(handle.path)[1].encode('utf-16-le')
    nameData = struct.pack('<I', len(text)) + text
    access = mapHandleAccess(handle, getattr(handle, 'grantedAccess', getattr(handle, 'fileAccess', 0)))
    mode = getattr(handle, 'nativeFileOptions', 0 if getattr(handle, 'fileFlags', 0) & 0x40000000 else 0x20)
    payloads = {4: basic, 5: standard, 6: struct.pack('<Q', metadata['id']), 7: struct.pack('<I', eaSize), 8: struct.pack('<I', access), 9: nameData, 14: struct.pack('<Q', handle.filePos), 16: struct.pack('<I', mode), 17: bytes(4), 18: basic + standard + struct.pack('<QIIQII', metadata['id'], eaSize, access, handle.filePos, mode, 0) + nameData, 34: basic[:32] + struct.pack('<QQI4x', metadata['allocation'], metadata['size'], metadata['attributes']), 35: struct.pack('<II', metadata['attributes'], 0xA0000003 if metadata.get('reparseTarget') else 0), 59: struct.pack('<Q', fileVolume(em)['serial']) + metadata['id'].to_bytes(16, 'little')}
    if informationClass not in payloads:
        fileFailure(0xC0000003, 'unsupported file information class', 87)
    return payloads[informationClass], 4 if informationClass == 9 else 100 if informationClass == 18 else len(payloads[informationClass])

def queryFileInformation(uc, em, value, ioStatus, output, length, informationClass):
    from beast.beast import processThreads
    from .handles import getHandle
    payload, fixed = fileInformationBytes(em, value, informationClass)
    processThreads.checkThreadBuffer(uc, em, output, length)
    handle = getHandle(value)
    fileIoSetup(uc, em, handle, ioStatus, 0, 0)
    if length < fixed:
        return fileIoComplete(uc, em, handle, ioStatus, 0, 0, 0, 0xC0000004, 0)
    count = min(length, len(payload))
    uc.mem_write(output, payload[:count])
    return fileIoComplete(uc, em, handle, ioStatus, 0, 0, 0, 0x80000005 if length < len(payload) else 0, count)

def changeFileInformation(uc, em, value, inputAddress, length, informationClass):
    from beast.beast import processThreads
    if informationClass == 11:
        from .emuSubsystems import FileIdentity
        return FileIdentity.link(uc, em, value, inputAddress, length)
    if informationClass not in (4, 14, 20):
        fileFailure(0xC0000003, 'unsupported file information setter', 87)
    required = 40 if informationClass == 4 else 8
    if length < required:
        fileFailure(0xC0000004, 'file information buffer is too short', 122)
    processThreads.checkThreadBuffer(uc, em, inputAddress, required, 1)
    handle, node, name, directory = fileHandleEntry(value, 0x100 if informationClass == 4 else 2 if informationClass == 20 else 0)
    data = bytes(uc.mem_read(inputAddress, required))
    if informationClass == 20:
        setFileEnd(uc, em, value, int.from_bytes(data, 'little', signed=True))
    elif informationClass == 14:
        position = int.from_bytes(data, 'little', signed=True)
        if position < 0 or directory:
            fileFailure(0xC000000D, 'invalid file position', 87)
        handle.filePos = position
    else:
        stamps = struct.unpack_from('<qqqqI', data)
        if any(stamp < -1 for stamp in stamps[:4]) or stamps[4] & ~0x31B7:
            fileFailure(0xC000000D, 'invalid basic file information', 87)
        if not directory:
            checkTransactionFile(node, name, True)
        before = fileMetadata(node, name, directory)
        changes = {key: stamp for key, stamp in zip(('creation', 'access', 'write', 'change'), stamps) if stamp > 0}
        node.fileMetadata[name].update(changes)
        attributes = stamps[4]
        if attributes:
            attributes = (attributes & 0x3127) or 0x80
            if directory:
                node.directoryAttributes = (attributes & ~0x80) | 0x10
            else:
                if not hasattr(node, 'fileAttributes'):
                    node.fileAttributes = {}
                node.fileAttributes[name] = attributes
            changes['attributes'] = node.directoryAttributes if directory else attributes
        from .. import hookAPIs
        hookAPIs.art.recordMetadata(handle.path, directory, before, changes, node)
    return 1

def setNativeFileInformation(uc, em, value, ioStatus, inputAddress, length, informationClass):
    from .handles import getHandle
    handle = getHandle(value)
    fileIoSetup(uc, em, handle, ioStatus, 0, 0)
    changeFileInformation(uc, em, value, inputAddress, length, informationClass)
    return fileIoComplete(uc, em, handle, ioStatus, 0, 0, 0, 0, 0)

def queryWinFileInformation(uc, em, value, informationClass, output, length):
    from beast.beast import processThreads
    classes = {0: 4, 1: 5, 2: 9, 9: 35, 18: 59}
    if informationClass not in classes:
        fileFailure(0xC0000003, 'unsupported Win32 file information class', 87)
    payload, fixed = fileInformationBytes(em, value, classes[informationClass])
    if length < len(payload):
        fileFailure(0xC0000023, 'file information buffer is too short', 234 if length >= fixed else 122)
    processThreads.checkThreadBuffer(uc, em, output, len(payload))
    uc.mem_write(output, payload)
    return 1

def setWinFileInformation(uc, em, value, informationClass, inputAddress, length):
    if informationClass not in (0, 6):
        fileFailure(0xC0000003, 'unsupported Win32 file information setter', 87)
    return changeFileInformation(uc, em, value, inputAddress, length, 4 if informationClass == 0 else 20)

def getFileOverlappedResult(uc, em, value, overlapped, output, wait):
    from .handles import getHandle
    from beast.beast import processThreads
    from beast.beast.DLLs import hookAPIs
    runtime = getattr(em.process, 'ioCompletion', None)
    if runtime is not None:
        return runtime.result(uc, value, overlapped, output, bool(wait))
    handle = getHandle(value)
    if not hasattr(handle, 'fileAccess'):
        fileFailure(0xC0000008, 'overlapped result requires a file handle', 6)
    width = em.arch // 8
    processThreads.checkThreadBuffer(uc, em, overlapped, 32 if width == 8 else 20, 1)
    processThreads.checkThreadBuffer(uc, em, output, 4)
    status = int.from_bytes(uc.mem_read(overlapped, 4), 'little')
    count = int.from_bytes(uc.mem_read(overlapped + width, width), 'little')
    if status == 0x103:
        fileFailure(0x103, 'I/O has not completed', 996)
    uc.mem_write(output, (count & 0xFFFFFFFF).to_bytes(4, 'little'))
    if status & 0x80000000:
        errors = {0xC0000023: 122, 0xC000000D: 87, 0xC0000010: 1, 0xC0000022: 5, 0xC0000008: 6, 0xC00000BB: 50}
        fileFailure(status, 'overlapped I/O failed', errors.get(status, 31))
    return 1
def fileLogFields(uc, address, fields, available=None):
    from beast.beast import processNative
    from beast.beast.DLLs import hookAPIs
    values = []
    for kind, name, offset, size, encoding in fields:
        if available is not None and offset + size > available:
            continue
        data = bytes(uc.mem_read(address + offset, size))
        if encoding in ('utf-16-le', 'ansi'):
            text = data.decode('utf-16-le' if encoding == 'utf-16-le' else hookAPIs._codepage_to_python_enc(0), errors='replace').split('\0')[0]
        else:
            number = int.from_bytes(data, 'little')
            text = hex(number)
            if encoding == 'attributes':
                text = describeFileFlags(number, ReverseLookUps.File.FlagsAndAttribute)
            elif encoding == 'fileAccess':
                text = describeFileFlags(number, fileHandleAccessNames)
            elif encoding == 'fileMode':
                text = describeFileFlags(number, {1: 'FILE_DIRECTORY_FILE', 2: 'FILE_WRITE_THROUGH', 4: 'FILE_SEQUENTIAL_ONLY', 8: 'FILE_NO_INTERMEDIATE_BUFFERING', 0x10: 'FILE_SYNCHRONOUS_IO_ALERT', 0x20: 'FILE_SYNCHRONOUS_IO_NONALERT', 0x40: 'FILE_NON_DIRECTORY_FILE'})
            elif encoding == 'time':
                try:
                    text += ' (' + (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=number // 10)).isoformat(sep=' ') + ' UTC)'
                except OverflowError:
                    pass
            elif encoding == 'boolean':
                text = 'TRUE' if number else 'FALSE'
            elif isinstance(encoding, dict):
                text = hookAPIs.getLookUpVal(number, encoding)
        values.append((kind, name, text))
    return processNative.creationNamedLog(address, values)

def fileAttributeFields():
    return [('DWORD', 'dwFileAttributes', 0, 4, 'attributes'), ('FILETIME', 'ftCreationTime', 4, 8, 'time'), ('FILETIME', 'ftLastAccessTime', 12, 8, 'time'), ('FILETIME', 'ftLastWriteTime', 20, 8, 'time'), ('DWORD', 'nFileSizeHigh', 28, 4, None), ('DWORD', 'nFileSizeLow', 32, 4, None)]

def applyFileTimes(value, changes):
    handle, node, name, directory = fileHandleEntry(value, 0x100)
    if not directory:
        checkTransactionFile(node, name, True)
    before = fileMetadata(node, name, directory)
    node.fileMetadata[name].update(changes)
    node.fileMetadata[name]['change'] = fileClock(node)
    from .. import hookAPIs
    hookAPIs.art.recordMetadata(handle.path, directory, before, changes, node)
    from .emuSubsystems import DirectoryRecords
    filterBits = sum(bit for key,bit in [('creation',64),('access',32),('write',16)] if key in changes)
    if filterBits and (not directory or node.parentDir) and not getattr(node, 'transactionVersion', None):
        DirectoryRecords.changed(node.parentDir if directory else node,node.name if directory else name,3,filterBits)
    return 1

def logFileFindData(uc, address, wide):
    fields = fileAttributeFields() + [('DWORD', 'dwReserved0', 36, 4, None), ('DWORD', 'dwReserved1', 40, 4, None), ('WCHAR[260]' if wide else 'CHAR[260]', 'cFileName', 44, 520 if wide else 260, 'utf-16-le' if wide else 'ansi'), ('WCHAR[14]' if wide else 'CHAR[14]', 'cAlternateFileName', 564 if wide else 304, 28 if wide else 14, 'utf-16-le' if wide else 'ansi')]
    return fileLogFields(uc, address, fields)

def fileInformationFields(informationClass):
    basic = [('LARGE_INTEGER', name, index * 8, 8, 'time') for index, name in enumerate(('CreationTime', 'LastAccessTime', 'LastWriteTime', 'ChangeTime'))] + [('ULONG', 'FileAttributes', 32, 4, 'attributes')]
    standard = [('LARGE_INTEGER', 'AllocationSize', 0, 8, None), ('LARGE_INTEGER', 'EndOfFile', 8, 8, None), ('ULONG', 'NumberOfLinks', 16, 4, None), ('BOOLEAN', 'DeletePending', 20, 1, 'boolean'), ('BOOLEAN', 'Directory', 21, 1, 'boolean')]
    fields = {4: basic, 5: standard, 6: [('LARGE_INTEGER', 'IndexNumber', 0, 8, None)], 7: [('ULONG', 'EaSize', 0, 4, None)], 8: [('ACCESS_MASK', 'AccessFlags', 0, 4, 'fileAccess')], 14: [('LARGE_INTEGER', 'CurrentByteOffset', 0, 8, None)], 16: [('ULONG', 'Mode', 0, 4, 'fileMode')], 17: [('ULONG', 'AlignmentRequirement', 0, 4, None)], 20: [('LARGE_INTEGER', 'EndOfFile', 0, 8, None)], 34: basic[:4] + [('LARGE_INTEGER', 'AllocationSize', 32, 8, None), ('LARGE_INTEGER', 'EndOfFile', 40, 8, None), ('ULONG', 'FileAttributes', 48, 4, 'attributes')], 35: [('ULONG', 'FileAttributes', 0, 4, 'attributes'), ('ULONG', 'ReparseTag', 4, 4, None)], 59: [('ULONGLONG', 'VolumeSerialNumber', 0, 8, None), ('FILE_ID_128', 'FileId', 8, 16, None)]}
    if informationClass == 18:
        return basic + [(kind, name, offset + 40, size, encoding) for kind, name, offset, size, encoding in standard] + [('LARGE_INTEGER', 'IndexNumber', 64, 8, None), ('ULONG', 'EaSize', 72, 4, None), ('ACCESS_MASK', 'AccessFlags', 76, 4, 'fileAccess'), ('LARGE_INTEGER', 'CurrentByteOffset', 80, 8, None), ('ULONG', 'Mode', 88, 4, 'fileMode'), ('ULONG', 'AlignmentRequirement', 92, 4, None)]
    return fields.get(informationClass, [])

def logFileInformation(uc, address, informationClass, length):
    fields = fileInformationFields(informationClass)
    if informationClass in (9, 18):
        start = 96 if informationClass == 18 else 0
        if length >= start + 4:
            count = int.from_bytes(uc.mem_read(address + start, 4), 'little')
            fields += [('ULONG', 'FileNameLength', start, 4, None), ('WCHAR[]', 'FileName', start + 4, min(count, max(0, length - start - 4)) & ~1, 'utf-16-le')]
    return fileLogFields(uc, address, fields, length)

def logDirectoryInformation(uc, em, address, length, informationClass):
    from beast.beast import processNative
    offsets = {1: 64, 2: 68, 3: 94, 12: 12, 37: 104, 38: 80, 60: 88, 63: 114}
    if informationClass not in offsets:
        return hex(address)
    rows = []
    position = 0
    while position + offsets[informationClass] <= length:
        base = address + position
        nextOffset = int.from_bytes(uc.mem_read(base, 4), 'little')
        nameLength = int.from_bytes(uc.mem_read(base + (8 if informationClass == 12 else 60), 4), 'little')
        fields = [('ULONG', 'NextEntryOffset', 0, 4, None), ('ULONG', 'FileIndex', 4, 4, None)]
        if informationClass == 12:
            fields.append(('ULONG', 'FileNameLength', 8, 4, None))
        else:
            fields.extend(('LARGE_INTEGER', name, 8 + index * 8, 8, 'time') for index, name in enumerate(('CreationTime', 'LastAccessTime', 'LastWriteTime', 'ChangeTime')))
            fields += [('LARGE_INTEGER', 'EndOfFile', 40, 8, None), ('LARGE_INTEGER', 'AllocationSize', 48, 8, None), ('ULONG', 'FileAttributes', 56, 4, 'attributes'), ('ULONG', 'FileNameLength', 60, 4, None)]
            if informationClass != 1:
                fields.append(('ULONG', 'EaSize', 64, 4, None))
            if informationClass in (3, 37, 63):
                shortOffset = 88 if informationClass == 63 else 68
                fields += [('CCHAR', 'ShortNameLength', shortOffset, 1, None), ('WCHAR[12]', 'ShortName', shortOffset + 2, 24, 'utf-16-le')]
            if informationClass in (37, 38):
                fields.append(('LARGE_INTEGER', 'FileId', 96 if informationClass == 37 else 72, 8, None))
            if informationClass in (60, 63):
                fields += [('ULONG', 'ReparsePointTag', 68, 4, None), ('FILE_ID_128', 'FileId', 72, 16, None)]
        fields.append(('WCHAR[]', 'FileName', offsets[informationClass], min(nameLength, max(0, length - position - offsets[informationClass])) & ~1, 'utf-16-le'))
        rows.append(('FILE_INFORMATION', 'Entry[' + str(len(rows)) + ']', fileLogFields(uc, base, fields, length - position)[:3]))
        if not nextOffset or nextOffset < offsets[informationClass] or nextOffset % 8:
            break
        position += nextOffset
    return processNative.creationNamedLog(address, rows)

def logVolumeInformation(uc, address, length, informationClass):
    layouts = {1: [('LARGE_INTEGER', 'VolumeCreationTime', 0, 8, 'time'), ('ULONG', 'VolumeSerialNumber', 8, 4, None), ('ULONG', 'VolumeLabelLength', 12, 4, None), ('BOOLEAN', 'SupportsObjects', 16, 1, 'boolean'), ('WCHAR[]', 'VolumeLabel', 18, max(0, length - 18) & ~1, 'utf-16-le')], 3: [('LARGE_INTEGER', 'TotalAllocationUnits', 0, 8, None), ('LARGE_INTEGER', 'AvailableAllocationUnits', 8, 8, None), ('ULONG', 'SectorsPerAllocationUnit', 16, 4, None), ('ULONG', 'BytesPerSector', 20, 4, None)], 4: [('DEVICE_TYPE', 'DeviceType', 0, 4, {7: 'FILE_DEVICE_DISK'}), ('ULONG', 'Characteristics', 4, 4, {0x20: 'FILE_DEVICE_IS_MOUNTED'})], 5: [('ULONG', 'FileSystemAttributes', 0, 4, {6: 'FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK'}), ('LONG', 'MaximumComponentNameLength', 4, 4, None), ('ULONG', 'FileSystemNameLength', 8, 4, None), ('WCHAR[]', 'FileSystemName', 12, max(0, length - 12) & ~1, 'utf-16-le')], 7: [('LARGE_INTEGER', 'TotalAllocationUnits', 0, 8, None), ('LARGE_INTEGER', 'CallerAvailableAllocationUnits', 8, 8, None), ('LARGE_INTEGER', 'ActualAvailableAllocationUnits', 16, 8, None), ('ULONG', 'SectorsPerAllocationUnit', 24, 4, None), ('ULONG', 'BytesPerSector', 28, 4, None)], 11: [('ULONG', name, index * 4, 4, {3: 'SSINFO_FLAGS_ALIGNED_DEVICE | SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE'} if index == 4 else None) for index, name in enumerate(('LogicalBytesPerSector', 'PhysicalBytesPerSectorForAtomicity', 'PhysicalBytesPerSectorForPerformance', 'FileSystemEffectivePhysicalBytesPerSectorForAtomicity', 'Flags', 'ByteOffsetForSectorAlignment', 'ByteOffsetForPartitionAlignment'))]}
    return fileLogFields(uc, address, layouts.get(informationClass, []), length)

def logDeviceInformation(uc, address, length, code, propertyId=None):
    geometry = [('LARGE_INTEGER', 'Cylinders', 0, 8, None), ('MEDIA_TYPE', 'MediaType', 8, 4, {12: 'FixedMedia'}), ('DWORD', 'TracksPerCylinder', 12, 4, None), ('DWORD', 'SectorsPerTrack', 16, 4, None), ('DWORD', 'BytesPerSector', 20, 4, None)]
    layouts = {0x7405C: [('LARGE_INTEGER', 'Length', 0, 8, None)], 0x70000: geometry, 0x700A0: geometry + [('LARGE_INTEGER', 'DiskSize', 24, 8, None)], 0x2D5140: [('ULONG', 'Version', 0, 4, None), ('ULONG', 'Size', 4, 4, None), ('ULONG', 'BlockLength', 8, 4, None), ('LARGE_INTEGER', 'NumberOfBlocks', 16, 8, None), ('LARGE_INTEGER', 'DiskLength', 24, 8, None)], 0x2D1080: [('DEVICE_TYPE', 'DeviceType', 0, 4, {7: 'FILE_DEVICE_DISK'}), ('DWORD', 'DeviceNumber', 4, 4, None), ('DWORD', 'PartitionNumber', 8, 4, None)], 0x560000: [('DWORD', 'NumberOfDiskExtents', 0, 4, None), ('DWORD', 'DiskNumber', 8, 4, None), ('LARGE_INTEGER', 'StartingOffset', 16, 8, None), ('LARGE_INTEGER', 'ExtentLength', 24, 8, None)]}
    fields = layouts.get(code, [('ULONG', 'MediaChangeCount', 0, 4, None)] if code in (0x2D4800, 0x2D0800, 0x74800) else [])
    if code == 0x2D1400:
        fields = [('DWORD', 'Version', 0, 4, None), ('DWORD', 'Size', 4, 4, None)]
        if propertyId == 0:
            fields += [('BYTE', 'DeviceType', 8, 1, None), ('BYTE', 'DeviceTypeModifier', 9, 1, None), ('BOOLEAN', 'RemovableMedia', 10, 1, 'boolean'), ('BOOLEAN', 'CommandQueueing', 11, 1, 'boolean'), ('DWORD', 'VendorIdOffset', 12, 4, None), ('DWORD', 'ProductIdOffset', 16, 4, None), ('DWORD', 'ProductRevisionOffset', 20, 4, None), ('DWORD', 'SerialNumberOffset', 24, 4, None), ('STORAGE_BUS_TYPE', 'BusType', 28, 4, {3: 'BusTypeAta'}), ('DWORD', 'RawPropertiesLength', 32, 4, None)]
            for position, name in ((12, 'VendorId'), (16, 'ProductId'), (20, 'ProductRevision'), (24, 'SerialNumber')):
                if length >= position + 4:
                    offset = int.from_bytes(uc.mem_read(address + position, 4), 'little')
                    if 0 < offset < length:
                        fields.append(('CHAR[]', name, offset, length - offset, 'ansi'))
        elif propertyId == 1:
            fields += [('DWORD', name, 8 + index * 4, 4, None) for index, name in enumerate(('MaximumTransferLength', 'MaximumPhysicalPages', 'AlignmentMask'))] + [('BOOLEAN', name, 20 + index, 1, 'boolean') for index, name in enumerate(('AdapterUsesPio', 'AdapterScansDown', 'CommandQueueing', 'AcceleratedTransfer'))] + [('BYTE', 'BusType', 24, 1, {3: 'BusTypeAta'}), ('WORD', 'BusMajorVersion', 26, 2, None), ('WORD', 'BusMinorVersion', 28, 2, None), ('BYTE', 'SrbType', 30, 1, None), ('BYTE', 'AddressType', 31, 1, None)]
        elif propertyId == 6:
            fields += [('DWORD', name, 8 + index * 4, 4, None) for index, name in enumerate(('BytesPerCacheLine', 'BytesOffsetForCacheAlignment', 'BytesPerLogicalSector', 'BytesPerPhysicalSector', 'BytesOffsetForSectorAlignment'))]
        elif propertyId in (7, 8):
            fields.append(('BOOLEAN', 'IncursSeekPenalty' if propertyId == 7 else 'TrimEnabled', 8, 1, 'boolean'))
    return fileLogFields(uc, address, fields, length)

def createNativeDirectory(em, path, record=True):
    fullPath = fileFullPath(em, path)
    parentPath, name = ntpath.split(fullPath.rstrip('\\'))
    parentPath = parentPath + '\\' if parentPath.endswith(':') else parentPath
    parentPath, parent, leaf, directory = fileEntry(em, parentPath)
    if not directory or not name:
        fileFailure(0xC000003A, 'invalid parent directory', 3)
    if any(item.casefold() == name.casefold() for item in list(parent.files) + list(parent.childrenDir)):
        fileFailure(0xC0000035, 'directory target exists', 183)
    parent.childrenDir[name] = Dir_nodes(name, parent)
    fileMetadata(parent.childrenDir[name], '', True)
    from .. import hookAPIs
    if record:
        hookAPIs.art.directories_created.append(fullPath)
    return parent.childrenDir[name]
def resolveFileTransfer(uc, em, sourceAddress, targetAddress, flags, wide, copying=False):    
    from .handles import HandleOperationError
    source = readSimFilePath(uc, sourceAddress, wide) if sourceAddress else ''
    target = readSimFilePath(uc, targetAddress, wide) if targetAddress else ''
    if not copying and flags & ~0x2B:
        fileFailure(0xC00000BB, 'deferred moves and hard-link creation are not modeled', 50)
    if not copying and not source:
        fileFailure(0xC000003A, 'move source path is empty', 3)
    sourcePath, sourceNode, sourceName, directory = fileEntry(em, source)
    targetPath = fileFullPath(em, target)
    if sourcePath.casefold() == targetPath.casefold():
        if copying:
            fileFailure(0xC0000043, 'cannot copy a file over itself', 32)
        return None
    targetParent, targetName = ntpath.split(targetPath.rstrip('\\'))
    try:
        targetParent, targetNode, leaf, targetDirectory = fileEntry(em, targetParent + '\\' if targetParent.endswith(':') else targetParent)
    except HandleOperationError as error:
        if error.winError == 2:
            fileFailure(0xC000003A, 'destination parent does not exist', 3)
        raise
    if not targetDirectory or not targetName:
        fileFailure(0xC000003A, 'destination parent is not a directory', 3)
    existingName = next((item for item in targetNode.files if item.casefold() == targetName.casefold()), None)
    existingDirectory = next((item for item in targetNode.childrenDir if item.casefold() == targetName.casefold()), None)
    if existingDirectory is not None or existingName is not None and (bool(flags) if copying else not flags & 1):
        fileFailure(0xC0000035, 'destination already exists', 80 if copying else 183)
    if existingName is not None and getattr(targetNode, 'fileAttributes', {}).get(existingName, 0) & (3 if copying else 1):
        fileFailure(0xC0000022, 'destination attributes prevent replacement', 5)
    from .emuSubsystems import FileIdentity
    if copying and existingName is not None and FileIdentity.same(sourceNode,sourceName,targetNode,existingName):
        fileFailure(0xC0000043, 'cannot copy over a hard link to the source', 32)
    if copying and directory:
        fileFailure(0xC0000022, 'CopyFile requires a file', 5)
    if directory and (existingName is not None or targetPath.casefold().startswith(sourcePath.rstrip('\\').casefold() + '\\')):
        fileFailure(0xC000000D, 'invalid directory move destination', 87)
    for handle in HandlesDict.values():
        sourceMatch = (handle.data is sourceNode if directory else FileIdentity.same(sourceNode,sourceName,handle.data,handle.name))
        targetMatch = handle.data is targetNode and existingName is not None and handle.name == existingName
        requiredShare = 1 if copying else 4
        if sourceMatch and not getattr(handle, 'fileShare', 7) & requiredShare or targetMatch:
            fileFailure(0xC0000043, 'file transfer conflicts with an open handle', 32)
    if not directory:
        checkTransactionFile(sourceNode, sourceName, not copying)
        checkTransactionFile(targetNode, existingName or targetName, True)
        sourceMetadata = fileMetadata(sourceNode, sourceName)
        if copying and sourceMetadata.get('rangeLocks') is not None:
            sourceMetadata['rangeLocks'].check(em, None, 0, sourceMetadata['size'])
    return sourcePath, sourceNode, sourceName, directory, targetPath, targetNode, targetName, existingName

def transferFilePath(uc, em, sourceAddress, targetAddress, flags, wide, copying=False):
    from beast.beast.DLLs import hookAPIs
    from .emuSubsystems import DirectoryRecords, FileIdentity
    entries = resolveFileTransfer(uc, em, sourceAddress, targetAddress, flags, wide, copying)
    if entries is None:
        return 1
    sourcePath, sourceNode, sourceName, directory, targetPath, targetNode, targetName, existingName = entries
    priorParent = sourceNode.parentDir if directory else sourceNode
    priorName = sourceNode.name if directory else sourceName
    if directory:
        oldParent = sourceNode.parentDir
        if oldParent is None:
            fileFailure(0xC0000022, 'cannot move volume root', 5)
        del oldParent.childrenDir[sourceNode.name]
        sourceNode.name, sourceNode.parentDir = targetName, targetNode
        targetNode.childrenDir[targetName] = sourceNode
        for handle in HandlesDict.values():
            if handle.path.casefold().startswith(sourcePath.rstrip('\\').casefold() + '\\') or handle.path.casefold() == sourcePath.casefold():
                handle.path = targetPath + handle.path[len(sourcePath):]
    else:
        sourceMetadata = fileMetadata(sourceNode, sourceName)
        if copying and existingName is not None:
            targetName = existingName
        elif existingName is not None:
            targetNode.files.pop(existingName)
            getattr(targetNode, 'fileAttributes', {}).pop(existingName, None)
            getattr(targetNode, 'fileMetadata', {}).pop(existingName, None)
        targetNode.files[targetName] = sourceNode.files[sourceName]
        if not hasattr(targetNode, 'fileAttributes'):
            targetNode.fileAttributes = {}
        targetNode.fileAttributes[targetName] = sourceMetadata['attributes']
        fileMetadata(targetNode, targetName)
        if copying:
            targetNode.fileMetadata[targetName]['write'] = sourceMetadata['write']
            targetNode.fileMetadata[targetName].pop('copyRestart', None)
        else:
            if getattr(sourceNode.files, 'groups', {}).get(sourceName):
                FileIdentity.bind(sourceNode,sourceName,targetNode,targetName)
            else:
                targetNode.fileMetadata[targetName] = sourceNode.fileMetadata[sourceName]
            sourceNode.files.pop(sourceName)
            getattr(sourceNode, 'fileAttributes', {}).pop(sourceName, None)
            sourceNode.fileMetadata.pop(sourceName, None)
            for handle in HandlesDict.values():
                if handle.data is sourceNode and handle.name == sourceName:
                    handle.data, handle.name, handle.path = targetNode, targetName, targetPath
            for section in Handle.sectionObjects.values():
                if section.get('fileNode') is sourceNode and section.get('fileName') == sourceName:
                    section['fileNode'], section['fileName'], section['filePath'] = targetNode, targetName, targetPath
    moveMeta = fileMetadata(sourceNode,'',True) if directory else fileMetadata(targetNode,targetName)
    if not copying:
        DirectoryRecords.changed(priorParent,priorName,4,2 if directory else 1,moveMeta)
    DirectoryRecords.changed(targetNode,targetName,1 if copying else 5,2 if directory else 1,moveMeta)
    if not directory and binaryArtifacts.guestFiles is not None:
        binaryArtifacts.rememberGuestFile(targetNode, targetName)
    hookAPIs.art.path_artifacts.extend((sourcePath, targetPath))
    records = hookAPIs.art.path_move if directory else hookAPIs.art.files_copy if copying else hookAPIs.art.files_move
    records.append((sourcePath, targetPath))
    return 1

class SimFileReadOperation:
    def __init__(self, handle, operation, arguments, buffer, countAddress=0, crt=False):
        from .sim_values import emuSimVals
        self.handle = handle
        self.processId = emuSimVals.currentProcess
        self.pipe = getattr(handle, 'simPipe', None) or handle.simConsole
        handle.fileIoState['signaled'] = False
        self.operation = operation
        self.arguments = arguments
        self.buffer = buffer
        self.countAddress = countAddress
        self.crt = crt
        self.record = None

    def ready(self):
        if isinstance(self.pipe, SimConsoleInput):
            from ... import state
            process = state.processes.get(self.processId)
            if getattr(process, 'consoleInput', None) is not self.pipe:
                return True
        if hasattr(self, 'consoleRecordsWide'):
            return self.processId not in self.handle.owners or bool(self.pipe.records)
        if self.processId not in self.handle.owners:
            return True
        if isinstance(self.pipe, SimConsoleInput):
            return self.pipe.ready(wide=getattr(self, 'width', 1) == 2)
        return self.pipe.ready()

    def complete(self, uc, em):
        if hasattr(self.handle, 'namedPipe') and self.pipe is not self.handle.simPipe:
            from ... import processThreadState
            processThreadState.setManagedLastError(uc, em, 109)
            result = -1 if self.crt else 0
        elif self.operation is runFileOperation and self.record is not None:
            site = self.record[1]
            if isinstance(site, str):
                try:
                    site = int(site, 16)
                except ValueError:
                    site = None
            result = self.operation(*self.arguments, em=em, callAddr=site)
        else:
            result = self.operation(*self.arguments)
        if result is not None:
            self.handle.fileIoState['signaled'] = True
        if result is not None and self.record is not None:
            self.record[2] = str(result) if self.crt else 'TRUE' if result else 'FALSE'
            count = max(0, result) if self.crt else int.from_bytes(uc.mem_read(self.countAddress, 4), 'little') if self.countAddress and (result or getattr(self, 'outputIndices', None)) else 0
            indices = getattr(self, 'outputIndices', (1, 3))
            if self.record[0] == 'ReadFile':
                from .emuSubsystems import FileSupport
                self.record[4][indices[0]] = FileSupport.readFilePreview(uc, self.buffer, count if result else 0)
            else:
                self.record[4][indices[0]] = hex(self.buffer) + (' -> ' + repr(bytes(uc.mem_read(self.buffer, min(count * getattr(self, 'width', 1), 64)))) if count else '')
            if not self.crt:
                self.record[4][indices[1]] = hex(self.countAddress) + ' -> ' + str(count)
            if hasattr(self, 'consoleRecordsWide'):
                self.record[2] = '0x1, TRUE' if result else '0x0, FALSE'
                self.record[4][1] = hex(self.buffer) + self.pipe.describeRecords(uc, self.buffer, count, self.consoleRecordsWide)
                self.record[4][3] = hex(self.countAddress) + ' -> ' + hex(count)
        return result



############################################################################################
############################            Documentation            ############################
############################################################################################
#    The file system will keep track of any movement and file changes to a blank windows 
#        file system. There is an option in our config to allow downloading files from 
#        the internet and which we will show the file hash, and the status code of the 
#        website attempted to be reached.
#
#    All the 'files' in our system have dummy data of "EMPTY" if they were touched by the
#        shellcode or if our download failed.
#
#    Folders will be auto generated for when the shellcode accesses them if they do not
#        exist before.
#
#    TO DO:
#        * Potentially allow for the existance of files that the shellcode touches to be
#            put onto the local file system. Those files would only be put with read only.
#
#        * Allow for the user to input files that the shellcode uses. These files would be
#            a list from the config, and put in the current working directory as files.
#            ** Add a file priority list for in this case where if the shellcode tries to
#                find the file we look in that priority list and then return that with its data
#
#        * 
#
#
#
#



### file system work ##
fileMaxBytes = 256 * 1024 * 1024


class FileOperationError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code



def clearFileError(em, callAddr):
    sites = getattr(em, 'fileErrorSites', None)
    if sites and callAddr is not None:
        sites.pop((emuSimVals.currentProcess, callAddr), None)


def writeFileError(em, callAddr, operation, code, error, status=None):
    from .emuSubsystems import NoisyApis
    if code == 2 and isinstance(error, (HandleOperationError, FileOperationError)) and not Configuration().emulation_verbose_mode:
        return
    message = str(error)
    if isinstance(error, (HandleOperationError, FileOperationError)):
        if not NoisyApis.showFileError(em, callAddr, operation, status, code, message):
            return
    else:
        clearFileError(em, callAddr)
    if status is None:
        sys.stdout.write(f'[FILE ERROR] {code} {message}\n')
    else:
        sys.stdout.write(f'[FILE ERROR] {operation.__name__} {status:#x} {code} {message}\n')


def runFileOperation(operation, *args, failure=0, em=None, callAddr=None):
    try:
        result = operation(*args)
    except (FileOperationError, HandleOperationError) as error:
        code = error.code if isinstance(error, FileOperationError) else error.winError
        emuSimVals.setLastErrorCode(code)
        writeFileError(em, callAddr, operation, code, error)
        return failure
    except (UcError, MemoryError) as error:
        code = 8 if isinstance(error, MemoryError) else 998
        emuSimVals.setLastErrorCode(code)
        writeFileError(em, callAddr, operation, code, error)
        return failure
    clearFileError(em, callAddr)
    return result


def describeCreateFileAccess(access, result):
    names = ReverseLookUps.File.DesiredAccess
    if access & 4 and result != -1:
        names = ReverseLookUps.File.directoryDesiredAccess if getattr(HandlesDict.get(result), 'fileDirectory', False) else ReverseLookUps.File.fileDesiredAccess
    return describeFileFlags(access, names)


def describeFileFlags(value, names):
    if value in names:
        return names[value]
    remaining = value
    labels = []
    for bit, label in names.items():
        if bit and not bit & (bit - 1) and remaining & bit:
            labels.append(label)
            remaining &= ~bit
    if remaining:
        labels.append(hex(remaining))
    return " | ".join(labels) if labels else "0"


def fileAccessBits(access):
    return bool(access & 0x90000001), bool(access & 0x50000006), bool(access & 0x10010000)
def createSimDirectory(uc, pathVa, wide, security, em=None, inputPath=None):
    from .. import hookAPIs
    fs = fileSystemFor(em) if em is not None else hookAPIs.SimFileSystem
    if not pathVa and inputPath is None:
        raise FileOperationError(87, "NULL directory pathname")
    path = readSimFilePath(uc, pathVa, wide) if inputPath is None else inputPath
    if not path:
        raise FileOperationError(123, "empty directory pathname")

    if em is not None:
        path = resolveGuestFileName(uc,em,path)
    path = path.replace("/", "\\")
    if path.startswith("\\\\?\\"):
        path = path[4:]
        if any(part in (".", "..") for part in path.split("\\")):
            raise FileOperationError(50, "extended directory paths with dot components are not implemented")
    if path.startswith("\\\\") or path.upper().startswith("UNC\\"):
        raise FileOperationError(50, "UNC directory paths are not implemented")

    currentPath = fs.currentDirPath
    if currentPath.endswith(":"):
        currentPath += "\\"
    fullPath = fs.resolveMountPath(path)
    drive, tail = ntpath.splitdrive(fullPath)
    if drive.casefold() != fs.rootDir.name.rstrip("\\").casefold():
        raise FileOperationError(3, "directory drive is not present: " + fullPath)

    parts = [part for part in tail.split("\\") if part]
    if any(part.endswith((".", " ")) or any(ord(char) < 32 or char in '<>:"|?*' for char in part) for part in parts):
        raise FileOperationError(123, "invalid directory pathname: " + fullPath)
    if not parts:
        raise FileOperationError(183, "directory already exists: " + fullPath)

    node = fs.rootDir
    for part in parts[:-1]:
        node = next((child for name, child in node.childrenDir.items() if name.casefold() == part.casefold()), None)
        if node is None:
            raise FileOperationError(3, "parent directory does not exist: " + fullPath)

    directoryName = parts[-1]
    if any(name.casefold() == directoryName.casefold() for name in node.childrenDir) or any(name.casefold() == directoryName.casefold() for name in node.files):
        raise FileOperationError(183, "directory target already exists: " + fullPath)
    from .emuSubsystems import SecurityDescriptors
    from ... import processTokens
    supplied = processTokens.readObjectSecurity(uc, em, security.lpSecurityDescriptor) if security is not None and security.lpSecurityDescriptor else None

    SecurityDescriptors(uc, em).checkFileOpen(node, '', 4, True)
    node.childrenDir.update(fs.CreateNewFolder(directoryName, node))
    SecurityDescriptors(uc, em).newFileSecurity(node.childrenDir[directoryName], '', True, supplied)
    hookAPIs.art.path_artifacts.append(fullPath)
    from .emuSubsystems import DirectoryRecords
    DirectoryRecords.changed(node,directoryName,1,2)
    hookAPIs.art.directories_created.append(fullPath)
    return 1


def readSimFilePath(uc, address, wide):
    from .emuSubsystems import FileSupport
    process = getattr(uc, 'beastProcess', None)
    if process is None:
        from ... import sharemu
        em = sharemu.em
    else:
        em = process.em
    from .. import hookAPIs
    unit = 2 if wide else 1
    data = bytearray()
    for index in range(32768):
        part = bytes(uc.mem_read(address + index * unit, unit))
        if part == bytes(unit):
            return data.decode("utf-16le" if wide else FileSupport(uc, em).fileEncoding(), errors="surrogatepass" if wide else "replace")
        data.extend(part)
    raise FileOperationError(206, "filename is too long or unterminated")

def finishSimFileDeletion(node, name, path, closingHandle=None):
    from .. import hookAPIs
    pending = getattr(node, "deleteOnCloseFiles", set())
    if name.casefold() not in pending:
        return
    if any(other is not closingHandle and other.data is node and other.name.casefold() == name.casefold() and other.owners for other in HandlesDict.values()):
        return
    if any(obj.get("fileNode") is node and obj.get("fileName", "").casefold() == name.casefold() for obj in Handle.sectionObjects.values()):
        return
    pending.discard(name.casefold())
    if name in node.files:
        from .emuSubsystems import DirectoryRecords
        DirectoryRecords.changed(node,name,2,1)
        data = node.files.pop(name)
        getattr(node, "fileAttributes", {}).pop(name, None)
        getattr(node, "fileMetadata", {}).pop(name, None)
        hookAPIs.SimFileSystem.deletedFiles.append({name: data})
        hookAPIs.art.files_delete.append(path)
        hookAPIs.art.path_artifacts.append(path)

def closeSimFileHandle(handle):
    node, name = handle.data, handle.name
    if not hasattr(node, "files"):
        return
    locks = getattr(node, 'fileMetadata', {}).get(name, {}).get('rangeLocks')
    if locks is not None:
        locks.release(handle)
    if getattr(handle, "fileFlags", 0) & 0x04000000:
        pending = getattr(node, "deleteOnCloseFiles", None)
        if pending is None:
            pending = node.deleteOnCloseFiles = set()
        pending.add(name.casefold())
    finishSimFileDeletion(node, name, handle.path, handle)


def createSimFile(uc, em, pVals, wide, security, transaction=None, inputPath=None):
    from .. import hookAPIs
    filesystem = fileSystemFor(em)
    pathVa, access, share, securityVa, disposition, flags, template = pVals
    if not pathVa and inputPath is None:
        raise FileOperationError(87, "NULL filename pointer")
    if disposition not in (1, 2, 3, 4, 5) or share & ~7:
        raise FileOperationError(87, "invalid creation disposition or sharing mode")
    if flags & 0x20000000:
        raise FileOperationError(50, "NO_BUFFERING is not implemented")
    if transaction is not None and flags & 0x04000000:
        raise FileOperationError(50, "transacted DELETE_ON_CLOSE is not implemented")
    if template or (security is not None and security.lpSecurityDescriptor):
        raise FileOperationError(50, "template files are not implemented")
    path = inputPath if inputPath is not None else readSimFilePath(uc, pathVa, wide)
    storageHandle = openFileDevice(em, path, access, share, disposition, flags, security, transaction)
    if storageHandle is not None:
        return storageHandle
    try:
        entryPath, entryNode, entryName, isDirectory = fileEntry(em, path, transaction)
    except HandleOperationError as error:
        if error.winError not in (2, 3):
            raise
        isDirectory = False
    if isDirectory:
        return openFileDirectory(uc, em, path, access, share, disposition, flags, security, transaction)
    handleType = HandleType.CreateFileW if wide else HandleType.CreateFileA
    device = ntpath.basename(path.replace("/", "\\")).upper()
    if device in ("CONIN$", "CONOUT$", "NUL"):
        if transaction is not None:
            raise FileOperationError(50, "device handles cannot be transacted")
        if disposition != 3:
            raise FileOperationError(87, "console/NUL handles require OPEN_EXISTING")
        handle = Handle(handleType, data={"device": device, "fileType": 2}, name=device, path=device)
        handle.fileDevice = device
    else:
        filesystem.ensureImageFile(em, path)
        fullPath, node, fileName, error = filesystem.resolveFileEntry(path)
        if error:
            raise FileOperationError(error, "cannot resolve file: " + path)
        if emuSimVals.doesProcessNameExist(path):
            process = emuSimVals.getProcessByName(path)
            debugged, debugger = process.getDebugState()
            if debugged:
                raise FileOperationError(32, "existing simulated debugger-sharing restriction: " + path)
        if transaction is not None and any(fullPath.casefold().startswith((ntpath.join("\\".join(filesystem.getPath(parent, [])), directoryName).rstrip("\\") + "\\").casefold()) for parent, directoryName, directory in transaction["directories"]):
            raise FileOperationError(3, "parent directory is removed in this transaction")
        node, fileName = transactionFileNode(node, fileName, transaction, transaction is None and (fileAccessBits(access)[1] or disposition in (1, 2, 4, 5)))
        version = getattr(node, "transactionVersion", None)
        exists = fileName in node.files and not (version and version["deleted"])
        if exists and fileName.casefold() in getattr(node, "deleteOnCloseFiles", set()) and not share & 4:
            raise FileOperationError(5, "file is pending deletion: " + fullPath)
        if disposition == 1 and exists:
            raise FileOperationError(80, "CREATE_NEW target already exists: " + fullPath)
        if disposition in (3, 5) and not exists:
            raise FileOperationError(2, "file not found: " + fullPath)
        if disposition == 5 and not access & 0x50000002:
            raise FileOperationError(5, "TRUNCATE_EXISTING requires write access")
        attributes = getattr(node, "fileAttributes", {})
        if exists and attributes.get(fileName, 0) & 1 and (fileAccessBits(access)[1] or disposition in (2, 5)):
            raise FileOperationError(5, "file is read-only: " + fullPath)
        if exists and attributes.get(fileName, 0) & 1 and flags & 0x04000000:
            raise FileOperationError(5, "read-only file cannot be deleted on close: " + fullPath)
        requested = fileAccessBits(access)
        if flags & 0x04000000:
            requested = (requested[0], requested[1], True)
        for other in HandlesDict.values():
            if getattr(other.data, "transactionVersion", {}).get("node", other.data) is not (version["node"] if version else node) or other.name.casefold() != fileName.casefold():
                continue
            existing = fileAccessBits(getattr(other, "fileAccess", 0xC0000000))
            if getattr(other, "fileFlags", 0) & 0x04000000:
                existing = (existing[0], existing[1], True)
            otherVersion = getattr(other.data, "transactionVersion", None)
            if otherVersion is not None and otherVersion['transaction']['state'] != 'active':
                continue
            if transaction is not None and otherVersion is None and existing[1] or transaction is None and otherVersion is not None and (requested[1] or requested[2] or disposition in (1, 2, 5)):
                raise FileOperationError(6800, "incompatible transacted and ordinary file access: " + fullPath)
            otherShare = getattr(other, "fileShare", 7)
            if any((requested[index] and not otherShare & bit) or (existing[index] and not share & bit) for index, bit in enumerate((1, 2, 4))):
                raise FileOperationError(32, "incompatible sharing mode: " + fullPath)
        if version and (fileAccessBits(access)[1] or not exists or disposition in (2, 5)):
            transactionFileNode(version["node"], version["name"], transaction, True)
        if version and not version['dirty'] and transaction['registry'].transactionLocks.get(version['key']) is not transaction:
            snapshot = Dir_nodes(node.name, node.parentDir)
            snapshot.files = dict(node.files)
            snapshot.fileAttributes = dict(node.fileAttributes)
            snapshot.fileMetadata = {key: dict(value) for key, value in getattr(node, "fileMetadata", {}).items()}
            snapshot.transactionVersion = version
            snapshot.transactionReadSnapshot = True
            node = snapshot
        handle = Handle(handleType, data=node, name=fileName, path=fullPath)
        if not exists or disposition in (2, 5):
            checkTransactionFile(node, fileName, True)
            if version:
                version["deleted"] = False
            node.files[fileName] = b""
            if not exists:
                getattr(node, "fileMetadata", {}).pop(fileName, None)
            touchFileMetadata(node, fileName, True, not exists)
            if not hasattr(node, "fileAttributes"):
                node.fileAttributes = {}
            if not exists or disposition == 2:
                node.fileAttributes[fileName] = flags & 0xFFFF or 0x80
        if not exists:
            if transaction is not None:
                transaction['artifacts'].namespace('create', fullPath, version['node'], fileName, node)
            else:
                hookAPIs.art.files_create.append(fileName)
        hookAPIs.art.path_artifacts.append(fullPath)
        if disposition in (2, 4):
            emuSimVals.setLastErrorCode(183 if exists else 0)
    handle.fileAccess = access
    handle.fileShare = share
    handle.fileFlags = flags
    if not getattr(handle, "fileDevice", ""):
        handle.onClose = closeSimFileHandle
    handle.fileIoState = {'signaled': True}
    handle.filePos = 0
    handle.inherit = bool(security.bInheritHandle) if security is not None else False
    return handle.value
def getSimIoHandle(value):
    handle = getHandle(value)
    if handle is None:
        raise FileOperationError(6, "invalid file handle: " + hex(value))
    if handle.type in (HandleType.StdOutput, HandleType.StdError):
        return handle, "CONOUT$"
    if handle.type == HandleType.StdInput:
        return handle, "CONIN$"
    if handle.type == HandleType.Mailslot:
        return handle, 'MAILSLOT'
    if hasattr(handle, 'simPipe'):
        return handle, 'PIPE'
    if getattr(handle, 'fileDirectory', False):
        return handle, 'DIRECTORY'
    if handle.type not in (HandleType.CreateFileA, HandleType.CreateFileW, HandleType.CreateFile2, HandleType.charName):
        raise FileOperationError(6, "handle is not a supported file/console handle: " + hex(value))
    device = getattr(handle, "fileDevice", "") or (handle.name.upper() if handle.name.upper() in ("CONIN$", "CONOUT$", "NUL") else "")
    if device:
        return handle, device
    if not hasattr(handle.data, "files") or handle.name not in handle.data.files:
        raise FileOperationError(6, "file handle has no backing file: " + hex(value))
    checkTransactionFile(handle.data, handle.name)
    return handle, ""


def simFileContents(handle):
    data = handle.data.files[handle.name]
    if isinstance(data, str):
        if data == "EMPTY":
            raise FileOperationError(30, "legacy placeholder has no known contents: " + handle.name)
        return data.encode("utf-8", errors="surrogateescape")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("unsupported file-data type: " + type(data).__name__)
    return bytes(data)


def readSimFile(uc, hFile, bufferVa, count, countVa, overlappedVa, em=None, allowPending=True):
    from ... import processThreads
    from ...helper import emuHelpers
    if em is None:
        from ... import sharemu
        em = sharemu.em
    if overlappedVa:
        from .emuSubsystems import IoCompletion
        return IoCompletion.forProcess(em).fileTransfer(uc, hFile, bufferVa, count, countVa, overlappedVa, False)
    handle, device = getSimIoHandle(hFile)
    if overlappedVa or getattr(handle, 'fileFlags', 0) & 0x40000000:
        raise FileOperationError(50, 'overlapped ReadFile is not implemented')
    if getattr(handle, 'fileFlags', 0) & 0x20000000 and (handle.filePos % 512 or count % 512 or bufferVa % 512):
        raise FileOperationError(87, 'unaligned unbuffered file transfer')
    if not countVa or count and not bufferVa:
        raise FileOperationError(87, 'invalid synchronous read buffer/count pointer')
    emuHelpers.checkVirtualBuffer(uc, em, countVa, 4, access=2)
    if count:
        emuHelpers.checkVirtualBuffer(uc, em, bufferVa, count, access=2)
    uc.mem_write(countVa, bytes(4))
    data = readSimFileBytes(em, hFile, count)
    if data is None:
        if not allowPending:
            return None
        operation = SimFileReadOperation(handle, runFileOperation, (readSimFile, uc, hFile, bufferVa, count, countVa, 0, em, False), bufferVa, countVa)
        return processThreads.beginFileReadWait(uc, em, operation)
    if data:
        uc.mem_write(bufferVa, data)
    uc.mem_write(countVa, pack('<I', len(data)))
    if getattr(handle, 'morePipeData', False):
        raise FileOperationError(234, 'pipe message continues in the next read')
    return 1

def writeSimFile(uc, em, hFile, bufferVa, count, countVa, overlappedVa):
    from ...helper import emuHelpers
    if overlappedVa:
        from .emuSubsystems import IoCompletion
        return IoCompletion.forProcess(em).fileTransfer(uc, hFile, bufferVa, count, countVa, overlappedVa, True)
    handle, device = getSimIoHandle(hFile)
    if overlappedVa or getattr(handle, 'fileFlags', 0) & 0x40000000:
        raise FileOperationError(50, 'overlapped WriteFile is not implemented')
    if getattr(handle, 'fileFlags', 0) & 0x20000000 and (handle.filePos % 512 or count % 512 or bufferVa % 512):
        raise FileOperationError(87, 'unaligned unbuffered file transfer')
    if not countVa or count and not bufferVa:
        raise FileOperationError(87, 'invalid synchronous write buffer/count pointer')
    emuHelpers.checkVirtualBuffer(uc, em, countVa, 4, access=2)
    uc.mem_write(countVa, bytes(4))
    if count:
        emuHelpers.checkVirtualBuffer(uc, em, bufferVa, count, access=1)
    written = writeSimFileBytes(em, hFile, bytes(uc.mem_read(bufferVa, count)) if count else b'')
    uc.mem_write(countVa, pack('<I', written))
    return 1


def createSimPipePair(em, inherit=False, size=0):
    pipe = SimPipeBuffer(size)
    created = []
    try:
        for kind, access, suffix in ((HandleType.ReadPipe, 0x80000100, 'R'), (HandleType.WritePipe, 0x40000080, 'W')):
            handle = Handle(kind, data={'fileType': FILE_TYPE_PIPE}, name='AnonPipe_' + str(Handle.nextValue) + '_' + suffix)
            created.append(handle)
            handle.path = '\\\\.\\pipe\\' + handle.name
            handle.simPipe = pipe
            handle.pipeState = {'mode': 0}
            handle.fileAccess = access
            handle.fileIoState = {'signaled': True}
            handle.inherit = bool(inherit)
            handle.onClose = pipe.detach
            handle.onDuplicate = pipe.attach
            pipe.attach(handle)
        return created
    except Exception:
        for handle in created:
            handle.forceHandleRelease()
        raise

def readSimFileBytes(em, hFile, count, pipeEof=False, lockKey=0):
    from .. import hookAPIs
    handle, device = getSimIoHandle(hFile)
    if not fileAccessBits(getattr(handle, "fileAccess", 0xC0000000))[0] or handle.type in (HandleType.StdOutput, HandleType.StdError):
        raise FileOperationError(5, "handle was not opened for reading")
    if device=='TAPE':
        return handle.data['tape'].read(em,count)
    if device == 'MAILSLOT':
        from .emuSubsystems import Mailslots
        return Mailslots(em).read(hFile, count)
    if device == 'PIPE':
        if handle.type not in (HandleType.ReadPipe, HandleType.ReadWritePipe):
            raise FileOperationError(5, 'pipe endpoint was not opened for reading')
        if count and not handle.simPipe.data and not getattr(handle.simPipe, 'lengths', None) and not handle.simPipe.writeHandles and not pipeEof:
            raise FileOperationError(109, 'pipe writer has closed')
        if isinstance(handle.simPipe, MessagePipeBuffer):
            data, handle.morePipeData = handle.simPipe.readPart(count, bool(handle.pipeState['mode'] & 2))
            return data
        return handle.simPipe.read(count)
    if device.startswith('COM') and device[3:].isdigit():
        queue = handle.data['rx']
        data = bytes(queue[:count])
        del queue[:len(data)]
        return data
    if device == 'CONIN$':
        console, handle, device = SimConsoleInput.forHandle(em, hFile, True)
        return console.read(em, count)
    if device and device != "NUL":
        raise FileOperationError(50, "console input is not implemented")
    position = getattr(handle, "filePos", 0)
    data = b"" if device else simFileContents(handle)
    if not device:
        SimFileRangeLocks.forHandle(handle).check(em, handle, position, count, key=lockKey)
    chunk = data[position:position + count]
    if not device:
        handle.filePos = position + len(chunk)
        if not getattr(handle, "preserveAccessTime", False):
            touchFileMetadata(handle.data, handle.name)
        hookAPIs.art.recordFileIo(handle.path, False, len(chunk), handle.data)
    return chunk

def writeSimFileBytes(em, hFile, data, lockKey=0):
    from .. import hookAPIs
    count = len(data)
    handle, device = getSimIoHandle(hFile)
    access = getattr(handle, "fileAccess", 0xC0000000)
    if not fileAccessBits(access)[1] or handle.type == HandleType.StdInput or device == "CONIN$":
        raise FileOperationError(5, "handle was not opened for writing")
    if count > fileMaxBytes:
        raise FileOperationError(112, "write exceeds BEAST fileMaxBytes")
    if device=='TAPE':
        return handle.data['tape'].write(em,data)
    if device == 'MAILSLOT':
        from .emuSubsystems import Mailslots
        return Mailslots(em).write(hFile, data)
    if device == 'PIPE':
        if handle.type not in (HandleType.WritePipe, HandleType.ReadWritePipe):
            raise FileOperationError(5, 'pipe endpoint was not opened for writing')
        outputPipe = getattr(handle, 'pipeOutput', handle.simPipe)
        if len(outputPipe.data) + count > fileMaxBytes:
            raise FileOperationError(8, 'pipe buffer exceeds BEAST fileMaxBytes')
        return outputPipe.write(data)
    if device.startswith('COM') and device[3:].isdigit():
        queue = handle.data['tx']
        if len(queue) + count > fileMaxBytes:
            raise FileOperationError(8, 'serial transmit queue exceeds guest memory limit')
        queue.extend(data)
        return count
    if not device and count:
        oldData = simFileContents(handle)
        position = len(oldData) if access & 4 and not access & 0x50000002 else getattr(handle, "filePos", 0)
        SimFileRangeLocks.forHandle(handle).check(em, handle, position, count, writing=True, key=lockKey)
        end = position + count
        if end > fileMaxBytes:
            raise FileOperationError(112, "resulting file exceeds BEAST fileMaxBytes")
    if device == "CONOUT$":
        SimConsoleInput.forHandle(em, hFile)
        em.conout += data
    elif not device and count:
        checkTransactionFile(handle.data, handle.name, True)
        handle.data.files[handle.name] = oldData[:position] + bytes(max(0, position - len(oldData))) + data + oldData[end:]
        metadata = getattr(handle.data,'fileMetadata',{}).get(handle.name,{})
        metadata.pop('cachedSigning', None)
        if count and 'sparseClusters' in metadata:
            metadata['sparseClusters'].update(range(position//4096, (end+4095)//4096))
        handle.filePos = end
        if not getattr(handle, "preserveWriteTime", False):
            touchFileMetadata(handle.data, handle.name, True)
        elif binaryArtifacts.guestFiles is not None:
            binaryArtifacts.rememberGuestFile(handle.data, handle.name)
        hookAPIs.art.recordFileIo(handle.path, True, count, handle.data)
    return count

def simFileSeek(value, distance, method, maxPosition):
    handle, device = getSimIoHandle(value)
    if device:
        raise FileOperationError(1, "device is not seekable")
    if not any(fileAccessBits(getattr(handle, "fileAccess", 0xC0000000))[:2]):
        raise FileOperationError(5, "seeking requires read or write access")
    if method not in (0, 1, 2):
        raise FileOperationError(87, "invalid seek origin")
    base = 0 if method == 0 else getattr(handle, "filePos", 0) if method == 1 else len(simFileContents(handle))
    position = base + distance
    if position < 0:
        raise FileOperationError(131, "seek would precede the start of the file")
    if position > maxPosition:
        raise FileOperationError(87, "file position is outside the supported integer range")
    return handle, position

def completeSimFileEx(uc, em, value, buffer, count, overlapped, routine, write=False):
    from .. import hookAPIs
    from ... import processApc, processExecution, processThreads
    handle, device = getSimIoHandle(value)
    handle = getHandle(value)
    count &= 0xFFFFFFFF
    width = em.arch // 8
    if not overlapped or not routine or count and not buffer:
        raise FileOperationError(87, 'invalid completion buffer, OVERLAPPED, or callback')
    if not getattr(handle, 'fileFlags', 0) & 0x40000000:
        raise FileOperationError(87, 'completion I/O requires FILE_FLAG_OVERLAPPED')
    if device:
        raise FileOperationError(50, 'completion I/O is supported for simulated disk files')
    if not fileAccessBits(getattr(handle, 'fileAccess', 0))[1 if write else 0]:
        raise FileOperationError(5, 'file handle lacks the requested I/O access')
    if count > fileMaxBytes:
        raise FileOperationError(112, 'completion I/O exceeds BEAST fileMaxBytes')
    processThreads.checkThreadBuffer(uc, em, overlapped, width * 3 + 8, 3)
    position = int.from_bytes(uc.mem_read(overlapped + width * 2, 8), 'little')
    oldData = simFileContents(handle)
    if write and position == 0xFFFFFFFFFFFFFFFF:
        position = len(oldData)
    access = getattr(handle, 'fileAccess', 0)
    if write and access & 4 and not access & 0x50000002:
        position = len(oldData)
    if write and position + count > fileMaxBytes:
        raise FileOperationError(112, 'completion write exceeds BEAST fileMaxBytes')
    if not write and count and position >= len(oldData):
        raise FileOperationError(38, 'completion read starts at end of file')
    SimFileRangeLocks.forHandle(handle).check(em, handle, position, count, writing=write)
    transferred = count if write else min(count, len(oldData) - position) if count else 0
    if transferred:
        processThreads.checkThreadBuffer(uc, em, buffer, transferred, 1 if write else 2)
    thread = processExecution.ensureInitialThread(uc, em)
    if thread.state not in ('running', 'ready'):
        raise FileOperationError(31, 'completion caller has no runnable thread')
    if write:
        checkTransactionFile(handle.data, handle.name, True)
        payload = bytes(uc.mem_read(buffer, transferred)) if transferred else b''
        if transferred:
            data = bytearray(oldData)
            if position > len(data):
                data.extend(bytes(position - len(data)))
            data[position:position + transferred] = payload
            handle.data.files[handle.name] = bytes(data)
    elif transferred:
        uc.mem_write(buffer, oldData[position:position + transferred])
    if transferred and not getattr(handle, 'preserveWriteTime' if write else 'preserveAccessTime', False):
        touchFileMetadata(handle.data, handle.name, write)
    elif transferred and write and binaryArtifacts.guestFiles is not None:
        binaryArtifacts.rememberGuestFile(handle.data, handle.name)
    handle.fileIoState = {'signaled': True}
    uc.mem_write(overlapped, bytes(width) + transferred.to_bytes(width, 'little'))
    processApc.enqueueThreadApc(thread, routine, (0, transferred, overlapped))
    hookAPIs.art.recordFileIo(handle.path, write, transferred, handle.data)
    emuSimVals.setLastErrorCode(0)
    return 1

def transactionTimeout(uc, em, address):
    from ... import processThreads
    if not address:
        return None
    processThreads.checkThreadBuffer(uc, em, address, 8, 1)
    value = int.from_bytes(uc.mem_read(address, 8), 'little', signed=True)
    if not value:
        return None
    return (-value + 9999) // 10000 if value < 0 else max(0, (value - em.currentFileTime() + 9999) // 10000)

def nativeFileStatus(error):
    if isinstance(error, HandleOperationError):
        return error.status
    return {2: 0xC0000034, 3: 0xC000003A, 5: 0xC0000022, 6: 0xC0000008, 8: 0xC0000017, 32: 0xC0000043, 38: 0xC0000011, 50: 0xC00000BB, 80: 0xC0000035, 87: 0xC000000D, 112: 0xC000007F, 123: 0xC0000033, 183: 0xC0000035, 206: 0xC0000106, 998: 0xC0000005, 6800: 0xC0190001, 6815: 0xC0190028}.get(error.code, 0xC0000001)

def nativeFileObjectPath(uc, em, address):
    from .structures import get_OBJECT_ATTRIBUTES
    from ... import processNative, processThreads
    if not address:
        raise HandleOperationError(0xC000000D, 'file requires OBJECT_ATTRIBUTES', 87)
    processThreads.checkThreadBuffer(uc, em, address, 48 if em.arch == 64 else 24, 1)
    attributes = get_OBJECT_ATTRIBUTES(uc, address, em)
    if attributes.Length != (48 if em.arch == 64 else 24) or attributes.Attributes & ~0xC2:
        raise HandleOperationError(0xC000000D, 'invalid file OBJECT_ATTRIBUTES', 87)
    if attributes.SecurityDescriptor or attributes.SecurityQualityOfService:
        raise HandleOperationError(0xC00000BB, 'explicit object security is not implemented', 50)
    name = processNative.readNativeUnicode(uc, em, attributes.ObjectName)
    if not name or '\0' in name:
        raise HandleOperationError(0xC0000033, 'invalid native file name', 123)
    if not attributes.RootDirectory and name.casefold().startswith(('\\device\\mailslot\\', '\\??\\mailslot\\', '\\dosdevices\\mailslot\\')):
        name = '\\\\.\\' + name.split('\\', 2)[2]
    elif not attributes.RootDirectory and name.casefold().startswith(('\\??\\pipe\\', '\\dosdevices\\pipe\\')):
        name = '\\\\.\\' + name.split('\\', 2)[2]
    elif name.startswith('\\??\\'):
        name = name[4:]
    elif name.startswith('\\DosDevices\\'):
        name = name[12:]
    if len(name) == 2 and name[1] == ':' and not attributes.RootDirectory:
        name = '\\\\.\\' + name
    if attributes.RootDirectory:
        root = getHandle(attributes.RootDirectory)
        if not getattr(root, 'fileDirectory', False) or ntpath.isabs(name):
            raise HandleOperationError(0xC0000024, 'relative native file name requires a directory handle', 6)
        name = ntpath.join(root.path, name)
    return name, bool(attributes.Attributes & 2)


def createNativeFileHandle(uc, em, args):
    from .. import hookAPIs
    from ... import processNative, processThreads
    output, access, attributes, ioStatus, allocation, fileAttributes, share, disposition, options, ea, eaLength = args
    processNative.validateCreationOutputs(uc, em, [(output, em.arch // 8), (ioStatus, em.arch // 4)])
    path, inherit = nativeFileObjectPath(uc, em, attributes)
    copyIntent = 0
    if options & 0x10000000:
        width = em.arch // 8
        if eaLength != (24 if width == 8 else 16) or not ea:
            raise HandleOperationError(0xc000000d, 'invalid extended create information size', 87)
        processThreads.checkThreadBuffer(uc, em, ea, eaLength, 1)
        data = uc.mem_read(ea, eaLength)
        copyIntent = int.from_bytes(data[:8], 'little')
        ea = int.from_bytes(data[8:8+width], 'little')
        eaLength = int.from_bytes(data[8+width:12+width], 'little')
        if copyIntent & ~3:
            raise HandleOperationError(0xc000000d, 'unsupported extended create flags', 87)
        options &= ~0x10000000
    if disposition > 5 or share & ~7 or options & ~(0x20487f if copyIntent else 0x204877) or options & 0x30 == 0x30 or options & 0x41 == 0x41:
        raise HandleOperationError(0xC00000BB, 'unsupported native file disposition or options', 50)
    initialEas = None
    if ea or eaLength:
        from .emuSubsystems import NativeFileProbes
        if not ea or not eaLength:
            raise HandleOperationError(0xC000000D, 'incomplete initial EA list')
        if fileVolume(em)['fileSystem'].upper() != 'NTFS':
            raise HandleOperationError(0xC000004F, 'volume does not support extended attributes')
        probes = NativeFileProbes(uc, em)
        initialEas = probes.updateEas({}, probes.readEaList(ea, eaLength, True))
    if options & 0x30 and not access & (0x100000 | 0xF0000000):
        raise HandleOperationError(0xC000000D, 'synchronous file requires SYNCHRONIZE access', 87)
    if allocation:
        processThreads.checkThreadBuffer(uc, em, allocation, 8, 1)
        reserve = int.from_bytes(uc.mem_read(allocation, 8), 'little', signed=True)
        if reserve < 0 or reserve > fileMaxBytes:
            raise HandleOperationError(0xC000000D, 'invalid native file allocation size', 87)
    if path.casefold().startswith('\\\\.\\mailslot\\'):
        from .emuSubsystems import Mailslots
        if disposition != 1 or allocation or ea or eaLength or options & ~0x70:
            raise HandleOperationError(0xc000000d, 'invalid mailslot client open', 87)
        value = Mailslots(em).open(path, access, 3, 0)
        handle = getHandle(value)
        handle.nativeFileOptions, handle.inherit = options, inherit
        handle.fileFlags = 0 if options & 0x30 else 0x40000000
        handle.fileIoState = {'signaled': True}
        try:
            uc.mem_write(output, value.to_bytes(em.arch // 8, 'little'))
            writeNativeIoStatus(uc, em, ioStatus, 0, 1)
        except Exception:
            handle.forceHandleRelease()
            raise
        return 0
    transaction = getAmbientFileTransaction(uc, em)
    fullPath, node, name, error = hookAPIs.SimFileSystem.resolveFileEntry(path)
    if node and name.casefold() in getattr(node, "deleteOnCloseFiles", ()):
        raise HandleOperationError(0xC0000056, "file is pending deletion", 5)
    if options & 1:
        if transaction is not None and disposition != 1:
            raise HandleOperationError(0xC00000BB, 'transacted directory creation is not implemented', 50)
        try:
            directoryPath, directoryNode, directoryName, isDirectory = fileEntry(em, path, transaction)
            if not isDirectory:
                raise HandleOperationError(0xC0000103, 'target is not a directory', 267)
            exists = True
        except HandleOperationError as error:
            if error.winError not in (2, 3):
                raise
            exists = False
        if exists and disposition == 2:
            raise HandleOperationError(0xC0000035, 'directory already exists', 183)
        if disposition not in (1, 2, 3):
            raise HandleOperationError(0xC000000D, 'invalid directory disposition', 87)
        if not exists:
            if disposition == 1:
                raise HandleOperationError(0xC000003A, 'directory does not exist', 3)
            created = createNativeDirectory(em, path, record=False)
        flags = 0x02000000 | (options & 0x200000) | (0 if options & 0x30 else 0x40000000)
        try:
            value = openFileDirectory(uc, em, path, access, share, 3, flags, None, transaction)
        except (HandleOperationError, FileOperationError, UcError):
            if not exists:
                del created.parentDir.childrenDir[created.name]
            raise
        handle = getHandle(value)
        if not exists:
            hookAPIs.art.directories_created.append(handle.path)
        information = 1 if exists else 2
    else:
        if options & 0x40 and node and any(item.casefold() == name.casefold() for item in node.childrenDir):
            raise HandleOperationError(0xC00000BA, 'native file target is a directory', 5)
        if not disposition and not access & (0x10000 | 0x10000000):
            raise HandleOperationError(0xC0000022, 'FILE_SUPERSEDE requires DELETE access', 5)
        winDisposition = {0: 2, 1: 3, 2: 1, 3: 4, 4: 5, 5: 2}[disposition]
        flags = (fileAttributes or 0x80) | (0 if options & 0x30 else 0x40000000) | (0 if options & 0x40 else 0x02000000)
        for option, flag in ((8, 0x20000000), (0x200000, 0x200000), (2, 0x80000000), (4, 0x08000000), (0x800, 0x10000000), (0x4000, 0x02000000)):
            if options & option:
                flags |= flag
        value = createSimFile(uc, em, [0, access, share, 0, winDisposition, flags, 0], True, None, transaction, path)
        handle = getHandle(value)
        existed = getattr(handle, 'fileExistedAtOpen', disposition != 2)
        information = (0 if disposition == 0 else 3 if disposition in (4, 5) else 1) if existed else 2
    if (initialEas is not None and information in (0, 2, 3)) or information == 0:
        entry = getattr(handle, 'fileDirectory', False)
        leaf = '' if entry else handle.name
        fileMetadata(handle.data, leaf, entry)
        handle.data.fileMetadata[leaf]['extendedAttributes'] = initialEas or {}
    handle.inherit = inherit
    handle.copyIntent = copyIntent
    handle.nativeFileOptions = options
    handle.fileIoState = {'signaled': True}
    uc.mem_write(output, handle.value.to_bytes(em.arch // 8, 'little'))
    writeNativeIoStatus(uc, em, ioStatus, 0, information)
    return 0

def getAmbientFileTransaction(uc, em):
    from ... import processExecution
    thread = processExecution.ensureInitialThread(uc, em)
    value = getattr(thread, 'transactionHandle', 0)
    return getFileTransaction(value) if value else None

def nativeFileIo(uc, em, args, writing):
    from .. import hookAPIs
    from ... import processApc, processExecution, processSync, processThreads
    value, eventValue, routine, context, ioStatus, buffer, count, offset, key = args
    count &= 0xFFFFFFFF
    processThreads.checkThreadBuffer(uc, em, ioStatus, em.arch // 4)
    handle, device = getSimIoHandle(value)
    getHandle(value)
    if device == 'MAILSLOT':
        from .emuSubsystems import IoCompletion
        if offset or key or bool(handle.data['reader']) == writing:
            return 0xc000000d if offset or key else 0xc0000022
        if not fileAccessBits(handle.fileAccess)[1 if writing else 0]:
            return 0xc0000022
        if count > fileMaxBytes:
            return 0xc0000017
        if count:
            processThreads.checkThreadBuffer(uc, em, buffer, count, 1 if writing else 2)
        return IoCompletion.forProcess(em).nativeSubmit(uc, args, 'mailslot', (buffer, count, writing))
    if device or getattr(handle, 'fileDirectory', False):
        raise HandleOperationError(0xC00000BB, 'native I/O supports ordinary simulated disk files without a key', 50)
    if count > fileMaxBytes:
        raise HandleOperationError(0xC000007F, 'native I/O exceeds fileMaxBytes', 112)
    if not fileAccessBits(getattr(handle, 'fileAccess', 0))[1 if writing else 0]:
        raise HandleOperationError(0xC0000022, 'file handle lacks requested I/O access', 5)
    synchronous = bool(getattr(handle, 'nativeFileOptions', 0) & 0x30) or not getattr(handle, 'fileFlags', 0) & 0x40000000
    position = None
    if offset:
        processThreads.checkThreadBuffer(uc, em, offset, 8, 1)
        position = int.from_bytes(uc.mem_read(offset, 8), 'little', signed=True)
    if position is None or position == -2:
        if not synchronous:
            raise HandleOperationError(0xC000000D, 'asynchronous file requires explicit byte offset', 87)
        position = handle.filePos
    data = simFileContents(handle)
    if writing and (position == -1 or handle.fileAccess & 4 and not handle.fileAccess & 0x50000002):
        position = len(data)
    if position < 0:
        raise HandleOperationError(0xC000000D, 'invalid native file offset', 87)
    if writing and position + count > fileMaxBytes:
        raise HandleOperationError(0xC000007F, 'write exceeds fileMaxBytes', 112)
    from ... import processTokens
    lockKey = processTokens.tokenNumber(uc, em, key, 4) if key else 0
    SimFileRangeLocks.forHandle(handle).check(em, handle, position, count, writing=writing, key=lockKey)
    if count:
        processThreads.checkThreadBuffer(uc, em, buffer, count, 1 if writing else 2)
    event = processSync.getSyncObject(eventValue, 'Event', 2) if eventValue else None
    thread = processExecution.ensureInitialThread(uc, em) if routine else None
    if writing:
        checkTransactionFile(handle.data, handle.name, True)
        payload = bytes(uc.mem_read(buffer, count)) if count else b''
        if count:
            handle.data.files[handle.name] = data[:position] + bytes(max(0, position - len(data))) + payload + data[position + count:]
        transferred, status = count, 0
    else:
        payload = data[position:position + count]
        transferred = len(payload)
        status = 0xC0000011 if count and not transferred else 0
        if payload:
            uc.mem_write(buffer, payload)
    if synchronous and not status:
        handle.filePos = position + transferred
    if transferred and not getattr(handle, "preserveWriteTime" if writing else "preserveAccessTime", False):
        touchFileMetadata(handle.data, handle.name, writing)
    elif transferred and writing and binaryArtifacts.guestFiles is not None:
        binaryArtifacts.rememberGuestFile(handle.data, handle.name)
    handle.fileIoState = {"signaled": True}
    writeNativeIoStatus(uc, em, ioStatus, status, transferred)
    if event is not None:
        processSync.changeSyncEvent(uc, em, eventValue, True)
    if routine and not status:
        processApc.enqueueThreadApc(thread, routine, (context, ioStatus, 0))
    hookAPIs.art.recordFileIo(handle.path, writing, transferred, handle.data)
    return status

def runFileBatchOperation(operation, uc, em, arguments, native=False, failure=0, ioStatus=0, callAddr=None):
    try:
        result = operation(uc, em, *arguments)
    except (HandleOperationError, FileOperationError, UcError) as error:
        status = nativeFileStatus(error) if not isinstance(error, UcError) else 0xC0000005
        code = error.winError if isinstance(error, HandleOperationError) else error.code if isinstance(error, FileOperationError) else 998
        writeFileError(em, callAddr, operation, code, error, status)
        if native:
            if ioStatus:
                try:
                    writeNativeIoStatus(uc, em, ioStatus, status, 0)
                except (HandleOperationError, UcError):
                    pass
            return status
        emuSimVals.setLastErrorCode(code)
        return failure
    clearFileError(em, callAddr)
    return result

def logFileApiArguments(uc, em, types, names, arguments, outputs=()):
    from ...helper.structHelpers import getLookUpVal
    from .. import hookAPIs
    from ... import processNative
    values = list(arguments)
    enums = {'fInfoLevelId': {0: 'FindExInfoStandard', 1: 'FindExInfoBasic'}, 'fSearchOp': {0: 'FindExSearchNameMatch', 1: 'FindExSearchLimitToDirectories', 2: 'FindExSearchLimitToDevices'}, 'fInfoLevel': {0: 'GetFileExInfoStandard'}, 'FileInformationClass': {1: 'FileDirectoryInformation', 2: 'FileFullDirectoryInformation', 3: 'FileBothDirectoryInformation', 4: 'FileBasicInformation', 5: 'FileStandardInformation', 6: 'FileInternalInformation', 7: 'FileEaInformation', 8: 'FileAccessInformation', 9: 'FileNameInformation', 12: 'FileNamesInformation', 14: 'FilePositionInformation', 16: 'FileModeInformation', 17: 'FileAlignmentInformation', 18: 'FileAllInformation', 20: 'FileEndOfFileInformation', 34: 'FileNetworkOpenInformation', 35: 'FileAttributeTagInformation', 37: 'FileIdBothDirectoryInformation', 38: 'FileIdFullDirectoryInformation', 59: 'FileIdInformation', 60: 'FileIdExtdDirectoryInformation', 63: 'FileIdExtdBothDirectoryInformation'}, 'FsInformationClass': {1: 'FileFsVolumeInformation', 3: 'FileFsSizeInformation', 4: 'FileFsDeviceInformation', 5: 'FileFsAttributeInformation', 7: 'FileFsFullSizeInformation', 11: 'FileFsSectorSizeInformation'}, 'FileInformationClassWin32': {0: 'FileBasicInfo', 1: 'FileStandardInfo', 2: 'FileNameInfo', 6: 'FileEndOfFileInfo', 9: 'FileAttributeTagInfo', 18: 'FileIdInfo'}, 'dwIoControlCode': {0x7405C: 'IOCTL_DISK_GET_LENGTH_INFO', 0x70000: 'IOCTL_DISK_GET_DRIVE_GEOMETRY', 0x700A0: 'IOCTL_DISK_GET_DRIVE_GEOMETRY_EX', 0x2D5140: 'IOCTL_STORAGE_READ_CAPACITY', 0x2D1080: 'IOCTL_STORAGE_GET_DEVICE_NUMBER', 0x2D1400: 'IOCTL_STORAGE_QUERY_PROPERTY', 0x2D4800: 'IOCTL_STORAGE_CHECK_VERIFY', 0x2D0800: 'IOCTL_STORAGE_CHECK_VERIFY2', 0x74800: 'IOCTL_DISK_CHECK_VERIFY', 0x70024: 'IOCTL_DISK_IS_WRITABLE', 0x560000: 'IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS'}}
    enums['IoControlCode'] = enums['dwIoControlCode']
    for index, (kind, name, value) in enumerate(zip(types, names, arguments)):
        try:
            if index in outputs:
                values[index] = hex(value) if value else 'NULL'
            elif kind == 'FILE_INFO_BY_HANDLE_CLASS':
                values[index] = getLookUpVal(value, enums['FileInformationClassWin32'])
            elif name in enums:
                values[index] = getLookUpVal(value, enums[name])
            elif name == 'dwCopyFlags':
                values[index] = describeFileFlags(value & 0xFFFFFFFF, {1: 'COPY_FILE_FAIL_IF_EXISTS', 2: 'COPY_FILE_RESTARTABLE', 4: 'COPY_FILE_OPEN_SOURCE_FOR_WRITE', 8: 'COPY_FILE_ALLOW_DECRYPTED_DESTINATION', 0x800: 'COPY_FILE_COPY_SYMLINK', 0x1000: 'COPY_FILE_NO_BUFFERING', 0x10000000: 'COPY_FILE_REQUEST_COMPRESSED_TRAFFIC'})
            elif name == 'dwAdditionalFlags':
                values[index] = describeFileFlags(value, {1: 'FIND_FIRST_EX_CASE_SENSITIVE', 2: 'FIND_FIRST_EX_LARGE_FETCH', 4: 'FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY'})
            elif name == 'QueryFlags':
                values[index] = describeFileFlags(value, {1: 'SL_RESTART_SCAN', 2: 'SL_RETURN_SINGLE_ENTRY', 4: 'SL_INDEX_SPECIFIED', 8: 'SL_RETURN_ON_DISK_ENTRIES_ONLY', 16: 'SL_NO_CURSOR_UPDATE_QUERY'})
            elif name == 'dwFileAttributes':
                values[index] = describeFileFlags(value, ReverseLookUps.File.FlagsAndAttribute)
            elif kind in ('LPCSTR', 'LPCWSTR'):
                values[index] = readSimFilePath(uc, value, kind == 'LPCWSTR') if value else 'NULL'
            elif kind == 'PUNICODE_STRING':
                values[index] = processNative.creationUnicodeLog(uc, em, value) if value else 'NULL'
            elif kind == 'LPFILETIME':
                values[index] = fileLogFields(uc, value, [('FILETIME', name, 0, 8, 'time')]) if value else 'NULL'
            elif kind == 'LPOVERLAPPED':
                values[index] = hookAPIs.logOverlapped(uc, em, value) if value else 'NULL'
            elif kind == 'HANDLE':
                handle = HandlesDict.get(value)
                values[index] = hex(value) + (' (' + handle.type.name + ': ' + str(handle.path or handle.name) + ')' if handle is not None else '')
            elif kind in ('BOOL', 'BOOLEAN'):
                values[index] = 'TRUE' if value else 'FALSE'
            else:
                values[index] = hex(value) if isinstance(value, int) else value
        except (HandleOperationError, FileOperationError, UcError, UnicodeError, ValueError):
            values[index] = hex(value) + ' (unreadable)'
    return values

def logFileOutputText(uc, address, capacity, wide):
    from .. import hookAPIs
    if not address:
        return 'NULL'
    width = 2 if wide else 1
    data = bytearray()
    for index in range(min(capacity, 32768)):
        part = bytes(uc.mem_read(address + index * width, width))
        if part == bytes(width):
            break
        data.extend(part)
    return data.decode('utf-16-le' if wide else hookAPIs._codepage_to_python_enc(0), errors='replace')

def logFileEnvironmentBlock(uc, em, address, wide):
    from ... import processNative
    from beast.beast import processCreation
    allocation = getattr(processCreation.processEnvironmentManager(em), 'snapshots', {}).get(address)
    if not allocation:
        return hex(address)
    text = bytes(uc.mem_read(address, allocation[1])).decode('utf-16-le' if wide else 'cp437', errors='replace')
    return processNative.creationNamedLog(address, [('WCHAR[]' if wide else 'CHAR[]', 'Environment[' + str(index) + ']', item) for index, item in enumerate(text.split('\0')) if item])

def logFileDeviceBuffers(uc, em, values, arguments, native, completed):
    codeIndex, inputIndex, inputSizeIndex, outputIndex, capacityIndex = (5, 6, 7, 8, 9) if native else (1, 2, 3, 4, 5)
    code, inputAddress, inputSize, output, capacity = [arguments[index] for index in (codeIndex, inputIndex, inputSizeIndex, outputIndex, capacityIndex)]
    propertyId = None
    try:
        if code == 0x2D1400 and inputAddress and inputSize >= 8:
            propertyId = int.from_bytes(uc.mem_read(inputAddress, 4), 'little')
            values[inputIndex] = fileLogFields(uc, inputAddress, [('STORAGE_PROPERTY_ID', 'PropertyId', 0, 4, {0: 'StorageDeviceProperty', 1: 'StorageAdapterProperty', 6: 'StorageAccessAlignmentProperty', 7: 'StorageDeviceSeekPenaltyProperty', 8: 'StorageDeviceTrimProperty'}), ('STORAGE_QUERY_TYPE', 'QueryType', 4, 4, {0: 'PropertyStandardQuery', 1: 'PropertyExistsQuery', 2: 'PropertyMaskQuery'})], inputSize)
        if completed and output and capacity:
            count = int.from_bytes(uc.mem_read(arguments[4] + em.arch // 8, em.arch // 8), 'little') if native else int.from_bytes(uc.mem_read(arguments[6], 4), 'little') if arguments[6] else int.from_bytes(uc.mem_read(arguments[7] + em.arch // 8, em.arch // 8), 'little')
            values[outputIndex] = logDeviceInformation(uc, output, min(count, capacity), code, propertyId)
    except (HandleOperationError, UcError, ValueError):
        pass
    return values

def logFileBatchArguments(uc, em, types, names, values, success):
    from .. import hookAPIs
    from ... import processNative
    from .structures import get_SECURITY_ATTRIBUTES
    from ...helper.structHelpers import getLookUpVal, makeStructVals
    result = list(values)
    for index, (kind, name, value) in enumerate(zip(types, names, values)):
        try:
            if kind == 'PUNICODE_STRING':
                result[index] = processNative.creationUnicodeLog(uc, em, value) if value else 'NULL'
            elif kind == 'POBJECT_ATTRIBUTES':
                result[index] = processNative.creationObjectLog(uc, em, value) if value else 'NULL'
            elif kind == 'PIO_STATUS_BLOCK' and value:
                result[index] = logNativeIoStatus(uc, em, value, success and ('CreateDisposition' in names or 'OpenOptions' in names))
            elif kind == 'LPSECURITY_ATTRIBUTES':
                result[index] = makeStructVals(uc, get_SECURITY_ATTRIBUTES(uc, value, em), value) if value else 'NULL'
            elif kind in ('LPCWSTR', 'LPWSTR', 'LPCSTR'):
                result[index] = readSimFilePath(uc, value, kind != 'LPCSTR') if value else 'NULL'
            elif kind == 'PHANDLE' and success:
                result[index] = processNative.creationNamedLog(value, [('HANDLE', name, hex(int.from_bytes(uc.mem_read(value, em.arch // 8), 'little')))])
            elif kind == 'PLARGE_INTEGER':
                result[index] = hookAPIs.logApcInterval(uc, em, value)
            elif kind == 'LPGUID':
                if value:
                    data = bytes(uc.mem_read(value, 16))
                    result[index] = processNative.creationNamedLog(value, [('ULONG', 'Data1', hex(int.from_bytes(data[:4], 'little'))), ('USHORT', 'Data2', hex(int.from_bytes(data[4:6], 'little'))), ('USHORT', 'Data3', hex(int.from_bytes(data[6:8], 'little'))), ('BYTE[8]', 'Data4', ' '.join(hex(item) for item in data[8:]))])
                else:
                    result[index] = 'NULL'
            elif kind == 'PUSHORT' and name == 'pusMiniVersion':
                result[index] = processNative.creationNamedLog(value, [('USHORT', 'MiniVersion', getLookUpVal(int.from_bytes(uc.mem_read(value, 2), 'little'), {0: 'TXFS_MINIVERSION_COMMITTED_VIEW', 0xFFFE: 'TXFS_MINIVERSION_DEFAULT_VIEW', 0xFFFF: 'TXFS_MINIVERSION_DIRTY_VIEW'}))]) if value else 'NULL'
            elif name == 'CreateOptions' and 'Transaction' in ''.join(names):
                result[index] = describeFileFlags(value, {0: '0', 1: 'TRANSACTION_DO_NOT_PROMOTE'})
            elif name == 'DesiredAccess' and 'Transaction' in ''.join(names):
                result[index] = describeFileFlags(value, {**handleAccessNames, 1: 'TRANSACTION_QUERY_INFORMATION', 2: 'TRANSACTION_SET_INFORMATION', 4: 'TRANSACTION_ENLIST', 8: 'TRANSACTION_COMMIT', 16: 'TRANSACTION_ROLLBACK', 32: 'TRANSACTION_PROPAGATE', 64: 'TRANSACTION_RIGHT_RESERVED1', 0x1F007F: 'TRANSACTION_ALL_ACCESS'})
            elif name in ('DesiredAccess', 'dwDesiredAccess'):
                result[index] = describeFileFlags(value, {**fileHandleAccessNames, **ReverseLookUps.File.DesiredAccess})
            elif name in ('ShareAccess', 'dwShareMode'):
                result[index] = describeFileFlags(value, ReverseLookUps.File.ShareMode)
            elif name == 'FileAttributes':
                result[index] = describeFileFlags(value, ReverseLookUps.File.FlagsAndAttribute)
            elif name == 'dwFlagsAndAttributes':
                result[index] = describeFileFlags(value, {**ReverseLookUps.File.FlagsAndAttribute, 0x80000000: 'FILE_FLAG_WRITE_THROUGH', 0x40000000: 'FILE_FLAG_OVERLAPPED', 0x20000000: 'FILE_FLAG_NO_BUFFERING', 0x10000000: 'FILE_FLAG_RANDOM_ACCESS', 0x08000000: 'FILE_FLAG_SEQUENTIAL_SCAN', 0x04000000: 'FILE_FLAG_DELETE_ON_CLOSE', 0x02000000: 'FILE_FLAG_BACKUP_SEMANTICS', 0x01000000: 'FILE_FLAG_POSIX_SEMANTICS', 0x00200000: 'FILE_FLAG_OPEN_REPARSE_POINT', 0x00100000: 'FILE_FLAG_OPEN_NO_RECALL'})
            elif name == 'CreateDisposition':
                result[index] = getLookUpVal(value, {0: 'FILE_SUPERSEDE', 1: 'FILE_OPEN', 2: 'FILE_CREATE', 3: 'FILE_OPEN_IF', 4: 'FILE_OVERWRITE', 5: 'FILE_OVERWRITE_IF'})
            elif name in ('CreateOptions', 'OpenOptions'):
                result[index] = describeFileFlags(value, {1: 'FILE_DIRECTORY_FILE', 2: 'FILE_WRITE_THROUGH', 4: 'FILE_SEQUENTIAL_ONLY', 0x10: 'FILE_SYNCHRONOUS_IO_ALERT', 0x20: 'FILE_SYNCHRONOUS_IO_NONALERT', 0x40: 'FILE_NON_DIRECTORY_FILE', 0x800: 'FILE_RANDOM_ACCESS', 0x4000: 'FILE_OPEN_FOR_BACKUP_INTENT'})
            elif name == 'dwCreationDisposition':
                result[index] = getLookUpVal(value, ReverseLookUps.File.CreationDistribution)
            elif name == 'dwFlags':
                result[index] = describeFileFlags(value, {1: 'MOVEFILE_REPLACE_EXISTING', 2: 'MOVEFILE_COPY_ALLOWED', 4: 'MOVEFILE_DELAY_UNTIL_REBOOT', 8: 'MOVEFILE_WRITE_THROUGH'})
            elif kind in ('BOOL', 'BOOLEAN'):
                result[index] = 'TRUE' if value else 'FALSE'
            elif isinstance(value, int):
                result[index] = hex(value)
        except (HandleOperationError, UcError, ValueError, OSError):
            result[index] = hex(value) + ' (unreadable)' if isinstance(value, int) else value
    return result


class SimFileSeedLoader:
    def __init__(self, filesystem):
        self.filesystem = filesystem
        self.root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..', '..', 'filesystem'))
        self.rootReal = os.path.normcase(os.path.realpath(self.root))
        self.totalBytes = 0
        self.report = {'supplied': 0, 'defaults': 0, 'directories': 0, 'skipped': [], 'bytes': 0}

    def directory(self, parts):
        node = self.filesystem.rootDir
        for part in parts:
            if part in ('', '.', '..') or part.endswith(('.', ' ')) or any(ord(char) < 32 or char in '<>:"|?*\\/' for char in part):
                raise ValueError('supplied name cannot be represented as a Windows path: ' + part)
            if any(name.casefold() == part.casefold() for name in node.files):
                raise ValueError('supplied directory conflicts with a simulated file: ' + part)
            name = next((name for name in node.childrenDir if name.casefold() == part.casefold()), None)
            if name is None:
                name = part
                node.childrenDir[name] = Dir_nodes(name, node)
                self.report['directories'] += 1
            node = node.childrenDir[name]
        return node

    def publish(self, parts, data, supplied=False):
        node = self.directory(parts[:-1])
        name = parts[-1]
        if name in ('', '.', '..') or name.endswith(('.', ' ')) or any(ord(char) < 32 or char in '<>:"|?*\\/' for char in name):
            raise ValueError('supplied name cannot be represented as a Windows filename: ' + name)
        if any(item.casefold() == name.casefold() for item in node.childrenDir):
            raise ValueError('supplied file conflicts with a simulated directory: ' + name)
        name = next((item for item in node.files if item.casefold() == name.casefold()), name)
        if not supplied and name in node.files:
            return
        node.files[name] = bytes(data)
        fileMetadata(node, name)
        node.fileMetadata[name]['seedSource'] = True
        self.report['supplied' if supplied else 'defaults'] += 1
        if supplied:
            self.report['bytes'] += len(data)


    def defaults(self):
        self.publish(('Windows', 'win.ini'), b'[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n')
        self.publish(('Windows', 'system.ini'), b'[boot]\r\n[drivers]\r\nwave=mmdrv.dll\r\ntimer=timer.drv\r\n[mci]\r\n')
        self.publish(('Windows', 'System32', 'drivers', 'etc', 'hosts'), b'# Local host mappings\r\n127.0.0.1 localhost\r\n::1 localhost\r\n')
        for name in dict.fromkeys(['Administrator', 'Public'] + list(self.filesystem.users)):
            self.publish(('Users', name, 'Documents', 'notes.txt'), b'Meeting notes\r\nReview the project schedule and follow up on outstanding tasks.\r\n')
            self.publish(('Users', name, 'Documents', 'settings.ini'), b'[Application]\r\nLanguage=en-US\r\nAutoSave=1\r\n[Recent]\r\nDocument=notes.txt\r\n')
            self.publish(('Users', name, 'Documents', 'contacts.csv'), b'Name,Email\r\nAlex Morgan,alex@example.com\r\nSam Taylor,sam@example.com\r\n')
            self.publish(('Users', name, 'Documents', 'settings.json'), b'{"language":"en-US","autosave":true,"recentFiles":["notes.txt"]}\r\n')

    def checkPath(self, path, directory=False):
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('links and reparse points are not imported: ' + path)
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            raise ValueError('supplied entry is not a regular ' + ('directory' if directory else 'file') + ': ' + path)
        if not directory and info.st_nlink != 1:
            raise ValueError('hard-linked files are not imported: ' + path)
        resolved = os.path.normcase(os.path.realpath(path))
        if os.path.commonpath((self.rootReal, resolved)) != self.rootReal:
            raise ValueError('supplied entry resolves outside the filesystem folder: ' + path)
        return info

    def windowsHandlePath(self, descriptor):
        import ctypes
        import msvcrt
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        query = kernel.GetFinalPathNameByHandleW
        query.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        query.restype = ctypes.c_uint32
        handle = msvcrt.get_osfhandle(descriptor)
        size = query(handle, None, 0, 0)
        if not size:
            raise OSError(ctypes.get_last_error(), 'cannot verify supplied file handle')
        buffer = ctypes.create_unicode_buffer(size + 1)
        count = query(handle, buffer, len(buffer), 0)
        if not count or count >= len(buffer):
            raise OSError(ctypes.get_last_error(), 'cannot verify supplied file path')
        path = buffer.value
        if path.startswith('\\\\?\\UNC\\'):
            path = '\\\\' + path[8:]
        elif path.startswith('\\\\?\\'):
            path = path[4:]
        return os.path.normcase(os.path.realpath(path))

    def read(self, path):
        before = self.checkPath(path)
        if before.st_size > fileMaxBytes or self.totalBytes + before.st_size > fileMaxBytes * 4:
            raise ValueError('supplied files exceed the in-memory file size limit: ' + path)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise ValueError('supplied file changed before it could be imported: ' + path)
            if os.name == 'nt' and os.path.commonpath((self.rootReal, self.windowsHandlePath(descriptor))) != self.rootReal:
                raise ValueError('opened file is outside the filesystem folder: ' + path)
            self.checkPath(path)
            data = bytearray()
            while len(data) <= fileMaxBytes:
                chunk = os.read(descriptor, min(0x100000, fileMaxBytes + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            after = os.fstat(descriptor)
            if len(data) > fileMaxBytes or len(data) != before.st_size or (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
                raise ValueError('supplied file changed while being imported: ' + path)
            self.totalBytes += len(data)
            return bytes(data)
        finally:
            os.close(descriptor)

    def load(self):
        self.defaults()
        if not os.path.lexists(self.root):
            return self.report
        try:
            self.checkPath(self.root, True)
        except (OSError, ValueError) as error:
            self.report['skipped'].append(str(error))
            print('[FILESYSTEM SEED]', error)
            return self.report
        pending = [(self.root, ())]
        seen = set()
        while pending:
            path, parts = pending.pop()
            try:
                self.checkPath(path, True)
                with os.scandir(path) as scan:
                    entries = sorted(scan, key=lambda entry: (entry.name.casefold(), entry.name))
                for entry in entries:
                    relative = parts + (entry.name,)
                    try:
                        key = '\\'.join(relative).casefold()
                        if key in seen:
                            raise ValueError('case-insensitive supplied name collision: ' + entry.path)
                        seen.add(key)
                        info = os.lstat(entry.path)
                        if stat.S_ISDIR(info.st_mode):
                            self.checkPath(entry.path, True)
                            self.directory(relative)
                            pending.append((entry.path, relative))
                        else:
                            self.publish(relative, self.read(entry.path), True)
                    except (OSError, ValueError) as error:
                        self.report['skipped'].append(str(error))
                        print('[FILESYSTEM SEED]', error)
            except (OSError, ValueError) as error:
                self.report['skipped'].append(str(error))
                print('[FILESYSTEM SEED]', error)
        return self.report


def createSimFile(uc, em, pVals, wide, security, transaction=None, inputPath=None):
    from .. import hookAPIs
    from ... import peInfo
    pathVa, access, share, securityVa, disposition, flags, template = pVals
    if not pathVa and inputPath is None:
        raise FileOperationError(87, "NULL filename pointer")
    if disposition not in (1, 2, 3, 4, 5) or share & ~7:
        raise FileOperationError(87, "invalid creation disposition or sharing mode")
    if transaction is not None and flags & 0x04000000:
        raise FileOperationError(50, "transacted DELETE_ON_CLOSE is not implemented")
    from .emuSubsystems import SecurityDescriptors
    from ... import processTokens
    if template:
        raise FileOperationError(50, "template files are not implemented")
    path = inputPath if inputPath is not None else readSimFilePath(uc, pathVa, wide)
    path = resolveGuestFileName(uc,em,path,True)
    storageHandle = openFileDevice(em, path, access, share, disposition, flags, security, transaction)
    if storageHandle is not None:
        return storageHandle
    try:
        entryPath, entryNode, entryName, isDirectory = fileEntry(em, path, transaction, expanded=True)
    except HandleOperationError as error:
        if error.winError not in (2, 3):
            raise
        isDirectory = False
    if isDirectory:
        return openFileDirectory(uc, em, path, access, share, disposition, flags, security, transaction, expanded=True)
    handleType = HandleType.CreateFileW if wide else HandleType.CreateFileA
    device = ntpath.basename(path.replace("/", "\\")).upper()
    if device in ("CONIN$", "CONOUT$", "NUL"):
        if transaction is not None:
            raise FileOperationError(50, "device handles cannot be transacted")
        if disposition != 3:
            raise FileOperationError(87, "console/NUL handles require OPEN_EXISTING")
        console = SimConsoleInput.forProcess(em) if device != 'NUL' else None
        if console is not None and not getattr(console, 'attached', True):
            raise FileOperationError(6, 'process has no console')
        handle = Handle(handleType, data={"device": device, "fileType": 2}, name=device, path=device)
        handle.simConsole = console
        handle.fileDevice = device
    else:
        fullPath, node, fileName, error = hookAPIs.SimFileSystem.resolveFileEntry(path)
        fileKey = ntpath.normcase(fullPath)
        linkedPaths = getattr(hookAPIs.SimFileSystem.rootDir, 'imageFilePaths', set())
        if fileKey not in linkedPaths and (error == 3 or not error and (fileName not in node.files or node.files[fileName] == "EMPTY")):
            process = getattr(em, 'process', None)
            modules = process.peDict if process is not None and process.uc is uc else peInfo.peDict
            seenImages = set()
            for info in modules.values():
                if id(info) in seenImages:
                    continue
                seenImages.add(id(info))
                extra = ()
                if info is modules.get('main'):
                    extra = (getattr(process, 'startup', {}).get('imagePath'),)
                    if process is None or getattr(getattr(process, 'execution', None), 'primary', False):
                        extra += (getattr(st, 'fullPath', None),)
                if fileKey not in hookAPIs.SimFileSystem.imageSourcePaths(info, extra):
                    continue
                imageBytes = getattr(info, 'data', b'')
                if not isinstance(imageBytes, (bytes, bytearray, memoryview)) or len(imageBytes) < 64 or bytes(imageBytes[:2]) != b'MZ':
                    imageBytes = getattr(getattr(info, 'pe', None), '__data__', b'')
                if len(imageBytes) < 64 or bytes(imageBytes[:2]) != b'MZ':
                    raise FileOperationError(2, 'image bytes are not present in the simulated filesystem: ' + fullPath)
                if len(imageBytes) > fileMaxBytes:
                    raise FileOperationError(8, 'image source exceeds fileMaxBytes')
                imageBytes = bytes(imageBytes)
                if error == 3:
                    hookAPIs.SimFileSystem.findAndCreateFolder(ntpath.dirname(fullPath))
                hookAPIs.SimFileSystem.writeFileBytes(fullPath, imageBytes)
                if hasattr(info, 'setData'):
                    info.setData(imageBytes)
                else:
                    info.data = imageBytes
                linkedPaths.add(fileKey)
                hookAPIs.SimFileSystem.rootDir.imageFilePaths = linkedPaths
                fullPath, node, fileName, error = hookAPIs.SimFileSystem.resolveFileEntry(path)
                break
        if error:
            raise FileOperationError(error, "cannot resolve file: " + path)
        if emuSimVals.doesProcessNameExist(path):
            process = emuSimVals.getProcessByName(path)
            debugged, debugger = process.getDebugState()
            if debugged:
                raise FileOperationError(32, "existing simulated debugger-sharing restriction: " + path)
        if transaction is not None and any(fullPath.casefold().startswith((ntpath.join("\\".join(hookAPIs.SimFileSystem.getPath(parent, [])), directoryName).rstrip("\\") + "\\").casefold()) for parent, directoryName, directory in transaction["directories"]):
            raise FileOperationError(3, "parent directory is removed in this transaction")
        node, fileName = transactionFileNode(node, fileName, transaction, transaction is None and (fileAccessBits(access)[1] or disposition in (1, 2, 4, 5)))
        version = getattr(node, "transactionVersion", None)
        exists = fileName in node.files and not (version and version["deleted"])
        if exists and fileName.casefold() in getattr(node, "deleteOnCloseFiles", set()) and not share & 4:
            raise FileOperationError(5, "file is pending deletion: " + fullPath)
        if disposition == 1 and exists:
            raise FileOperationError(80, "CREATE_NEW target already exists: " + fullPath)
        if disposition in (3, 5) and not exists:
            raise FileOperationError(2, "file not found: " + fullPath)
        if disposition == 5 and not access & 0x50000002:
            raise FileOperationError(5, "TRUNCATE_EXISTING requires write access")
        descriptor = SecurityDescriptors(uc, em)
        if exists:
            if getattr(node, 'fileMetadata', {}).get(fileName, {}).get('deleteByName'):
                raise FileOperationError(5, "file is pending deletion: " + fullPath)
            access = descriptor.checkFileOpen(node, fileName, access)
            if disposition in (2, 5) and not access & 0x50000002:
                descriptor.checkFileOpen(node, fileName, 2)
        else:
            descriptor.checkFileOpen(node, '', 2, True)
        supplied = processTokens.readObjectSecurity(uc, em, security.lpSecurityDescriptor) if not exists and security is not None and security.lpSecurityDescriptor else None
        attributes = getattr(node, "fileAttributes", {})
        if exists and attributes.get(fileName, 0) & 1 and (fileAccessBits(access)[1] or disposition in (2, 5)):
            raise FileOperationError(5, "file is read-only: " + fullPath)
        if exists and attributes.get(fileName, 0) & 1 and flags & 0x04000000:
            raise FileOperationError(5, "read-only file cannot be deleted on close: " + fullPath)
        requested = fileAccessBits(access)
        if flags & 0x04000000:
            requested = (requested[0], requested[1], True)
        from .emuSubsystems import FileIdentity
        if exists and disposition in (2, 5):
            requested = (requested[0], True, requested[2])
        if exists and (disposition in (2, 5) or access & 0x50000002):
            if FileIdentity.mappedImage(hookAPIs.SimFileSystem, version["node"] if version else node, fileName, fullPath):
                raise FileOperationError(32, "file is mapped as an executable image: " + fullPath)
        for other in HandlesDict.values():
            if not FileIdentity.same(version["node"] if version else node, fileName, getattr(other.data, "transactionVersion", {}).get("node", other.data), other.name):
                continue
            existing = fileAccessBits(getattr(other, "fileAccess", 0xC0000000))
            if getattr(other, "fileFlags", 0) & 0x04000000:
                existing = (existing[0], existing[1], True)
            otherVersion = getattr(other.data, "transactionVersion", None)
            if otherVersion is not None and otherVersion['transaction']['state'] != 'active':
                continue
            if transaction is not None and otherVersion is None and existing[1] or transaction is None and otherVersion is not None and (requested[1] or requested[2] or disposition in (1, 2, 5)):
                raise FileOperationError(6800, "incompatible transacted and ordinary file access: " + fullPath)
            otherShare = getattr(other, "fileShare", 7)
            if any((requested[index] and not otherShare & bit) or (existing[index] and not share & bit) for index, bit in enumerate((1, 2, 4))):
                raise FileOperationError(32, "incompatible sharing mode: " + fullPath)
        if version and (fileAccessBits(access)[1] or not exists or disposition in (2, 5)):
            transactionFileNode(version["node"], version["name"], transaction, True)
        if version and not version['dirty'] and transaction['registry'].transactionLocks.get(version['key']) is not transaction:
            snapshot = Dir_nodes(node.name, node.parentDir)
            snapshot.files = dict(node.files)
            snapshot.fileAttributes = dict(node.fileAttributes)
            snapshot.fileMetadata = {key: dict(value) for key, value in getattr(node, "fileMetadata", {}).items()}
            snapshot.transactionVersion = version
            snapshot.transactionReadSnapshot = True
            node = snapshot
        handle = Handle(handleType, data=node, name=fileName, path=fullPath)
        handle.fileExistedAtOpen = bool(exists)
        if not exists or disposition in (2, 5):
            checkTransactionFile(node, fileName, True)
            if version:
                version["deleted"] = False
            previousSize = fileMetadata(node, fileName)['size'] if exists else 0
            if exists and "sparseClusters" in getattr(node, "fileMetadata", {}).get(fileName, {}):
                node.fileMetadata[fileName]["sparseClusters"].clear()
            node.files[fileName] = b""
            if not exists:
                getattr(node, "fileMetadata", {}).pop(fileName, None)
            touchFileMetadata(node, fileName, True, not exists)
            if not hasattr(node, "fileAttributes"):
                node.fileAttributes = {}
            if not exists or disposition == 2:
                encrypted = (0x4000 if getattr(node, "fileMetadata", {}).get(fileName, {}).get("efsUser") else 0)
                node.fileAttributes[fileName] = ((flags & 0xbfff) | encrypted) or 0x80
            if not exists:
                descriptor.newFileSecurity(node, fileName, False, supplied)
                if flags & 0x4000 and fileVolume(em)['flags'] & 0x20000:
                    node.fileMetadata[fileName]['efsUser'] = processTokens.effectiveToken(uc, em)['userSid']
                    node.fileAttributes[fileName] = node.fileAttributes[fileName] & ~0x80 | 0x4000
            if exists:
                hookAPIs.art.recordFileResize(fullPath, previousSize, 0, 'truncateOnOpen', node)
        if not exists:
            if transaction is not None:
                transaction['artifacts'].namespace('create', fullPath, version['node'], fileName, node)
            else:
                hookAPIs.art.files_create.append(fileName)
        hookAPIs.art.path_artifacts.append(fullPath)
        if disposition in (2, 4):
            emuSimVals.setLastErrorCode(183 if exists else 0)
    handle.fileAccess = access
    handle.fileShare = share
    handle.fileFlags = flags
    if not getattr(handle, "fileDevice", ""):
        handle.onClose = closeSimFileHandle
    handle.fileIoState = {'signaled': True}
    handle.filePos = 0
    handle.inherit = bool(security.bInheritHandle) if security is not None else False
    return handle.value

class SimFileRangeLocks:
    # Byte ranges belong to the existing simulated file, not to a CRT-only copy.
    def __init__(self):
        self.ranges = []

    @classmethod
    def forHandle(cls, handle):
        fileMetadata(handle.data, handle.name)
        metadata = handle.data.fileMetadata[handle.name]
        if 'rangeLocks' not in metadata:
            metadata['rangeLocks'] = cls()
        return metadata['rangeLocks']

    def prune(self):
        self.ranges[:] = [item for item in self.ranges if HandlesDict.get(item[0].value) is item[0] and item[1] in item[0].owners]

    def change(self, em, handle, position, count, unlock=False, exclusive=True, key=0):
        self.prune()
        if not any(fileAccessBits(getattr(handle, 'fileAccess', 0))[:2]):
            raise HandleOperationError(0xC0000022, 'file handle lacks access for locking', 5)
        processId = em.process.processInfo.getProcessID()
        end = position + count
        if end > 1 << 64:
            raise HandleOperationError(0xC000000D, 'lock interval overflows', 87)
        requested = (handle, processId, position, end)
        if unlock:
            matches = [item for item in self.ranges if self.sameOpen(item[0], handle) and item[1:4] == requested[1:4] and (item[5] if len(item) > 5 else 0) == key]
            if not matches:
                raise HandleOperationError(0xC000007E, 'no exact matching lock', 158)
            self.ranges.remove(next((item for item in matches if len(item) == 4 or item[4]), matches[0]))
        else:
            for item in self.ranges:
                owner, pid, start, stop = item[:4]
                if position < stop and start < end and count and start < stop:
                    if exclusive or ((len(item) == 4 or item[4]) and (not self.sameOpen(owner, handle) or pid != processId or (item[5] if len(item) > 5 else 0) != key)):
                        raise HandleOperationError(0xC0000055, 'conflicting byte-range lock', 33)
            self.ranges.append(requested + (exclusive, key))
        return 0

    def check(self, em, handle, position, count, writing=False, key=0):
        self.prune()
        processId = em.process.processInfo.getProcessID()
        for item in self.ranges:
            owner, pid, start, end = item[:4]
            if count and start < end and position < end and start < position + count:
                exclusive = len(item) == 4 or item[4]
                if (exclusive and (not self.sameOpen(owner, handle) or pid != processId or (item[5] if len(item) > 5 else 0) != key)) or (writing and not exclusive):
                    raise HandleOperationError(0xC0000054, 'I/O conflicts with byte-range lock', 33)

    @staticmethod
    def sameOpen(left, right):
        return left is right or right is not None and left.filePositionState is right.filePositionState

    def release(self, handle):
        if not any(item[0] is handle for item in self.ranges):
            return
        aliases = [h for h in HandlesDict.values() if h is not handle and self.sameOpen(h, handle)]
        kept = []
        for item in self.ranges:
            if item[0] is not handle:
                kept.append(item)
                continue
            alias = next((h for h in aliases if item[1] in h.owners), None)
            if alias is not None:
                kept.append((alias,) + item[1:])
        self.ranges[:] = kept

class SimConsoleInput:
    def __init__(self):
        self.records = []
        self.pending = b''
        self.line = bytearray()
        self.inputMode = 0x1F7
        self.outputMode = 0x1F
        self.codePage = 437

    @classmethod
    def forProcess(cls, em):
        from .structures import get_console_sim
        return get_console_sim(em).inputFor(em)

    @classmethod
    def forHandle(cls, em, value, inputOnly=False):
        handle, device = getSimIoHandle(value)
        if device not in (('CONIN$',) if inputOnly else ('CONIN$', 'CONOUT$')):
            raise FileOperationError(6, 'handle is not a console handle')
        current = cls.forProcess(em)
        state = getattr(handle, 'simConsole', None) or current
        if state is not current or not getattr(state, 'attached', True):
            raise FileOperationError(6, 'console has been detached')
        handle.simConsole = state
        if not hasattr(handle, 'fileIoState'):
            handle.fileIoState = {'signaled': True}
        return state, handle, device


    def notifyReaders(self):
        from ... import state
        for process in state.processes.values():
            for thread in process.threads.values():
                request = getattr(thread, 'waitRequest', None)
                operation = request.get('fileRead') if request else None
                if getattr(operation, 'pipe', None) is self and not thread.suspendCount and thread.owner is not None and operation.ready():
                    thread.owner.em.processExecutionPending = True

    def ready(self, wide=False):
        return bool(self.pending or self.records or self.line and not self.inputMode & 2 or not wide and getattr(self, 'ansiRemainder', b''))

    def keyAvailable(self):
        return any(int.from_bytes(record[:2], 'little') == 1 and int.from_bytes(record[4:8], 'little') and (int.from_bytes(record[14:16], 'little') or int.from_bytes(record[10:12], 'little') in tuple(range(0x21, 0x29)) + tuple(range(0x70, 0x7C)) + (0x2D, 0x2E)) for record in self.records)
    def setCodePage(self, codePage, output):
        import codecs
        from .handles import HandleOperationError
        try:
            codecs.lookup('cp' + str(codePage))
        except LookupError:
            raise HandleOperationError(0xC000000D, 'unsupported console code page', 87)
        if output:
            self.outputCodePage = codePage
        else:
            self.codePage = codePage
        return 1
    def setInputExeName(self, uc, em, address, wide):
        from .emuSubsystems import PathHelpers
        from ..hookAPIs import convertWindowsText
        from .handles import HandleOperationError
        if not address:
            raise HandleOperationError(0xC000000D, 'null console input executable name', 87)
        value = PathHelpers(em).read(uc, address, wide, 'latin-1')
        if not wide:
            value = convertWindowsText(0, 0, value.encode('latin-1'))[0].decode('utf-16-le', errors='surrogatepass')
        if not value:
            raise HandleOperationError(0xC000000D, 'empty console input executable name', 87)
        self.inputExeName = value.encode('utf-16-le', errors='surrogatepass')[:520].decode('utf-16-le', errors='surrogatepass')
        return 1

    def getInputExeName(self, uc, em, address, capacity, wide):
        from ... import processThreadState
        from ...helper.emuHelpers import checkVirtualBuffer
        from ..hookAPIs import convertWindowsText
        value = getattr(self, 'inputExeName', None)
        if value is None:
            process = getattr(em, 'process', None)
            value = process.processInfo.getName() if process is not None else ''
        data = (value + '\0').encode('utf-16-le', errors='surrogatepass')
        if not wide:
            data = convertWindowsText(0, 0, data, wide=True)[0]
        if capacity < len(data) // (2 if wide else 1):
            processThreadState.setManagedLastError(uc, em, 111)
            return 1, None
        checkVirtualBuffer(uc, em, address, len(data), access=2)
        uc.mem_write(address, data)
        return 1, value

    def copyTitle(self, uc, em, address, capacity, wide):
        from ... import processThreads
        from .handles import HandleOperationError
        if not capacity or not address:
            raise HandleOperationError(0xC000000D, 'empty console title buffer', 87)
        startupTitle = (getattr(em.process, 'startup', None) or {}).get('title')
        if startupTitle is None:
            startupTitle = getattr(getattr(em.process, 'loader', None), 'processPath', '') or ''
        title = getattr(self, 'title', startupTitle)
        encoding = 'utf-16-le' if wide else 'cp' + str(getattr(self, 'outputCodePage', 437))
        width = 2 if wide else 1
        data = title.encode(encoding, errors='replace')
        clipped = data[:(capacity - 1) * width]
        if len(clipped) != len(data):
            clipped = clipped.decode(encoding, errors='ignore').encode(encoding)
        processThreads.checkThreadBuffer(uc, em, address, len(clipped) + width)
        uc.mem_write(address, clipped + bytes(width))
        return len(data) // width, clipped.decode(encoding)

    def readTitle(self, uc, em, address, wide):
        from .handles import HandleOperationError
        if not address:
            raise HandleOperationError(0xC000000D, 'null console title', 87)
        width = 2 if wide else 1
        data = bytearray()
        while len(data) < 65536:
            unit = bytes(uc.mem_read(address + len(data), width))
            if unit == bytes(width):
                return data.decode('utf-16-le' if wide else 'cp' + str(getattr(self, 'outputCodePage', 437)), errors='replace')
            data.extend(unit)
        raise HandleOperationError(0xC000000D, 'console title is too long', 87)

    def queueText(self, text):
        data = text.replace('\r\n', '\r').replace('\n', '\r').encode('utf-16-le')
        if len(self.records) + len(data) // 2 > fileMaxBytes // 20:
            raise FileOperationError(8, 'console input queue exceeds BEAST fileMaxBytes')
        for unit, in struct.iter_unpack('<H', data):
            self.records.append(struct.pack('<H2xIHHHHI', 1, 1, 1, 13 if unit == 13 else 0, 0, unit, 0))
        if data:
            self.notifyReaders()
        return len(data) // 2

    def character(self, wakeNull=False):
        while self.records:
            record = self.records[0]
            if int.from_bytes(record[:2], 'little') != 1 or not int.from_bytes(record[4:8], 'little'):
                self.records.pop(0)
                continue
            repeat = int.from_bytes(record[8:10], 'little')
            if repeat > 1:
                self.records[0] = record[:8] + (repeat - 1).to_bytes(2, 'little') + record[10:]
            else:
                self.records.pop(0)
            value = int.from_bytes(record[14:16], 'little')
            key = int.from_bytes(record[10:12], 'little')
            if value or wakeNull and key in (0, 0x20, 0x32) and int.from_bytes(record[16:20], 'little') & 0x0C:
                self.lastKeyState = int.from_bytes(record[16:20], 'little')
                return value, None
            if key in tuple(range(0x21, 0x29)) + tuple(range(0x70, 0x7C)) + (0x2D, 0x2E):
                return 0xE0 if key < 0x70 else 0, int.from_bytes(record[12:14], 'little') & 0xFF
        return None

    def read(self, em, count):
        return self.text(em, count, False)

    def text(self, em, count, wide, wake=0):
        if not count:
            return b''
        codec = 'cp' + str(self.codePage)
        spill = getattr(self, 'ansiRemainder', b'')
        if not wide and spill:
            self.ansiRemainder = spill[count:]
            return spill[:count]
        if not self.pending:
            while True:
                item = self.character(bool(wake & 1))
                if item is None:
                    if self.inputMode & 2 or not self.line:
                        return None
                    break
                value, scan = item
                if scan is not None:
                    continue
                cooked = bool(self.inputMode & 2)
                if cooked and value == 8:
                    if self.line:
                        del self.line[-2:]
                        if self.inputMode & 4:
                            em.conout += b'\b \b'
                    continue
                unit = value.to_bytes(2, 'little')
                if cooked and value == 13:
                    unit += b'\n\0'
                self.line.extend(unit)
                if self.inputMode & 4:
                    echo = getattr(self, 'echoLead', b'') + unit
                    self.echoLead = b''
                    if 0xD800 <= value <= 0xDBFF:
                        self.echoLead, echo = unit, echo[:-2]
                    if echo:
                        em.conout += echo.decode('utf-16-le', 'replace').encode('cp' + str(getattr(self, 'outputCodePage', 437)), 'replace')
                if cooked:
                    if value in (10, 13) or value < 32 and wake & (1 << value):
                        break
                elif len(self.line) >= count * 2 and (wide or not 0xD800 <= value <= 0xDBFF):
                    break
            self.pending, self.line = bytes(self.line), bytearray()
        if wide:
            raw, self.pending = self.pending[:count*2], self.pending[count*2:]
            return raw
        raw = bytearray()
        while self.pending and len(raw) < count:
            size = 2
            if len(self.pending) >= 4 and 0xD800 <= int.from_bytes(self.pending[:2], 'little') <= 0xDBFF and 0xDC00 <= int.from_bytes(self.pending[2:4], 'little') <= 0xDFFF:
                size = 4
            raw.extend(self.pending[:size].decode('utf-16-le', 'surrogatepass').encode(codec, 'replace'))
            self.pending = self.pending[size:]
        self.ansiRemainder = bytes(raw[count:])
        return bytes(raw[:count])

    def readConsole(self, uc, em, value, buffer, capacity, output, control, wide, retry=False):
        from ... import processThreads
        from ...helper.emuHelpers import checkVirtualBuffer
        console, handle, device = self.forHandle(em, value, True)
        if not fileAccessBits(getattr(handle, 'fileAccess', 0xC0000000))[0]:
            raise FileOperationError(5, 'console handle lacks read access')
        width = 2 if wide else 1
        checkVirtualBuffer(uc, em, output, 4, 2)
        checkVirtualBuffer(uc, em, buffer, capacity * width, 2)
        initial = wake = 0
        if control:
            if not wide:
                raise FileOperationError(87, 'read control requires Unicode')
            checkVirtualBuffer(uc, em, control, 16, 3)
            length, initial, wake, state = struct.unpack('<4I', uc.mem_read(control, 16))
            if length != 16 or initial >= capacity:
                raise FileOperationError(87, 'invalid console read control')
        uc.mem_write(output, bytes(4))
        data = self.text(em, capacity - initial, wide, wake)
        if data is None:
            if retry:
                return None
            args = (self.readConsole, uc, em, value, buffer, capacity, output, control, wide, True)
            wait = SimFileReadOperation(handle, runFileOperation, args, buffer, output)
            wait.width = width
            return processThreads.beginFileReadWait(uc, em, wait)
        if data:
            uc.mem_write(buffer + initial * width, data)
        uc.mem_write(output, struct.pack('<I', initial + len(data) // width))
        if control:
            uc.mem_write(control + 12, struct.pack('<I', getattr(self, 'lastKeyState', 0)))
        return 1

    def flush(self):
        self.records.clear()
        self.echoLead = b''
        self.ansiRemainder = b''
        self.pending = b''
        self.line.clear()

    def writeRecords(self, uc, em, value, source, count, output, wide=True):
        from ...helper import emuHelpers
        _, handle, _ = self.forHandle(em, value, True)
        if hasattr(handle, 'fileAccess') and not fileAccessBits(handle.fileAccess)[1]:
            raise FileOperationError(5, 'console input requires write access')
        if not output or count and not source or count > fileMaxBytes // 20:
            raise FileOperationError(87, 'invalid console input record buffer')
        emuHelpers.checkVirtualBuffer(uc, em, output, 4, access=2)
        uc.mem_write(output, bytes(4))
        if count:
            emuHelpers.checkVirtualBuffer(uc, em, source, count * 20, access=1)
        records = bytes(uc.mem_read(source, count * 20)) if count else b''
        if len(self.records) + count > fileMaxBytes // 20:
            raise FileOperationError(8, 'console input queue exceeds BEAST fileMaxBytes')
        for offset in range(0, len(records), 20):
            record = records[offset:offset + 20]
            if not wide and int.from_bytes(record[:2], 'little') == 1:
                value = ord(record[14:15].decode('cp' + str(self.codePage), errors='replace'))
                record = record[:14] + value.to_bytes(2, 'little') + record[16:]
            self.records.append(record)
        uc.mem_write(output, count.to_bytes(4, 'little'))
        if count:
            self.notifyReaders()
        return 1

    def readRecords(self, uc, em, value, buffer, capacity, output, wide, peek, retry=False):
        from ... import processThreads
        from ...helper.emuHelpers import checkVirtualBuffer
        _, handle, _ = self.forHandle(em, value, True)
        if not output or capacity and not buffer or capacity > fileMaxBytes // 20:
            raise FileOperationError(87, 'invalid console record output')
        if hasattr(handle, 'fileAccess') and not fileAccessBits(handle.fileAccess)[0]:
            raise FileOperationError(5, 'console input requires read access')
        checkVirtualBuffer(uc, em, output, 4, access=2)
        if capacity:
            checkVirtualBuffer(uc, em, buffer, capacity * 20, access=2)
        uc.mem_write(output, bytes(4))
        if capacity and not self.records and not peek:
            if retry:
                return None
            args = (self.readRecords, uc, em, value, buffer, capacity, output, wide, peek, True)
            wait = SimFileReadOperation(handle, runFileOperation, args, buffer, output)
            wait.width = 20
            wait.consoleRecordsWide = wide
            return processThreads.beginFileReadWait(uc, em, wait)
        records = []
        consumed = 0
        remainder = None
        for record in self.records:
            if len(records) >= capacity:
                break
            consumed += 1
            if wide or isinstance(record, ConsoleInputByte) or int.from_bytes(record[:2], 'little') != 1:
                records.append(record)
                continue
            encoded = chr(int.from_bytes(record[14:16], 'little')).encode('cp' + str(self.codePage), errors='replace')
            for offset, byte in enumerate(encoded):
                if len(records) == capacity:
                    remainder = (record, encoded[offset:])
                    break
                records.append(record[:14] + bytes((byte, 0)) + record[16:])
            if remainder:
                break
        if records:
            uc.mem_write(buffer, b''.join(records))
        uc.mem_write(output, len(records).to_bytes(4, 'little'))
        if not peek:
            del self.records[:consumed]
            if remainder:
                record, tail = remainder
                self.records[:0] = [ConsoleInputByte(record[:14] + bytes((byte, 0)) + record[16:]) for byte in tail]
        return 1

    @staticmethod
    def describeRecords(uc, address, count, wide):
        from ..hookAPIs import getLookUpVal, ReverseLookUps
        rows = []
        for index in range(min(count, 8)):
            record = bytes(uc.mem_read(address + 20 * index, 20))
            tag = int.from_bytes(record[:2], 'little')
            label = getLookUpVal(tag, ReverseLookUps.consoleInputRecordTypes, withHex=True)
            if tag == 1:
                down, repeat, vk, scan, unit, control = struct.unpack_from('<IHHHHI', record, 4)
                label += f' down={hex(down)} repeat={hex(repeat)} vk={hex(vk)} scan={hex(scan)} char={hex(unit if wide else unit & 255)} control={getLookUpVal(control, ReverseLookUps.consoleControlKeyState, flags=True, withHex=True)}'
            elif tag == 2:
                x, y, buttons, control, flags = struct.unpack_from('<hhIII', record, 4)
                label += f' position=({x}, {y}) buttons={getLookUpVal(buttons, ReverseLookUps.consoleMouseButtons, flags=True, withHex=True)} control={getLookUpVal(control, ReverseLookUps.consoleControlKeyState, flags=True, withHex=True)} eventFlags={getLookUpVal(flags, ReverseLookUps.consoleMouseEvents, flags=True, withHex=True)}'
            elif tag == 4:
                label += ' size=' + str(struct.unpack_from('<hh', record, 4))
            elif tag in (8, 16):
                label += ' value=' + hex(int.from_bytes(record[4:8], 'little'))
            rows.append(label)
        return ' -> ' + ' | '.join(rows) if rows else ''


def consoleInputOperation(uc, em, name, arguments):
    from ...helper import emuHelpers
    state, handle, device = SimConsoleInput.forHandle(em, arguments[0], name in ('write', 'flush', 'count'))
    if name == 'count' and hasattr(handle, 'fileAccess') and not fileAccessBits(handle.fileAccess)[0]:
        raise FileOperationError(5, 'console input requires read access')
    if name == 'write':
        return state.writeRecords(uc, em, *arguments)
    if name == 'flush':
        state.flush()
        return 1
    if name == 'setMode':
        mode = arguments[1] & 0xFFFFFFFF
        if mode & ~(0x3FF if device == 'CONIN$' else 0x1F):
            raise FileOperationError(87, 'unsupported console mode bits')
        if device == 'CONIN$':
            state.inputMode = mode
            state.notifyReaders()
        else:
            state.outputMode = mode
        return 1
    value = len(state.records) if name == 'count' else state.inputMode if device == 'CONIN$' else state.outputMode
    if not arguments[1]:
        raise FileOperationError(87, 'null console output pointer')
    emuHelpers.checkVirtualBuffer(uc, em, arguments[1], 4, access=2)
    uc.mem_write(arguments[1], value.to_bytes(4, 'little'))
    return 1


class NamedPipeWait:
    def __init__(self, uc, em, queue, timeout):
        from ...processSync import GuestWait
        wait = GuestWait(uc, em, 'BOOL')
        self.thread = wait.thread
        self.em = em
        self.queue = queue
        self.error = None
        wait.park(None, timeout)
        self.thread.waitRequest['guestWait'] = self
        queue.append(self)

    @staticmethod
    def signal(queue, error=0):
        for wait in tuple(queue):
            request = wait.thread.waitRequest
            if request and request.get('guestWait') is wait and wait.thread.state not in ('completed', 'faulted', 'error'):
                deadline = request['deadline']
                wait.error = 121 if deadline is not None and wait.em.currentTimeMs() >= deadline else error
                request['deadline'] = None
            queue.remove(wait)

    def settle(self):
        from ... import processExecution
        deadline = self.thread.waitRequest['deadline']
        if self.error is None:
            if deadline is None or self.em.currentTimeMs() < deadline:
                return
            self.error = 121
            self.queue.remove(self)
        if self.error:
            self.thread.lastErrorCode = self.thread.lastErrorTebValue = self.error
            self.em.process.uc.mem_write(self.thread.tebAddress + (0x34 if self.em.arch == 32 else 0x68), self.error.to_bytes(4, 'little'))
        processExecution.finishThreadWait(self.thread, int(not self.error))

class MessagePipeBuffer(SimPipeBuffer):
    def __init__(self, size):
        from collections import deque
        super().__init__(size)
        self.lengths = deque()

    def ready(self):
        return bool(self.lengths) or super().ready()

    def write(self, data):
        count = super().write(data)
        self.lengths.append(count)
        return count

    def readPart(self, count, message):
        if not self.lengths:
            return super().read(count), False
        if not count and self.lengths[0]:
            return b'', message
        remaining = min(count, self.lengths[0]) if message else min(count, len(self.data))
        data = super().read(remaining)
        while self.lengths:
            size = self.lengths[0]
            if size > remaining:
                self.lengths[0] -= remaining
                return data, message
            remaining -= self.lengths.popleft()
            if message or not remaining:
                break
        return data, False

    def read(self, count):
        return self.readPart(count, False)[0]

    def unread(self, data):
        if data:
            super().unread(data)
            self.lengths.appendleft(len(data))


class NamedPipe:
    def __init__(self, family, name, direction, limit, timeout, inbound, outbound, pipeMode=0):
        self.family, self.name = family, name
        self.direction, self.limit, self.timeout = direction, limit, timeout
        self.pipeMode = pipeMode
        channel = MessagePipeBuffer if pipeMode & 4 else SimPipeBuffer
        self.inbound, self.outbound = channel(inbound), channel(outbound)
        self.servers, self.clients = {}, {}
        self.connectWaits = []
        self.state = 'created'

    @staticmethod
    def key(path):
        name = path.casefold().replace('/', '\\')
        for prefix in ('\\\\.\\pipe\\', '\\\\?\\pipe\\', '\\device\\namedpipe\\'):
            if name.startswith(prefix):
                key = name[len(prefix):]
                if not key or len(name) > 256 or '\x00' in key:
                    raise HandleOperationError(0xC0000033, 'invalid local pipe name', 123)
                return key
        return None

    @staticmethod
    def namespace(em):
        from ... import processExecution
        owner = processExecution.getSchedulerProcess(em).em
        if not hasattr(owner, 'namedPipeFamilies'):
            owner.namedPipeFamilies = {}
        return owner.namedPipeFamilies

    @classmethod
    def create(cls, em, path, direction, limit, timeout, inbound, outbound, access, inherit, first=False, pipeMode=0, flags=0):
        key = cls.key(path)
        if key is None or direction not in (1, 2, 3) or not 1 <= limit <= 255:
            raise HandleOperationError(0xC000000D, 'invalid pipe name, direction or instance limit', 87)
        names = cls.namespace(em)
        family = names.get(key)
        if family is None:
            family = {'instances': [], 'waiters': [], 'namespace': names, 'key': key}
        instances = family['instances']
        if instances:
            other = instances[0]
            if first or (direction, limit, timeout, pipeMode & 4) != (other.direction, other.limit, other.timeout, other.pipeMode & 4):
                raise HandleOperationError(0xC0000022, 'incompatible pipe instance', 5)
            if limit != 255 and len(instances) >= limit:
                raise HandleOperationError(0xC00000AB, 'pipe instance limit reached', 231)
        pipe = cls(family, path, direction, limit, timeout, inbound, outbound, pipeMode)
        from .emuSubsystems import PipeInspection
        pipe.serverIdentity = PipeInspection.peerIdentity(None, em, False)
        value = pipe.endpoint(True, access, inherit, flags)
        instances.append(pipe)
        names[key] = family
        return value

    def endpoint(self, server, access, inherit, flags=0):
        read, write, delete = fileAccessBits(access & ~4)
        kind = HandleType.ReadWritePipe if read and write else HandleType.WritePipe if write else HandleType.ReadPipe
        handle = Handle(kind, data={'fileType': FILE_TYPE_PIPE}, name=self.name, path=self.name)
        handle.namedPipe, handle.pipeServer = self, server
        handle.simPipe, handle.pipeOutput = (self.inbound, self.outbound) if server else (self.outbound, self.inbound)
        handle.fileAccess, handle.inherit = access, inherit
        handle.filePos, handle.fileFlags = 0, flags
        handle.pipeState, handle.fileIoState = {'mode': self.pipeMode & 2 if server else 0}, {'signaled': True}
        handle.onClose, handle.onDuplicate = self.detach, self.attach
        self.attach(handle)
        return handle.value

    def attach(self, handle):
        if handle.pipeServer:
            self.servers[handle.value] = handle
        elif handle.pipeOutput is self.inbound:
            self.clients[handle.value] = handle
        else:
            return
        if fileAccessBits(handle.fileAccess & ~4)[0]:
            handle.simPipe.readHandles.add(handle.value)
        if fileAccessBits(handle.fileAccess & ~4)[1]:
            handle.pipeOutput.writeHandles.add(handle.value)

    def detach(self, handle):
        handle.simPipe.readHandles.discard(handle.value)
        handle.pipeOutput.writeHandles.discard(handle.value)
        if handle.pipeServer:
            self.servers.pop(handle.value, None)
            if self.servers:
                return
            NamedPipeWait.signal(self.connectWaits, 6)
            self.state = 'closed'
        elif self.clients.pop(handle.value, None) is None:
            return
        elif not self.clients and self.state == 'connected':
            self.state = 'closing'
        if not self.servers and not self.clients:
            self.family['instances'].remove(self)
            if not self.family['instances']:
                self.family['namespace'].pop(self.family['key'], None)
                NamedPipeWait.signal(self.family['waiters'], 2)

    @classmethod
    def open(cls, em, path, access, disposition, flags, inherit):
        if disposition != 3:
            raise HandleOperationError(0xC000000D, 'pipe client requires OPEN_EXISTING', 87)
        family = cls.namespace(em).get(cls.key(path))
        if not family:
            raise HandleOperationError(0xC0000034, 'named pipe not found', 2)
        instances = family['instances']
        pipe = next((item for item in instances if item.state == 'listening'), None)
        if pipe is None:
            pipe = next((item for item in instances if item.state == 'created'), None)
        if pipe is None:
            raise HandleOperationError(0xC00000AE, 'all pipe instances are busy', 231)
        reading, writing, delete = fileAccessBits(access)
        if reading and not pipe.direction & 2 or writing and not pipe.direction & 1:
            raise HandleOperationError(0xC0000022, 'incompatible pipe access', 5)
        from .emuSubsystems import PipeInspection
        pipe.clientIdentity = PipeInspection.peerIdentity(None, em, True)
        value = pipe.endpoint(False, access, inherit, flags)
        pipe.state = 'connected'
        NamedPipeWait.signal(pipe.connectWaits)
        return value

    @classmethod
    def server(cls, value):
        handle = getHandle(value)
        if not getattr(handle, 'pipeServer', False):
            raise HandleOperationError(0xC0000008, 'expected a named pipe server', 6)
        return handle.namedPipe

    def connect(self, uc, em, overlapped, value=0):
        if self.state == 'connected':
            raise HandleOperationError(0xC00000B2, 'client already connected', 535)
        if self.state == 'closing':
            raise HandleOperationError(0xC00000B1, 'disconnect previous client first', 232)
        if self.state == 'listening':
            raise HandleOperationError(0xC00000B3, 'connect already pending', 536)
        if overlapped:
            from .emuSubsystems import IoCompletion
            if not getHandle(value).fileFlags & 0x40000000:
                raise FileOperationError(87, 'asynchronous connect requires an overlapped pipe')
            runtime = IoCompletion.forProcess(em)
            op = runtime.prepare(uc, value, overlapped, 'pipeConnect', (self.inbound,))
        else:
            NamedPipeWait(uc, em, self.connectWaits, None)
        self.state = 'listening'
        NamedPipeWait.signal(self.family['waiters'])
        return runtime.submit(op) if overlapped else 0

    @staticmethod
    def reply(uc, em, handle, buffer, length, output, channel):
        if handle.simPipe is not channel or not channel.lengths and not channel.writeHandles:
            raise FileOperationError(109, 'pipe peer disconnected')
        data, more = channel.readPart(length, True) if channel.lengths else (None, False)
        if data is None:
            return None
        if data:
            uc.mem_write(buffer, data)
        if output:
            uc.mem_write(output, pack('<I', len(data)))
        return len(data), 234 if more else 0

    @classmethod
    def syncReply(cls, uc, em, handle, buffer, length, output, channel):
        result = cls.reply(uc, em, handle, buffer, length, output, channel)
        if result is None:
            return None
        if result[1]:
            raise FileOperationError(result[1], 'reply continues in the next read')
        return 1

    @classmethod
    def transact(cls, uc, em, value, source, size, buffer, length, output, overlapped):
        from ... import processThreads
        from ...helper.emuHelpers import checkVirtualBuffer
        from .emuSubsystems import IoCompletion
        handle, device = getSimIoHandle(value)
        if not hasattr(handle, 'namedPipe') or not handle.namedPipe.pipeMode & 4 or not handle.pipeState['mode'] & 2:
            raise FileOperationError(230, 'transaction requires a message-mode named pipe')
        if handle.type != HandleType.ReadWritePipe:
            raise FileOperationError(5, 'transaction requires a duplex handle')
        if not output and not overlapped:
            raise FileOperationError(87, 'synchronous transaction requires a byte count')
        if output:
            checkVirtualBuffer(uc, em, output, 4, 2)
            uc.mem_write(output, bytes(4))
        if size > fileMaxBytes or length > fileMaxBytes:
            raise FileOperationError(8, 'transaction exceeds guest file limit')
        if size:
            checkVirtualBuffer(uc, em, source, size, 1)
        if length:
            checkVirtualBuffer(uc, em, buffer, length, 2)
        data = bytes(uc.mem_read(source, size)) if size else b''
        channel = handle.simPipe
        if overlapped:
            if not handle.fileFlags & 0x40000000:
                raise FileOperationError(87, 'asynchronous transaction requires an overlapped pipe')
            runtime = IoCompletion.forProcess(em)
            op = runtime.prepare(uc, value, overlapped, 'pipeTransaction', (buffer, length, output, channel))
            op['request'] = data
            return runtime.submit(op)
        writeSimFileBytes(em, value, data)
        args = (uc, em, handle, buffer, length, output, channel)
        result = cls.syncReply(*args)
        if result is None:
            wait = SimFileReadOperation(handle, runFileOperation, (cls.syncReply, *args), buffer, output)
            wait.outputIndices = (3, 5)
            return processThreads.beginFileReadWait(uc, em, wait)
        return result

    def disconnect(self):
        if self.state not in ('connected', 'closing'):
            raise HandleOperationError(0xC00000B0, 'pipe has no connection', 233)
        for channel in (self.inbound, self.outbound):
            channel.data.clear()
            if isinstance(channel, MessagePipeBuffer):
                channel.lengths.clear()
            channel.readHandles.clear()
            channel.writeHandles.clear()
        self.clients.clear()
        self.inbound = type(self.inbound)(self.inbound.requestedSize)
        self.outbound = type(self.outbound)(self.outbound.requestedSize)
        for handle in self.servers.values():
            handle.simPipe, handle.pipeOutput = self.inbound, self.outbound
            self.attach(handle)
        self.state = 'disconnected'
        return 1

    @classmethod
    def wait(cls, uc, em, path, timeout):
        key = cls.key(path)
        if key is None:
            raise HandleOperationError(0xC0000033, 'invalid local pipe name', 123)
        family = cls.namespace(em).get(key)
        if not family:
            raise HandleOperationError(0xC0000034, 'named pipe not found', 2)
        if any(pipe.state == 'listening' for pipe in family['instances']):
            return 1
        if timeout == 1:
            raise HandleOperationError(0xC00000B5, 'pipe wait timed out', 121)
        timeout = timeout or family['instances'][0].timeout
        NamedPipeWait(uc, em, family['waiters'], None if timeout == 0xFFFFFFFF else timeout)
        return 0

def createNativeNamedPipe(uc, em, args):
    from ... import processNative, processThreads
    output, access, attributes, iosb, share, disposition, options, kind, mode, completion, limit, inbound, outbound, timeoutPtr = args
    width = em.arch // 8
    processNative.validateCreationOutputs(uc, em, [(output, width), (iosb, width * 2)])
    try:
        path, inherit = nativeFileObjectPath(uc, em, attributes)
        if kind or mode or completion or options & ~0x32 or options & 0x30 not in (0x10, 0x20):
            raise HandleOperationError(0xC00000BB, 'expected synchronous byte-mode pipe', 50)
        if share not in (1, 2, 3) or disposition not in (2, 3):
            raise HandleOperationError(0xC000000D, 'unsupported pipe sharing or disposition', 87)
        timeout = 50
        if timeoutPtr:
            processThreads.checkThreadBuffer(uc, em, timeoutPtr, 8, 1)
            interval = int.from_bytes(uc.mem_read(timeoutPtr, 8), 'little', signed=True)
            if interval > 0:
                raise HandleOperationError(0xC000000D, 'expected relative pipe timeout', 87)
            timeout = (-interval + 9999) // 10000 or 50
        direction = (share & 1) * 2 + (share >> 1)
        limit = 255 if limit == 0xFFFFFFFF else limit
        key = NamedPipe.key(path)
        existed = key in NamedPipe.namespace(em)
        if existed and disposition == 2:
            raise HandleOperationError(0xC0000035, 'pipe name already exists', 183)
        value = NamedPipe.create(em, path, direction, limit, timeout, inbound, outbound, access, inherit)
        try:
            uc.mem_write(output, value.to_bytes(width, 'little'))
            writeNativeIoStatus(uc, em, iosb, 0, 1 if existed else 2)
        except Exception:
            getHandle(value).forceHandleRelease()
            raise
        return 0
    except HandleOperationError as error:
        writeNativeIoStatus(uc, em, iosb, error.status, 0)
        raise

class ConsoleInputByte(bytes):
    pass
