from __future__ import annotations
from tkinter import Variable
import ntpath
from beast.beast.parseconf import Configuration
from .handles import Handle,HandleType,HandlesDict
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
_path_type = Union[list[str], str]

class Dir_nodes:
    def __init__(self, nameString: str, parent: Dir_nodes = None):
        self.name = nameString
        self.parentDir = parent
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
        self.rootDir.childrenDir.update(self.CreateNewFolder('Microsoft', self.rootDir))
        self.rootDir.childrenDir.update(self.CreateNewFolder('Program Files', self.rootDir))
        self.rootDir.childrenDir.update(self.CreateNewFolder('Program Files(x86)', self.rootDir))
        self.rootDir.childrenDir.update(self.CreateNewFolder('ProgramData', self.rootDir))
        self.rootDir.childrenDir.update(self.CreateNewFolder('Users', self.rootDir))
        self.rootDir.childrenDir.update(self.CreateNewFolder('Windows', self.rootDir))
        self.rootDir.childrenDir.update(self.CreateNewFolder('TEMP', self.rootDir))
        
        ##can have the possiblilty of multiple users
        self.users = Configuration().simulatedValues_users # Get List of Users To Create
        self.usersDir = self.rootDir.childrenDir.get('Users')
        self.usersDir.childrenDir.update(self.CreateUsers(self.usersDir))

        #create the default windows folder
        self.windowsDir = self.rootDir.childrenDir.get('Windows')
        self.windowsDir.childrenDir.update(self.CreateWindowsFolder(self.windowsDir))

        self.currentDirPath = self.setCurrentDir(self.currentDir,1)
    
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
        fullPath = ntpath.normpath(ntpath.join(currentPath, path))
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
        return windowsFolder
    
    def CreateUsersCommonFolders(self,user):
        user.childrenDir.update(self.CreateNewFolder('AppData',user))
        user.childrenDir.update(self.CreateNewFolder('Desktop',user))
        user.childrenDir.update(self.CreateNewFolder('Documents',user))
        user.childrenDir.update(self.CreateNewFolder('Downloads',user))
        user.childrenDir.update(self.CreateNewFolder('Favorites',user))
        user.childrenDir.update(self.CreateNewFolder('Links',user))
        user.childrenDir.update(self.CreateNewFolder('Pictures',user))
        user.childrenDir.update(self.CreateNewFolder('Music',user))
        user.childrenDir.update(self.CreateNewFolder('Saved Games',user))
        user.childrenDir.update(self.CreateNewFolder('Videos',user))
    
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
        fullPath = ntpath.normpath(ntpath.join(self.currentDirPath, path))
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
        
    def writeFile(self,path,fileName,fileData = 'EMPTY'):
        path = self.convertPath(path)
        folderNode = self.findAndCreateFolder(path)
        folderNode.files.update({fileName:fileData})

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

    def copyFile(self,origin,destination):
        origin = self.convertPath(origin)
        destination = self.convertPath(destination)
        fileName = origin[-1]
        destFileName = destination[-1]
        folderOrigin = self.findAndCreateFolder(origin[:-1])
        folderDest = self.findAndCreateFolder(destination[:-1])
        destFileName = self.checkFileDuplicate(folderDest,destFileName)

        #get file data if it exists, otherwise create the file and put our sample data within it.
        fileData = folderOrigin.files.get(fileName)
        if(fileData == None):
            self.createFile(origin[:-1],fileName)
            fileData = folderOrigin.files.get(fileName)

        
        folderDest.files.update({destFileName:fileData})

        return destFileName, fileName, '\\'.join(destination), '\\'.join(origin)

    def deleteFile(self,path):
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
        data = folder.files.pop(filename)
        getattr(folder, 'fileAttributes', {}).pop(filename, None)
        getattr(folder, 'fileMetadata', {}).pop(filename, None)
        self.deletedFiles.append({filename:data})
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
    
    def internetDownload(self, origin, dest, response=None):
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
            self.writeFileBytes(fullPath, body)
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

    def writeFileBytes(self, path, data, failIfExists=False, validateOnly=False):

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
            node.files[name if name is not None else parts[-1]] = bytes(data)
            touchFileMetadata(node, name if name is not None else parts[-1], True, name is None)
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
        n = self.countDuplicateFiles(node, filename)
        filenameUpper = filename.upper()
        filenamestr = filenameUpper.split('.')
        baseFilename = filenamestr[0]
        fileExt = filenamestr[1] if len(filenamestr) > 1 else ''
        if len(baseFilename) > 8:
            if n > 9:
                hex_n = format(n, "04X")
                n = 1
                newName = baseFilename[0:2] + str(hex_n) + "~" + str(n) + "." + fileExt
                return newName
            else:
                newName = baseFilename[0:6] + "~" + str(n) + "." + fileExt
                return newName
        return filenameUpper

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
			endFileTransaction(transaction, False, True)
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
	root.transactions[uow] = transaction
	return createTransactionHandle(transaction, access, inherit)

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
		endFileTransaction(transaction, False, True)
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
			if node.childrenDir.get(name) is not directory or directory.childrenDir or any(not transaction['versions'].get((id(directory), item.casefold()), {}).get('deleted') for item in directory.files):
				raise HandleOperationError(0xC0000101, 'directory is not empty at commit', 145)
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
				if not hasattr(node, 'fileAttributes'):
					node.fileAttributes = {}
				node.fileAttributes[name] = shadow.fileAttributes.get(name, 0x80)
				if not hasattr(node, 'fileMetadata'):
					node.fileMetadata = {}
				if name in getattr(shadow, 'fileMetadata', {}):
					node.fileMetadata[name] = dict(shadow.fileMetadata[name])
		for node, name, directory in transaction['directories']:
			node.childrenDir.pop(name)
	transaction['state'] = 'committed' if commit else 'aborted'
	for key in list(transaction['registry'].transactionLocks):
		if transaction['registry'].transactionLocks[key] is transaction:
			del transaction['registry'].transactionLocks[key]
	return 0

def deleteTransactionFile(path, transaction, validateOnly=False):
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
	if targetName in targetShadow.files and not targetShadow.transactionVersion['deleted']:
		if not flags & 1:
			raise HandleOperationError(0xC0000035, 'move destination already exists', 183)
		deleteTransactionFile(destination, transaction, True)
	owner = transaction['registry'].transactionLocks.get(targetShadow.transactionVersion['key'])
	if owner is not None and owner is not transaction:
		raise HandleOperationError(0xC0190001, 'move destination is locked by another transaction', 6800)
	deleteTransactionFile(source, transaction)
	transactionFileNode(target, targetName, transaction, True)
	targetShadow.files[targetName] = shadow.files[name]
	targetShadow.fileAttributes[targetName] = shadow.fileAttributes.get(name, 0x80)
	targetShadow.transactionVersion['dirty'] = True
	targetShadow.transactionVersion['deleted'] = False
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
    return hookAPIs.SimFileSystem if getattr(runtime, 'primary', False) else getattr(runtime, 'fileSystem', hookAPIs.SimFileSystem)

def fileFullPath(em, path):
    import ntpath
    fs = fileSystemFor(em)
    if fs.rootDir is None or not path or '\0' in path:
        fileFailure(0xC0000033, 'invalid simulated pathname', 123)
    path = path.replace('/', '\\')
    for prefix in ('\\\\?\\', '\\??\\', '\\DosDevices\\'):
        if path.startswith(prefix):
            path = path[len(prefix):]
            break
    if path.startswith('\\\\'):
        fileFailure(0xC00000BB, 'UNC shares are not modeled', 50)
    fullPath = ntpath.normpath(ntpath.join(fs.currentDirPath.rstrip('\\') + '\\', path))
    drive, tail = ntpath.splitdrive(fullPath)
    if drive.casefold() != fs.rootDir.name.rstrip('\\').casefold():
        fileFailure(0xC000003A, 'drive is not present', 3)
    if any(any(ord(char) < 32 or char in '<>:"|?*' for char in part) for part in tail.split('\\') if part):
        fileFailure(0xC0000033, 'invalid pathname component', 123)
    return drive.upper() + (tail or '\\')

def fileEntry(em, path, transaction=None):
    import ntpath
    fullPath = fileFullPath(em, path)
    node = fileSystemFor(em).rootDir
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

def fileClock():
    import time
    return time.time_ns() // 100 + 116444736000000000

def fileMetadata(node, name='', directory=False):
    if not hasattr(node, 'fileMetadata'):
        node.fileMetadata = {}
    key = '' if directory else name
    if key not in node.fileMetadata:
        root = node
        while root.parentDir is not None:
            root = root.parentDir
        root.nextFileId = getattr(root, 'nextFileId', 15) + 1
        stamp = fileClock()
        node.fileMetadata[key] = {'id': root.nextFileId, 'creation': stamp, 'access': stamp, 'write': stamp, 'change': stamp}
    result = dict(node.fileMetadata[key])
    result['attributes'] = (getattr(node, 'directoryAttributes', 0x10) | 0x10) if directory else getattr(node, 'fileAttributes', {}).get(name, 0x80)
    data = node.files.get(name, b'') if not directory else b''
    result['size'] = len(data.encode('utf-8', errors='surrogateescape')) if isinstance(data, str) and data != 'EMPTY' else 0 if data == 'EMPTY' else len(data)
    result['allocation'] = (result['size'] + 4095) & ~4095
    result['directory'] = directory
    return result

def touchFileMetadata(node, name, writing=False, created=False):
    fileMetadata(node, name)
    stamp = fileClock()
    metadata = node.fileMetadata[name]
    if created:
        metadata['creation'] = stamp
        metadata['access'] = stamp
    if writing:
        metadata['write'] = stamp
        metadata['change'] = stamp
    else:
        metadata['access'] = stamp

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
    path = hookAPIs.readSimFilePath(uc, pathAddress, wide) if pathAddress else ''
    if not path or path.endswith(('\\', '/')) or level not in (0, 1) or search not in (0, 1) or searchFilter or flags & ~7:
        fileFailure(0xC000000D, 'invalid directory search parameters', 87)
    if flags & 4:
        fileFailure(0xC00000BB, 'on-disk-only enumeration is not modeled', 50)
    directoryPath, pattern = ntpath.split(path.replace('/', '\\'))
    transaction = getFileTransaction(transactionValue, 1) if transactionValue else None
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
    if handle.type != HandleType.FindFile or not handle.relinquishHandle():
        fileFailure(0xC0000008, 'invalid directory search handle', 6)
    return 1

def queryFileAttributes(uc, em, pathAddress, wide, output=0, level=None):
    from beast.beast.DLLs import hookAPIs
    from beast.beast import processThreads
    if level is not None and level != 0:
        fileFailure(0xC0000003, 'invalid file attribute information level', 87)
    path = hookAPIs.readSimFilePath(uc, pathAddress, wide) if pathAddress else ''
    fullPath, node, name, directory = fileEntry(em, path)
    metadata = fileMetadata(node, name, directory)
    if level is None:
        return metadata['attributes']
    processThreads.checkThreadBuffer(uc, em, output, 36)
    uc.mem_write(output, fileAttributeBytes(metadata))
    return 1

def setFileAttributes(uc, em, pathAddress, attributes, wide):
    from beast.beast.DLLs import hookAPIs
    fullPath, node, name, directory = fileEntry(em, hookAPIs.readSimFilePath(uc, pathAddress, wide) if pathAddress else '')
    if attributes & ~0x31B7:
        fileFailure(0xC000000D, 'unsupported file attribute bits', 87)
    attributes &= 0x31A7
    attributes = (attributes & ~0x80) or 0x80
    if directory:
        node.directoryAttributes = (attributes & ~0x80) | 0x10
    else:
        checkTransactionFile(node, name, True)
        if not hasattr(node, 'fileAttributes'):
            node.fileAttributes = {}
        node.fileAttributes[name] = attributes
    fileMetadata(node, name, directory)
    node.fileMetadata[name]['change'] = fileClock()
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
    fileMetadata(node, name, directory)
    node.fileMetadata[name].update(changes)
    node.fileMetadata[name]['change'] = fileClock()
    return 1

def queryFileHandle(uc, em, value, output):
    from beast.beast import processThreads
    handle, node, name, directory = fileHandleEntry(value)
    metadata = fileMetadata(node, name, directory)
    volume = fileVolume(em)
    data = fileAttributeBytes(metadata)
    data = data[:28] + struct.pack('<I', volume['serial']) + data[28:] + struct.pack('<III', 1, metadata['id'] >> 32, metadata['id'] & 0xFFFFFFFF)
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
    from beast.beast.DLLs import hookAPIs
    handle, node, name, directory = fileHandleEntry(value, 2)
    position = handle.filePos if position is None else position
    if directory or position < 0:
        fileFailure(0xC000000D, 'invalid end-of-file position', 87)
    if position > hookAPIs.fileMaxBytes:
        fileFailure(0xC000007F, 'file size exceeds fileMaxBytes', 112)
    if any(section.get('fileNode') is node and section.get('fileName') == name and section.get('viewCount') for section in Handle.sectionObjects.values()):
        fileFailure(0xC0000243, 'file has mapped views', 1224)
    data = hookAPIs.simFileContents(handle)
    checkTransactionFile(node, name, True)
    node.files[name] = data[:position] + bytes(max(0, position - len(data)))
    touchFileMetadata(node, name, True)
    return 1

def removeFileDirectory(uc, em, pathAddress, wide):
    from beast.beast.DLLs import hookAPIs
    fullPath, node, name, directory = fileEntry(em, hookAPIs.readSimFilePath(uc, pathAddress, wide) if pathAddress else '')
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
    del node.parentDir.childrenDir[node.name]
    return 1

def openFileDirectory(uc, em, path, access, share, disposition, flags, security=None, transaction=None):
    fullPath, node, name, directory = fileEntry(em, path, transaction)
    if not directory:
        return None
    if not flags & 0x02000000 or disposition != 3:
        fileFailure(0xC0000022, 'directory handles require OPEN_EXISTING and FILE_FLAG_BACKUP_SEMANTICS', 5)
    for other in HandlesDict.values():
        if getattr(other, 'fileDirectory', False) and other.data is node:
            from beast.beast.DLLs import hookAPIs
            requested, existing = hookAPIs.fileAccessBits(access), hookAPIs.fileAccessBits(other.fileAccess)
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
    hookAPIs.writeNativeIoStatus(uc, em, ioStatus, status, information)
    handle.fileIoState['signaled'] = True
    if eventValue:
        processSync.changeSyncEvent(uc, em, eventValue, True)
    if routine:
        processApc.enqueueThreadApc(processExecution.ensureInitialThread(uc, em), routine, (context, ioStatus, 0))
    return status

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
    return {'root': rootPath, 'label': str(settings.get('label', 'Windows')), 'serial': int(settings.get('serial', 0xB3A57001)) & 0xFFFFFFFF, 'fileSystem': 'NTFS', 'flags': 6, 'maximumComponent': 255, 'total': total, 'free': free, 'sector': 512, 'sectorsPerCluster': 8, 'deviceNumber': 0, 'partitionNumber': 1}

def queryFileVolume(uc, em, rootAddress, labelAddress, labelSize, serialAddress, maximumAddress, flagsAddress, fsAddress, fsSize, wide):
    from beast.beast.DLLs import hookAPIs
    from beast.beast import processThreads
    path = hookAPIs.readSimFilePath(uc, rootAddress, wide) if rootAddress else None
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
    path = hookAPIs.readSimFilePath(uc, rootAddress, wide) if rootAddress else None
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
    path = hookAPIs.readSimFilePath(uc, address, wide) if address else None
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
    normalized = path.replace('/', '\\').upper()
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
            fileIoComplete(uc, em, handle, overlapped, eventValue, 0, 0, error.status, 0)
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
        status, count = error.status, 0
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
    standard = struct.pack('<QQIBB2x', metadata['allocation'], metadata['size'], 1, 0, int(directory))
    text = ntpath.splitdrive(handle.path)[1].encode('utf-16-le')
    nameData = struct.pack('<I', len(text)) + text
    access = mapHandleAccess(handle, getattr(handle, 'grantedAccess', getattr(handle, 'fileAccess', 0)))
    mode = getattr(handle, 'nativeFileOptions', 0 if getattr(handle, 'fileFlags', 0) & 0x40000000 else 0x20)
    payloads = {4: basic, 5: standard, 6: struct.pack('<Q', metadata['id']), 7: bytes(4), 8: struct.pack('<I', access), 9: nameData, 14: struct.pack('<Q', handle.filePos), 16: struct.pack('<I', mode), 17: bytes(4), 18: basic + standard + struct.pack('<QIIQII', metadata['id'], 0, access, handle.filePos, mode, 0) + nameData, 34: basic[:32] + struct.pack('<QQI4x', metadata['allocation'], metadata['size'], metadata['attributes']), 35: struct.pack('<II', metadata['attributes'], 0), 59: struct.pack('<Q', fileVolume(em)['serial']) + metadata['id'].to_bytes(16, 'little')}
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
        fileMetadata(node, name, directory)
        for key, stamp in zip(('creation', 'access', 'write', 'change'), stamps):
            if stamp > 0:
                node.fileMetadata[name][key] = stamp
        attributes = stamps[4]
        if attributes:
            attributes = (attributes & 0x3127) or 0x80
            if directory:
                node.directoryAttributes = (attributes & ~0x80) | 0x10
            else:
                if not hasattr(node, 'fileAttributes'):
                    node.fileAttributes = {}
                node.fileAttributes[name] = attributes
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
                text = hookAPIs.describeFileFlags(number, hookAPIs.ReverseLookUps.File.FlagsAndAttribute)
            elif encoding == 'fileAccess':
                text = hookAPIs.describeFileFlags(number, hookAPIs.fileHandleAccessNames)
            elif encoding == 'fileMode':
                text = hookAPIs.describeFileFlags(number, {1: 'FILE_DIRECTORY_FILE', 2: 'FILE_WRITE_THROUGH', 4: 'FILE_SEQUENTIAL_ONLY', 8: 'FILE_NO_INTERMEDIATE_BUFFERING', 0x10: 'FILE_SYNCHRONOUS_IO_ALERT', 0x20: 'FILE_SYNCHRONOUS_IO_NONALERT', 0x40: 'FILE_NON_DIRECTORY_FILE'})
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

def createNativeDirectory(em, path):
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
    return parent.childrenDir[name]

def transferFilePath(uc, em, sourceAddress, targetAddress, flags, wide, copying=False):
    
    from beast.beast.DLLs import hookAPIs
    from .handles import HandleOperationError
    source = hookAPIs.readSimFilePath(uc, sourceAddress, wide) if sourceAddress else ''
    target = hookAPIs.readSimFilePath(uc, targetAddress, wide) if targetAddress else ''
    if not copying and flags & ~0x2B:
        fileFailure(0xC00000BB, 'deferred moves and hard-link creation are not modeled', 50)
    sourcePath, sourceNode, sourceName, directory = fileEntry(em, source)
    targetPath = fileFullPath(em, target)
    if sourcePath.casefold() == targetPath.casefold():
        if copying:
            fileFailure(0xC0000043, 'cannot copy a file over itself', 32)
        return 1
    targetParent, targetName = ntpath.split(targetPath.rstrip('\\'))
    targetParent, targetNode, leaf, targetDirectory = fileEntry(em, targetParent + '\\' if targetParent.endswith(':') else targetParent)
    if not targetDirectory or not targetName:
        fileFailure(0xC000003A, 'destination parent is not a directory', 3)
    existingName = next((item for item in targetNode.files if item.casefold() == targetName.casefold()), None)
    existingDirectory = next((item for item in targetNode.childrenDir if item.casefold() == targetName.casefold()), None)
    if existingDirectory is not None or existingName is not None and (bool(flags) if copying else not flags & 1):
        fileFailure(0xC0000035, 'destination already exists', 80 if copying else 183)
    if existingName is not None and getattr(targetNode, 'fileAttributes', {}).get(existingName, 0) & 1:
        fileFailure(0xC0000022, 'destination is read-only', 5)
    if copying and directory:
        fileFailure(0xC0000022, 'CopyFile requires a file', 5)
    if directory and (existingName is not None or targetPath.casefold().startswith(sourcePath.rstrip('\\').casefold() + '\\')):
        fileFailure(0xC000000D, 'invalid directory move destination', 87)
    for handle in HandlesDict.values():
        sourceMatch = handle.data is sourceNode and (directory or handle.name == sourceName)
        targetMatch = handle.data is targetNode and existingName is not None and handle.name == existingName
        requiredShare = 1 if copying else 4
        if sourceMatch and not getattr(handle, 'fileShare', 7) & requiredShare or targetMatch:
            fileFailure(0xC0000043, 'file transfer conflicts with an open handle', 32)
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
        checkTransactionFile(sourceNode, sourceName, not copying)
        checkTransactionFile(targetNode, existingName or targetName, True)
        sourceMetadata = fileMetadata(sourceNode, sourceName)
        if existingName is not None:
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
        else:
            targetNode.fileMetadata[targetName] = dict(sourceNode.fileMetadata[sourceName])
            sourceNode.files.pop(sourceName)
            getattr(sourceNode, 'fileAttributes', {}).pop(sourceName, None)
            sourceNode.fileMetadata.pop(sourceName, None)
            for handle in HandlesDict.values():
                if handle.data is sourceNode and handle.name == sourceName:
                    handle.data, handle.name, handle.path = targetNode, targetName, targetPath
            for section in Handle.sectionObjects.values():
                if section.get('fileNode') is sourceNode and section.get('fileName') == sourceName:
                    section['fileNode'], section['fileName'], section['filePath'] = targetNode, targetName, targetPath
    hookAPIs.art.path_artifacts.extend((sourcePath, targetPath))
    (hookAPIs.art.files_copy if copying else hookAPIs.art.files_move).append((sourcePath, targetPath))
    return 1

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