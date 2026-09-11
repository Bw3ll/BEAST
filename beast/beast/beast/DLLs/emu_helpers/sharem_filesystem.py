from __future__ import annotations
from tkinter import Variable

from beast.beast.parseconf import Configuration
from .handles import Handle,HandleType,HandlesDict
from .sharem_artifacts import Artifacts_regex
import re
import urllib3
import hashlib
from typing import Union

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
        
        ##can have the possiblilty of multiple users
        self.users = Configuration().simulatedValues_users # Get List of Users To Create
        self.usersDir = self.rootDir.childrenDir.get('Users')
        self.usersDir.childrenDir.update(self.CreateUsers(self.usersDir))

        #create the default windows folder
        self.windowsDir = self.rootDir.childrenDir.get('Windows')
        self.windowsDir.childrenDir.update(self.CreateWindowsFolder(self.windowsDir))

        self.currentDirPath = self.setCurrentDir(self.currentDir,1)
    
    def resolveFileEntry(self, path):
        import ntpath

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
        import ntpath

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
        path = self.convertPath(path)
        filename = path[-1]
        # NOTE: this may cause orphan directories
        folder = self.findAndCreateFolder(path[:-1])
        if(filename in folder.files):
            filedata = folder.files.get(filename)
            del folder.files[filename]
        else:
            filedata = 'File did not exist when shellcode tried to delete'

        self.deletedFiles.append({filename:filedata})
        # print(self.deletedFiles)
        return '\\'.join(path),filename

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
        import ntpath
        import time

        self.internetDownloadError = 0
        self.internetDownloadMessage = ""
        fullPath = ntpath.normpath(ntpath.join(self.currentDirPath, dest))
        directory, fileName = ntpath.split(fullPath)
        status = ""
        connection = None
        pool = None
        conf = Configuration()

        try:
            if not conf.simulatedValues_download_files:
                self.internetDownloadError = 5
                self.internetDownloadMessage = "internet file downloads are disabled in Configuration"
                return directory, fileName, "", status
            self.writeFileBytes(dest, b"", False, True)
            limit = getattr(self, "internetDownloadLimit", 64 * 1024 * 1024)
            if response is None:
                seconds = getattr(self, "internetDownloadTimeout", 30)
                deadline = time.monotonic() + seconds
                pool = urllib3.PoolManager(num_pools=1)
                connection = pool.request("GET", origin, preload_content=False, decode_content=False, retries=urllib3.Retry(total=5, connect=0, read=0, redirect=5, status=0), timeout=urllib3.Timeout(connect=min(10, seconds), read=min(10, seconds), total=seconds), headers={"Accept-Encoding": "identity"})
                status = connection.status
                body = bytearray()
                if 200 <= status < 300:
                    for chunk in connection.stream(65536, decode_content=False):
                        if time.monotonic() >= deadline:
                            self.internetDownloadError = 12002
                            self.internetDownloadMessage = "download deadline reached"
                            return directory, fileName, "", status
                        body.extend(chunk)
                        if len(body) > limit:
                            self.internetDownloadError = 223
                            self.internetDownloadMessage = "download exceeds the configured byte limit"
                            return directory, fileName, "", status
                    expected = connection.headers.get("Content-Length")
                    if expected is not None and (not expected.isdecimal() or int(expected) != len(body)):
                        self.internetDownloadError = 12030
                        self.internetDownloadMessage = "incomplete HTTP response"
                        return directory, fileName, "", status
            else:
                status = response["status"]
                body = response["body"]
            if not 200 <= status < 300:
                self.internetDownloadError = 2 if status in (404, 410) else 5 if status in (401, 403) else 12030
                self.internetDownloadMessage = "HTTP " + str(status)
                return directory, fileName, "", status
            if len(body) > limit:
                self.internetDownloadError = 223
                self.internetDownloadMessage = "download exceeds the configured byte limit"
                return directory, fileName, "", status
            self.writeFileBytes(fullPath, bytes(body))
            return directory, fileName, hashlib.md5(body).hexdigest(), status
        except (FileNotFoundError, FileExistsError, IsADirectoryError, NotADirectoryError, PermissionError, ValueError, urllib3.exceptions.HTTPError, OSError) as error:
            self.internetDownloadError = 3 if isinstance(error, (FileNotFoundError, NotADirectoryError)) else 80 if isinstance(error, FileExistsError) else 5 if isinstance(error, (IsADirectoryError, PermissionError)) else 123 if isinstance(error, ValueError) else 12002 if isinstance(error, urllib3.exceptions.TimeoutError) else 12030
            self.internetDownloadMessage = str(error)
            print("[FILESYSTEM DOWNLOAD FAILED]", origin, "->", fullPath, self.internetDownloadError, self.internetDownloadMessage)
            return directory, fileName, "", status
        finally:
            if connection is not None:
                connection.close()
                connection.release_conn()
            if pool is not None:
                pool.clear()

    def createInternetCachePath(self):
        import ntpath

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
        while True:
            self.internetCacheIndex = getattr(self, "internetCacheIndex", 0) + 1
            fileName = "url_%08X.bin" % self.internetCacheIndex
            if not any(name.casefold() == fileName.casefold() for name in node.files) and not any(name.casefold() == fileName.casefold() for name in node.childrenDir):
                return ntpath.join(directory, fileName)
    def writeFileBytes(self, path, data, failIfExists=False, validateOnly=False):
        import ntpath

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
        if path[0] == '..': # The Parent of Current Directory
            return self.getNodeRelative(self.currentDir, path)
        elif path[0] == '.': # The Current Directory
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