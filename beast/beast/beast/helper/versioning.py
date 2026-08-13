from .emu import EMU

_em = EMU()

class winReleases():        
    def __init__(self):
        self.win10ReverseLookupHex={"4A64": "21H2", "4A65": "22H2", "4A63": "21H1", "4A62": "20H2", "4A61": "2004", "47BB": "1909", "47BA": "1903", "4563": "1809", "42EE": "1803", "3FAB": "1709", "3AD7": "1703", "3839": "1607", "295A": "1511", "2800": "1507"}
        

        self.win7LookupHex={"SP0":"1DB0", "SP1":"1DB1"}
        self.win11LookupHex={"21H2":"55F0", "22H2":"585D"}
        self.win10LookupHex={"21H2":"4A64", "22H2":"4A65", "21H1":"4A63", "20H2":"4A62", "2004":"4A61", "1909":"47BB", "1903":"47BA", "1809":"4563", "1803":"42EE", "1709":"3FAB", "1703":"3AD7", "1607":"3839", "1511":"295A", "1507":"2800"}
        self.windowsOSMajor={"Windows 11":10,"Windows 10":10,"Windows Server 2022":10,"Windows Server 2019":10,"Windows Server 2016":10,"Windows 8.1":6,"Windows Server 2012 R2":6,"Windows 8":6,"Windows Server 2012":6,"Windows 7":6,"Windows Server 2008 R2":6,"Windows Server 2008":6,"Windows Vista":6,"Windows Server 2003 R2":5,"Windows Server 2003":5,"Windows XP 64-Bit Edition":5,"Windows XP":5,"Windows 2000":5}
        self.windowsOSMinor={"Windows 11":0, "Windows 10":0, "Windows Server 2022":0, "Windows Server 2019":0, "Windows Server 2016":0, "Windows 8.1":3, "Windows Server 2012 R2":3, "Windows 8":2, "Windows Server 2012":2, "Windows 7":1, "Windows Server 2008 R2":1, "Windows Server 2008":0, "Windows Vista":0, "Windows Server 2003 R2":2, "Windows Server 2003":2, "Windows XP 64-Bit Edition":2, "Windows XP":1, "Windows 2000":0}

def archSelect(arch32, arch64, em=_em):
    """Returns the first value if running in 32 bit and returns the second value if running in 64 bit"""
    if is32(em):
        return arch32
    elif is64(em):
        return arch64
    else:
        raise RuntimeError(f"em.arch is invalid! em.arch = {em.arch}")

def getArch(em=_em) -> int:
    return em.arch

def is32(em=_em) -> bool:
    return getArch(em) == 32

def is64(em=_em) -> bool:
    return getArch(em) == 64

def giveOsMajorMinorVersions(em=_em):
    osMajor=0
    osMinor=0
    osBuild='0'
    try:
        osMajor=builds.windowsOSMajor[em.winVersion]
        osMinor=builds.windowsOSMinor[em.winVersion]
    except:
        pass

    # Do not have data on older OS builds - not looking to support those - this only matters for syscall emulation using ShellWasp technique.
    
    if em.winVersion =="Windows 11":  
        osBuild=builds.win11LookupHex[em.winSP]
        # print ("windows 11", osMajor, osMinor, osBuild)
    elif em.winVersion=="Windows 10":
        osBuild=builds.win10LookupHex[em.winSP]
        # print ("windows 10", osMajor, osMinor, osBuild)        
    elif em.winVersion=="Windows 7":
        osBuild=builds.win7LookupHex[em.winSP]
        # print ("windows 7", osMajor, osMinor, osBuild)
    return osMajor, osMinor, osBuild

builds=winReleases()