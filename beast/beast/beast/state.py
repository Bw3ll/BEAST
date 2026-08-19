import typing_extensions as _t_ext

class LiveExport(_t_ext.TypedDict):
	dllName: str
	apiName: str
	rva: int

class ReverseExport(_t_ext.TypedDict):
	va: int
	rva: int
	dllName: str
	apiName: str

liveExportDict: dict[int, LiveExport] = {}
reverseExportsByName: dict[str, dict[str, ReverseExport]] = {}
prototypeDict={}
prototypeDictByAPI={}
wsaRefCount=0
prototypeDict = {}
prototypeDictByAPI = {}
globalMods = {}
modsAlias= {}
peName="pe.exe"
fullDir="c:\\temp"
fullPath="c:\\temp\\pe.exe"
unhandledExceptionFilter=0
def registerDict(kind, dllName, d, dictName):

	global prototypeDict, prototypeDictByAPI

	if not isinstance(d, dict):
		raise TypeError(f"registerDict('{kind}', '{dllName}', …): value is not a dict: {type(d)!r}")

	k = (str(kind).lower(), str(dllName).lower())
	prototypeDict[k] = d


	# Also index by API name only (last-resort flat map).
	# Keys:  apiName (as given in the per-DLL dict, e.g. 'CreateSecurityPage')
	# Values: the signature tuple, e.g. (paramCount, typeList, nameList, returnType)
	for apiName, sig in d.items():
		prototypeDictByAPI[apiName] = (sig,dictName)

	# print ("prototypeDict", len(prototypeDict))
	# print ("prototypeDictByAPI", len(prototypeDictByAPI))
