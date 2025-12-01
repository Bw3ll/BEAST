liveExportDict={}
reverseExportsByName={}
prototypeDict={}
prototypeDictByAPI={}
wsaRefCount=0
prototypeDict = {}
prototypeDictByAPI = {}
peName="pe.exe"
fullDir="c:\\temp"
fullPath="c:\\temp\\pe.exe"
unhandledExceptionFilter=0
def registerDict(kind, dllName, d, dictName):
	"""
	Register an API signature dict under a given kind and DLL name.

	kind:     'dict', 'dict2', 'dict3', 'dict4', 'dict5', 'dict6'
	dllName:  e.g. 'kernel32', 'advapi32', 'api-ms-win-core-synch-l1-2-0'
	d:        actual Python dict mapping functionName -> signature info
	"""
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