import os
import re
import io
import pickle
import time
from array import array

patHexRe = re.compile(r"^(?:[0-9A-Fa-f]{2}|\.\.|\?\?)+$")
hexRe = re.compile(r"^[0-9A-Fa-f]+$")
imageScnMemExecute = 0x20000000
patCacheVersion = 5
patCacheName = "beastSigPats.pkl"
patMinAnchorLen = 8
patPrefixLen = 4
patCrcMode = "none"

class PatSignature:
	__slots__ = ("name", "firstPattern", "firstMask", "alen", "asum", "totalLen", "tailPattern", "tailMask", "anchor", "anchorOffset")

	def __init__(self, name, firstPattern, firstMask, alen, asum, totalLen, tailPattern=b"", tailMask=b"", anchor=b"", anchorOffset=-1):
		self.name = str(name)
		self.firstPattern = bytes(firstPattern)
		self.firstMask = bytes(firstMask)
		self.alen = int(alen or 0)
		self.asum = int(asum or 0)
		self.totalLen = int(totalLen or 0)
		self.tailPattern = bytes(tailPattern or b"")
		self.tailMask = bytes(tailMask or b"")
		self.anchor = bytes(anchor or b"")
		self.anchorOffset = int(anchorOffset)

	def tailOffset(self):
		return 32 + int(self.alen or 0)

	def fixedByteCount(self):
		return sum(1 for b in self.firstMask if b) + sum(1 for b in self.tailMask if b)

class PatMatch:
	__slots__ = ("name", "rva", "va", "emuVa", "size", "endRva", "confidence", "crcStatus", "nameCount")

	def __init__(self, name, rva, va, emuVa, size, crcStatus="not_checked", nameCount=1):
		self.name = str(name)
		self.rva = int(rva)
		self.va = None if va is None else int(va)
		self.emuVa = None if emuVa is None else int(emuVa)
		self.size = int(size)
		self.endRva = int(rva) + int(size)
		self.confidence = "medium"
		self.crcStatus = str(crcStatus)
		self.nameCount = int(nameCount or 1)

class PatDatabase:
	__slots__ = ("signatures", "anchorIndex", "cachePath")

	def __init__(self, signatures, anchorIndex, cachePath):
		self.signatures = signatures
		self.anchorIndex = anchorIndex
		self.cachePath = cachePath

def winLongPath(path):
	path = os.path.normpath(os.path.abspath(str(path)))
	if os.name != "nt":
		return path
	if path.startswith("\\\\?\\"):
		return path
	if path.startswith("\\\\"):
		return "\\\\?\\UNC\\" + path[2:]
	return "\\\\?\\" + path

def openTextMaybeLong(path):
	path = os.path.normpath(os.path.abspath(str(path)))
	if os.name == "nt":
		return io.open(winLongPath(path), "r", encoding="latin-1", errors="ignore")
	return io.open(path, "r", encoding="latin-1", errors="ignore")

def isFileMaybeLong(path):
	path = os.path.normpath(os.path.abspath(str(path)))
	if os.path.isfile(path):
		return True
	if os.name == "nt":
		try:
			return os.path.isfile(winLongPath(path))
		except Exception:
			return False
	return False

def getPatCachePath(patRoot):
	patRoot = os.path.normpath(os.path.abspath(str(patRoot)))
	cacheDir = os.path.dirname(patRoot) if isFileMaybeLong(patRoot) else patRoot
	return os.path.join(cacheDir, patCacheName)

def findPatFilesRecursive(patRoot):
	patRoot = os.path.normpath(os.path.abspath(str(patRoot)))
	if isFileMaybeLong(patRoot):
		return [patRoot]
	if not os.path.isdir(patRoot):
		raise FileNotFoundError(patRoot)
	out = []
	for dirpath, dirs, files in os.walk(patRoot):
		for fn in files:
			if fn.lower().endswith(".pat"):
				out.append(os.path.normpath(os.path.abspath(os.path.join(dirpath, fn))))
	out.sort()
	if not out:
		raise FileNotFoundError("no .pat files found in {}".format(patRoot))
	return out

def parseHexPattern(s):
	s = s.strip()
	if len(s) % 2 != 0:
		raise ValueError("odd-length PAT byte pattern")
	out = bytearray()
	mask = bytearray()
	for i in range(0, len(s), 2):
		tok = s[i:i + 2]
		if tok in ("..", "??"):
			out.append(0)
			mask.append(0)
		else:
			out.append(int(tok, 16))
			mask.append(1)
	return bytes(out), bytes(mask)

def isPatternToken(s):
	return bool(s) and len(s) % 2 == 0 and patHexRe.match(s) is not None

def parseSignedOffset(tok):
	local = False
	if tok.endswith("@"):
		local = True
		tok = tok[:-1]
	sign = 1
	if tok.startswith("-"):
		sign = -1
		tok = tok[1:]
	if not tok:
		return 0, local
	return sign * int(tok, 16), local

def cleanName(name):
	name = str(name or "")
	if "!" in name:
		name = name.split("!", 1)[1]
	return name.strip()

def uniqueNames(names):
	out = []
	seen = set()
	for name in names:
		name = cleanName(name)
		if not name or name == "?":
			continue
		if name in seen:
			continue
		seen.add(name)
		out.append(name)
	return out

def nameScore(name):
	n = cleanName(name)
	score = len(n)
	low = n.lower()
	if len(n) > 80:
		score += 500
	if "tools_math_boost" in low:
		score += 500
	if "basic_string" in low:
		score += 250
	if "char_traits" in low:
		score += 250
	if "std__" in low:
		score += 150
	if "$" in n or "?" in n or "@" in n:
		score += 200
	if n.startswith("_") or n.startswith("__") or n.startswith("___"):
		score -= 5
	if low.startswith("_mem") or low.startswith("_str") or low.startswith("__vcrt") or low.startswith("___vcrt") or low.startswith("___scrt") or low.startswith("__eh") or low.startswith("__seh") or low.startswith("__all") or low.startswith("__aul") or low.startswith("__alloca"):
		score -= 25
	return score

def chooseBestName(names):
	names = uniqueNames(names)
	if not names:
		return "?", 0
	names.sort(key=lambda x: (nameScore(x), len(x), x.lower()))
	return names[0], len(names)

def longestFixedRun(pattern, mask, baseOffset):
	bestStart = -1
	bestLen = 0
	curStart = -1
	curLen = 0
	for i, m in enumerate(mask):
		if m:
			if curStart == -1:
				curStart = i
				curLen = 1
			else:
				curLen += 1
			if curLen > bestLen:
				bestStart = curStart
				bestLen = curLen
		else:
			curStart = -1
			curLen = 0
	if bestStart < 0:
		return b"", -1
	return pattern[bestStart:bestStart + bestLen], baseOffset + bestStart

def assignAnchor(sig):
	anchors = []
	a, off = longestFixedRun(sig.firstPattern, sig.firstMask, 0)
	if a:
		anchors.append((len(a), a, off))
	if sig.tailPattern:
		a, off = longestFixedRun(sig.tailPattern, sig.tailMask, sig.tailOffset())
		if a:
			anchors.append((len(a), a, off))
	if not anchors:
		sig.anchor = b""
		sig.anchorOffset = -1
		return
	anchors.sort(reverse=True, key=lambda x: x[0])
	sig.anchor = anchors[0][1]
	sig.anchorOffset = anchors[0][2]

def signatureKey(sig):
	return (sig.firstPattern, sig.firstMask, sig.alen, sig.asum, sig.totalLen, sig.tailPattern, sig.tailMask)

def mergeSignatureName(dst, srcName):
	dstName, count = chooseBestName([dst.name, srcName])
	dst.name = dstName

def parsePatLine(line):
	line = line.strip()
	if not line or line.startswith("#") or line == "---":
		return None
	parts = line.split()
	if len(parts) < 4:
		return None
	firstTok = parts[0]
	if not isPatternToken(firstTok):
		return None
	if len(firstTok) != 64:
		return None
	if not (hexRe.match(parts[1]) and hexRe.match(parts[2]) and hexRe.match(parts[3])):
		return None
	firstPattern, firstMask = parseHexPattern(firstTok)
	publics = []
	tailPattern = b""
	tailMask = b""
	i = 4
	while i < len(parts):
		tok = parts[i]
		if tok.startswith(":") and len(tok) > 1:
			off, local = parseSignedOffset(tok[1:])
			name = parts[i + 1] if i + 1 < len(parts) else "?"
			publics.append((off, cleanName(name)))
			i += 2
			continue
		if tok.startswith("^") and len(tok) > 1:
			i += 2
			continue
		if isPatternToken(tok):
			tailPattern, tailMask = parseHexPattern(tok)
			i += 1
			continue
		i += 1
	names = [x[1] for x in publics]
	firstName = "?"
	for off, publicName in publics:
		if off == 0 and publicName:
			firstName = publicName
			break
	if firstName != "?":
		names.insert(0, firstName)
	name, count = chooseBestName(names)
	sig = PatSignature(name, firstPattern, firstMask, int(parts[1], 16), int(parts[2], 16), int(parts[3], 16), tailPattern, tailMask)
	assignAnchor(sig)
	if len(sig.anchor) < patMinAnchorLen:
		return None
	return sig

def loadPatFile(path):
	sigsByKey = {}
	with openTextMaybeLong(path) as f:
		for line in f:
			try:
				sig = parsePatLine(line)
			except Exception:
				continue
			if sig is None:
				continue
			key = signatureKey(sig)
			old = sigsByKey.get(key)
			if old is None:
				sigsByKey[key] = sig
			else:
				mergeSignatureName(old, sig.name)
	return list(sigsByKey.values())

def loadPatFilesRecursive(patFiles):
	sigsByKey = {}
	parsed = 0
	opened = 0
	for path in patFiles:
		sigs = loadPatFile(path)
		opened += 1
		parsed += len(sigs)
		for sig in sigs:
			key = signatureKey(sig)
			old = sigsByKey.get(key)
			if old is None:
				sigsByKey[key] = sig
			else:
				mergeSignatureName(old, sig.name)
	print("[PAT] recursive files={} parsed={} deduped={}".format(opened, parsed, len(sigsByKey)))
	return list(sigsByKey.values())

def buildPatAnchorIndex(signatures):
	idx = {}
	for sig in signatures:
		if not sig.anchor or len(sig.anchor) < patMinAnchorLen:
			continue
		keyLen = min(patPrefixLen, len(sig.anchor))
		key = sig.anchor[:keyLen]
		idx.setdefault(key, []).append(sig)
	return idx

def savePatCache(cachePath, patRoot, signatures):
	payload = {"version": patCacheVersion, "minAnchorLen": patMinAnchorLen, "prefixLen": patPrefixLen, "createdTime": time.time(), "patRoot": os.path.normpath(os.path.abspath(str(patRoot))), "signatureCount": len(signatures), "signatures": signatures}
	with open(cachePath, "wb") as f:
		pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)
	print("[PAT CACHE] saved {} signatures to {}".format(len(signatures), cachePath))

def loadPatCache(cachePath):
	with open(cachePath, "rb") as f:
		payload = pickle.load(f)
	if not isinstance(payload, dict):
		raise ValueError("bad PAT cache")
	if payload.get("version") != patCacheVersion:
		raise ValueError("old PAT cache version")
	if payload.get("minAnchorLen") != patMinAnchorLen:
		raise ValueError("old PAT minAnchorLen")
	if payload.get("prefixLen") != patPrefixLen:
		raise ValueError("old PAT prefixLen")
	if "signatures" not in payload:
		raise ValueError("bad PAT cache signatures")
	signatures = payload["signatures"]
	print("[PAT CACHE] loaded {} signatures from {}".format(len(signatures), cachePath))
	return signatures

def rebuildPatDb(patRoot):
	cachePath = getPatCachePath(patRoot)
	patFiles = findPatFilesRecursive(patRoot)
	signatures = loadPatFilesRecursive(patFiles)
	savePatCache(cachePath, patRoot, signatures)
	return PatDatabase(signatures, buildPatAnchorIndex(signatures), cachePath)

def loadPatDb(patRoot):
	cachePath = getPatCachePath(patRoot)
	if os.path.isfile(cachePath):
		try:
			signatures = loadPatCache(cachePath)
			return PatDatabase(signatures, buildPatAnchorIndex(signatures), cachePath)
		except Exception as e:
			print("[PAT CACHE] rebuilding {} {}".format(cachePath, e))
	return rebuildPatDb(patRoot)

def crc16Xmodem(data):
	crc = 0
	for b in data:
		crc ^= int(b) << 8
		for i in range(8):
			crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
	return crc & 0xFFFF

def crc16CcittFalse(data):
	crc = 0xFFFF
	for b in data:
		crc ^= int(b) << 8
		for i in range(8):
			crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
	return crc & 0xFFFF

def crc16Ibm(data, init=0):
	crc = init & 0xFFFF
	for b in data:
		crc ^= int(b)
		for i in range(8):
			crc = ((crc >> 1) ^ 0xA001) & 0xFFFF if crc & 1 else crc >> 1
	return crc & 0xFFFF

def patCrcOk(buf, sig):
	if patCrcMode in (None, "", "none", False):
		return True, "not_checked"
	if sig.alen <= 0:
		return sig.asum == 0, "empty"
	start = 32
	end = 32 + int(sig.alen)
	if end > len(buf):
		return False, "short"
	chunk = buf[start:end]
	want = int(sig.asum) & 0xFFFF
	if patCrcMode == "xmodem":
		return crc16Xmodem(chunk) == want, "xmodem"
	if patCrcMode == "ccittFalse":
		return crc16CcittFalse(chunk) == want, "ccittFalse"
	if patCrcMode == "ibm":
		return crc16Ibm(chunk, 0) == want, "ibm"
	if patCrcMode == "modbus":
		return crc16Ibm(chunk, 0xFFFF) == want, "modbus"
	if patCrcMode == "auto":
		tests = {"xmodem": crc16Xmodem(chunk), "ccittFalse": crc16CcittFalse(chunk), "ibm": crc16Ibm(chunk, 0), "modbus": crc16Ibm(chunk, 0xFFFF)}
		for name, val in tests.items():
			if val == want:
				return True, name
		return False, "auto_miss"
	return True, "unknown_mode_skipped"

def matchMasked(buf, off, pattern, mask):
	if off < 0:
		return False
	if off + len(pattern) > len(buf):
		return False
	for i, m in enumerate(mask):
		if m and buf[off + i] != pattern[i]:
			return False
	return True

def validateAt(data, start, sig):
	if start < 0 or sig.totalLen <= 0:
		return False, "bad_start"
	if start + sig.totalLen > len(data):
		return False, "short"
	if not matchMasked(data, start, sig.firstPattern, sig.firstMask):
		return False, "first32"
	if sig.tailPattern:
		if not matchMasked(data, start + sig.tailOffset(), sig.tailPattern, sig.tailMask):
			return False, "tail"
	ok, crcName = patCrcOk(data[start:start + sig.totalLen], sig)
	if not ok:
		return False, "crc_" + str(crcName)
	return True, "ok_" + str(crcName)

def sectionIsExecutable(peInfo, sec):
	name = str(sec.get("name", "") or "").lower()
	if name in (".text", "code", "text"):
		return True
	try:
		rva = int(sec.get("rva", 0) or 0)
		for peSec in getattr(peInfo.pe, "sections", []) or []:
			if int(peSec.VirtualAddress or 0) == rva:
				return bool(int(peSec.Characteristics or 0) & imageScnMemExecute)
	except Exception:
		pass
	try:
		return bool(int(sec.get("characteristics", 0) or 0) & imageScnMemExecute)
	except Exception:
		return False

def getPeInfoImageBase(peInfo):
	imageBase = int(getattr(peInfo, "imageBase", 0) or 0)
	try:
		if imageBase == 0 and getattr(peInfo, "pe", None):
			imageBase = int(peInfo.pe.OPTIONAL_HEADER.ImageBase or 0)
	except Exception:
		pass
	return imageBase

def getPeInfoSizeOfImage(peInfo):
	try:
		if getattr(peInfo, "pe", None):
			size = int(peInfo.pe.OPTIONAL_HEADER.SizeOfImage or 0)
			if size > 0:
				return size
	except Exception:
		pass
	maxEnd = 0
	for sec in getattr(peInfo, "sections", []) or []:
		rva = int(sec.get("rva", 0) or 0)
		dataLen = len(bytes(sec.get("data", b"") or b""))
		vsize = int(sec.get("vsize", dataLen) or dataLen)
		end = rva + max(dataLen, vsize)
		if end > maxEnd:
			maxEnd = end
	return maxEnd

def chooseBetterMatchName(oldName, newName):
	return chooseBestName([oldName, newName])[0]

def matchPatSignaturesOnPeInfo(peInfo, patDb):
	matchesByKey = {}
	nameSetsByKey = {}
	emBase = int(getattr(peInfo, "emBase", 0) or 0)
	imageBase = getPeInfoImageBase(peInfo)
	keyLen = patPrefixLen
	for sec in getattr(peInfo, "sections", []) or []:
		if not sectionIsExecutable(peInfo, sec):
			continue
		data = bytes(sec.get("data", b"") or b"")
		if not data:
			continue
		secRva = int(sec.get("rva", 0) or 0)
		for pos in range(0, max(0, len(data) - keyLen + 1)):
			key = data[pos:pos + keyLen]
			cands = patDb.anchorIndex.get(key)
			if not cands:
				continue
			for sig in cands:
				if pos + len(sig.anchor) > len(data):
					continue
				if data[pos:pos + len(sig.anchor)] != sig.anchor:
					continue
				start = pos - int(sig.anchorOffset)
				ok, reason = validateAt(data, start, sig)
				if not ok:
					continue
				rva = secRva + start
				size = int(sig.totalLen)
				matchKey = (rva, size)
				old = matchesByKey.get(matchKey)
				if old is None:
					matchesByKey[matchKey] = PatMatch(sig.name, rva, imageBase + rva if imageBase else None, emBase + rva if emBase else None, size, reason, 1)
					nameSetsByKey[matchKey] = set([sig.name])
				else:
					nameSetsByKey[matchKey].add(sig.name)
					old.name = chooseBetterMatchName(old.name, sig.name)
					old.nameCount = len(nameSetsByKey[matchKey])
	finalMatches = sorted(matchesByKey.values(), key=lambda x: (x.rva, x.name))
	peInfo.patLibraryMatchesFinal = finalMatches
	peInfo.patLibraryMatches = finalMatches
	buildPatLookups(peInfo)
	return finalMatches

def buildPatLookups(peInfo):
	matches = getattr(peInfo, "patLibraryMatchesFinal", []) or []
	byRva = {}
	byEmu = {}
	for m in matches:
		old = byRva.get(m.rva)
		if old is None or m.size > old.size:
			byRva[m.rva] = m
		if m.emuVa is not None:
			old = byEmu.get(m.emuVa)
			if old is None or m.size > old.size:
				byEmu[m.emuVa] = m
	peInfo.patLibraryByRvaStart = byRva
	peInfo.patLibraryByEmuVaStart = byEmu
	sizeOfImage = getPeInfoSizeOfImage(peInfo)
	if sizeOfImage <= 0:
		peInfo.patLibraryIdByRva = array("H")
		return
	typeCode = "I" if len(matches) > 65535 else "H"
	idMap = array(typeCode, [0]) * int(sizeOfImage)
	for idx, m in enumerate(matches):
		start = max(0, int(m.rva))
		end = min(int(sizeOfImage), int(m.endRva))
		if end <= start:
			continue
		idVal = idx + 1
		idMap[start:end] = array(typeCode, [idVal]) * (end - start)
	peInfo.patLibraryIdByRva = idMap
	peInfo.patLibraryIdType = typeCode

def scanPeInfo(peInfo, patDb):
	return matchPatSignaturesOnPeInfo(peInfo, patDb)

def runPatScan(peInfo, patRoot):
	patDb = loadPatDb(patRoot)
	return scanPeInfo(peInfo, patDb)

def getLibraryMatchByRvaStart(peInfo, rva):
	return getattr(peInfo, "patLibraryByRvaStart", {}).get(int(rva))

def getLibraryMatchByEmuVaStart(peInfo, emuVa):
	return getattr(peInfo, "patLibraryByEmuVaStart", {}).get(int(emuVa))

def getLibraryMatchByRva(peInfo, rva):
	rva = int(rva)
	idMap = getattr(peInfo, "patLibraryIdByRva", None)
	if idMap is None or rva < 0 or rva >= len(idMap):
		return None
	idx = int(idMap[rva])
	if idx == 0:
		return None
	matches = getattr(peInfo, "patLibraryMatchesFinal", []) or []
	if idx - 1 >= len(matches):
		return None
	return matches[idx - 1]

def getLibraryMatchByEmuVa(peInfo, emuVa):
	emBase = int(getattr(peInfo, "emBase", 0) or 0)
	if not emBase:
		return None
	return getLibraryMatchByRva(peInfo, int(emuVa) - emBase)

def isLibraryRva(peInfo, rva):
	return getLibraryMatchByRva(peInfo, rva) is not None

def isLibraryEmuVa(peInfo, emuVa):
	return getLibraryMatchByEmuVa(peInfo, emuVa) is not None

def matchDisplayName(match):
	if match is None:
		return "None"
	if getattr(match, "nameCount", 1) > 1:
		return "{} nameCount={}".format(match.name, match.nameCount)
	return match.name

def dumpPatLibraryMatches(peInfo, limit=None):
	matches = getattr(peInfo, "patLibraryMatchesFinal", []) or []
	print("\n[PAT LIBRARY MATCHES] {}".format(getattr(peInfo, "peName", "<?>")))
	print("count:", len(matches))
	shown = 0
	for m in matches:
		emu = hex(int(m.emuVa)) if m.emuVa is not None else "None"
		va = hex(int(m.va)) if m.va is not None else "None"
		countText = "" if m.nameCount <= 1 else "\tnameCount={}".format(m.nameCount)
		print("{}\trva=0x{:X}\tva={}\tsize=0x{:X}\tconf={}\t{}\tcrc={}{}".format(emu, int(m.rva), va, int(m.size), m.confidence, m.name, m.crcStatus, countText))
		shown += 1
		if limit and shown >= int(limit):
			break
	return shown

def timedCall(label, func, *args, **kwargs):
	t0 = time.perf_counter()
	ret = func(*args, **kwargs)
	dt = time.perf_counter() - t0
	print("[TIME] {}: {:.3f}s".format(label, dt))
	return ret
