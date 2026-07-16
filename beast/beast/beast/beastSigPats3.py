import os
import re
import io
import pickle
import time
from array import array

patHexRe = re.compile(r"^(?:[0-9A-Fa-f]{2}|\.\.|\?\?)+$")
hexRe = re.compile(r"^[0-9A-Fa-f]+$")
imageScnMemExecute = 0x20000000
patCacheVersion = 3
patCacheName = "beastSigPats.pkl"
patMinAnchorLen = 8
patPrefixLen = 4
patCrcMode = "none"

class PatSignature:
	__slots__ = ("name", "aliases", "firstPattern", "firstMask", "alen", "asum", "totalLen", "tailPattern", "tailMask", "anchor", "anchorOffset")

	def __init__(self, name, aliases, firstPattern, firstMask, alen, asum, totalLen, tailPattern=b"", tailMask=b"", anchor=b"", anchorOffset=-1):
		self.name = str(name)
		self.aliases = list(aliases or [])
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
	__slots__ = ("name", "aliases", "rva", "va", "emuVa", "size", "endRva", "confidence", "crcStatus")

	def __init__(self, name, aliases, rva, va, emuVa, size, crcStatus="not_checked"):
		self.name = str(name)
		self.aliases = list(aliases or [])
		self.rva = int(rva)
		self.va = None if va is None else int(va)
		self.emuVa = None if emuVa is None else int(emuVa)
		self.size = int(size)
		self.endRva = int(rva) + int(size)
		self.confidence = "alias" if self.aliases else "medium"
		self.crcStatus = str(crcStatus)

class PatDatabase:
	__slots__ = ("signatures", "anchorIndex", "patFiles", "cachePath")

	def __init__(self, signatures, anchorIndex, patFiles, cachePath):
		self.signatures = signatures
		self.anchorIndex = anchorIndex
		self.patFiles = patFiles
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

def getTopLevelPatFiles(patRoot):
	patRoot = os.path.normpath(os.path.abspath(str(patRoot)))
	if isFileMaybeLong(patRoot):
		return [patRoot]
	if not os.path.isdir(patRoot):
		raise FileNotFoundError(patRoot)
	baseName = os.path.basename(patRoot.rstrip("\\/"))
	preferred = os.path.join(patRoot, baseName + ".pat")
	if isFileMaybeLong(preferred):
		return [preferred]
	files = []
	for fn in os.listdir(patRoot):
		full = os.path.join(patRoot, fn)
		if fn.lower().endswith(".pat") and isFileMaybeLong(full):
			files.append(os.path.normpath(os.path.abspath(full)))
	if files:
		return sorted(files)
	raise FileNotFoundError("no top-level .pat file found in {}".format(patRoot))

def getPatCachePath(patRoot):
	patRoot = os.path.normpath(os.path.abspath(str(patRoot)))
	cacheDir = os.path.dirname(patRoot) if isFileMaybeLong(patRoot) else patRoot
	return os.path.join(cacheDir, patCacheName)

def getFileMtimeNs(path):
	st = os.stat(path)
	if hasattr(st, "st_mtime_ns"):
		return int(st.st_mtime_ns)
	return int(st.st_mtime * 1000000000)

def getPatFilesMeta(patFiles):
	out = []
	for p in patFiles:
		pp = os.path.normpath(os.path.abspath(str(p)))
		out.append((pp, int(os.path.getsize(pp)), getFileMtimeNs(pp)))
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

def uniqueNames(names):
	out = []
	seen = set()
	for name in names:
		name = str(name)
		if not name or name == "?":
			continue
		if name in seen:
			continue
		seen.add(name)
		out.append(name)
	return out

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

def signatureNames(sig):
	names = [sig.name]
	names.extend(sig.aliases)
	return uniqueNames(names)

def mergeSignatureNames(dst, src):
	names = signatureNames(dst)
	for name in signatureNames(src):
		if name not in names:
			names.append(name)
	if names:
		dst.name = names[0]
		dst.aliases = names[1:]
	else:
		dst.name = "?"
		dst.aliases = []

def signatureKey(sig):
	return (sig.firstPattern, sig.firstMask, sig.alen, sig.asum, sig.totalLen, sig.tailPattern, sig.tailMask)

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
			publics.append((off, name))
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
	name = "?"
	for off, publicName in publics:
		if off == 0 and publicName:
			name = publicName
			break
	if name == "?" and publics:
		name = publics[0][1]
	names = uniqueNames([name] + [x[1] for x in publics])
	name = names[0] if names else "?"
	aliases = names[1:] if len(names) > 1 else []
	sig = PatSignature(name, aliases, firstPattern, firstMask, int(parts[1], 16), int(parts[2], 16), int(parts[3], 16), tailPattern, tailMask)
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
				mergeSignatureNames(old, sig)
	return list(sigsByKey.values())

def loadPatFiles(patFiles):
	sigsByKey = {}
	totalParsed = 0
	for path in patFiles:
		sigs = loadPatFile(path)
		totalParsed += len(sigs)
		for sig in sigs:
			key = signatureKey(sig)
			old = sigsByKey.get(key)
			if old is None:
				sigsByKey[key] = sig
			else:
				mergeSignatureNames(old, sig)
	print("[PAT] loaded signatures={} parsed={} files={}".format(len(sigsByKey), totalParsed, len(patFiles)))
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

def cacheValid(payload, patMeta):
	if not isinstance(payload, dict):
		return False
	if payload.get("version") != patCacheVersion:
		return False
	if payload.get("minAnchorLen") != patMinAnchorLen:
		return False
	if payload.get("patFiles") != patMeta:
		return False
	if "signatures" not in payload:
		return False
	return True

def savePatCache(cachePath, patMeta, signatures):
	payload = {"version": patCacheVersion, "minAnchorLen": patMinAnchorLen, "createdTime": time.time(), "patFiles": patMeta, "signatureCount": len(signatures), "signatures": signatures}
	with open(cachePath, "wb") as f:
		pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)
	print("[PAT CACHE] saved {} signatures to {}".format(len(signatures), cachePath))

def loadPatDb(patRoot):
	patFiles = getTopLevelPatFiles(patRoot)
	patMeta = getPatFilesMeta(patFiles)
	cachePath = getPatCachePath(patRoot)
	if os.path.isfile(cachePath):
		try:
			with open(cachePath, "rb") as f:
				payload = pickle.load(f)
			if cacheValid(payload, patMeta):
				signatures = payload["signatures"]
				print("[PAT CACHE] loaded {} signatures from {}".format(len(signatures), cachePath))
				return PatDatabase(signatures, buildPatAnchorIndex(signatures), patFiles, cachePath)
			print("[PAT CACHE] cache stale; rebuilding {}".format(cachePath))
		except Exception as e:
			print("[PAT CACHE] cache failed; rebuilding {} {}".format(cachePath, e))
	signatures = loadPatFiles(patFiles)
	savePatCache(cachePath, patMeta, signatures)
	return PatDatabase(signatures, buildPatAnchorIndex(signatures), patFiles, cachePath)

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

def addMatchName(match, names):
	cur = uniqueNames([match.name] + match.aliases)
	for name in names:
		if name not in cur:
			cur.append(name)
	match.name = cur[0] if cur else match.name
	match.aliases = cur[1:]
	match.confidence = "alias" if match.aliases else "medium"

def matchPatSignaturesOnPeInfo(peInfo, patDb):
	matchesByKey = {}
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
				names = signatureNames(sig)
				old = matchesByKey.get(matchKey)
				if old is None:
					name = names[0] if names else sig.name
					aliases = names[1:] if len(names) > 1 else []
					matchesByKey[matchKey] = PatMatch(name, aliases, rva, imageBase + rva if imageBase else None, emBase + rva if emBase else None, size, reason)
				else:
					addMatchName(old, names)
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
	if match.aliases:
		return "{} aliases={}".format(match.name, ",".join(match.aliases[:4]))
	return match.name

def dumpPatLibraryMatches(peInfo, limit=None):
	matches = getattr(peInfo, "patLibraryMatchesFinal", []) or []
	print("\n[PAT LIBRARY MATCHES] {}".format(getattr(peInfo, "peName", "<?>")))
	print("count:", len(matches))
	shown = 0
	for m in matches:
		emu = hex(int(m.emuVa)) if m.emuVa is not None else "None"
		va = hex(int(m.va)) if m.va is not None else "None"
		aliasText = ""
		if m.aliases:
			aliasText = "\taliases=" + ",".join(m.aliases[:8])
			if len(m.aliases) > 8:
				aliasText += ",...+{}".format(len(m.aliases) - 8)
		print("{}\trva=0x{:X}\tva={}\tsize=0x{:X}\tconf={}\t{}\tcrc={}{}".format(emu, int(m.rva), va, int(m.size), m.confidence, m.name, m.crcStatus, aliasText))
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
