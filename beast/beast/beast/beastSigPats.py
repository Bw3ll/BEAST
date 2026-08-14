# To use this: https://github.com/rizinorg/sigdb-source
# e. g. git clone https://github.com/rizinorg/sigdb-source C:\sigdb


import os
import re
import io
import pickle
import time

patHexRe = re.compile(r"^(?:[0-9A-Fa-f]{2}|\.\.|\?\?)+$")
hexRe = re.compile(r"^[0-9A-Fa-f]+$")
imageScnMemExecute = 0x20000000
patCacheVersion = 2
patCacheName = "beastSigPats.pkl"
patMinAnchorLen = 8
patPrefixLen = 4
patCrcMode = "none"

class PatPublicName:
	def __init__(self, offset, name, local=False):
		self.offset = int(offset)
		self.name = str(name)
		self.local = bool(local)

class PatReferenceName:
	def __init__(self, offset, name):
		self.offset = int(offset)
		self.name = str(name)

class PatSignature:
	def __init__(self, sourceFile="", library="", firstPattern=b"", firstMask=b"", alen=0, asum=0, totalLen=0, rawLine=""):
		self.sourceFile = str(sourceFile)
		self.library = str(library)
		self.firstPattern = bytes(firstPattern)
		self.firstMask = bytes(firstMask)
		self.alen = int(alen or 0)
		self.asum = int(asum or 0)
		self.totalLen = int(totalLen or 0)
		self.publics = []
		self.refs = []
		self.tailPattern = b""
		self.tailMask = b""
		self.rawLine = str(rawLine)
		self.anchor = b""
		self.anchorOffset = -1

	def primaryName(self):
		if self.publics:
			for p in self.publics:
				if p.offset == 0:
					return p.name
			return self.publics[0].name
		return "?"

	def tailOffset(self):
		return 32 + int(self.alen or 0)

	def fixedByteCount(self):
		return sum(1 for b in self.firstMask if b) + sum(1 for b in self.tailMask if b)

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

def parsePatLine(line, sourceFile="", library=""):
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
	sig = PatSignature(sourceFile=sourceFile, library=library, firstPattern=firstPattern, firstMask=firstMask, alen=int(parts[1], 16), asum=int(parts[2], 16), totalLen=int(parts[3], 16), rawLine=line)
	i = 4
	while i < len(parts):
		tok = parts[i]
		if tok.startswith(":") and len(tok) > 1:
			off, local = parseSignedOffset(tok[1:])
			name = parts[i + 1] if i + 1 < len(parts) else "?"
			sig.publics.append(PatPublicName(off, name, local))
			i += 2
			continue
		if tok.startswith("^") and len(tok) > 1:
			off, local = parseSignedOffset(tok[1:])
			name = parts[i + 1] if i + 1 < len(parts) else "?"
			sig.refs.append(PatReferenceName(off, name))
			i += 2
			continue
		if isPatternToken(tok):
			sig.tailPattern, sig.tailMask = parseHexPattern(tok)
			i += 1
			continue
		i += 1
	assignAnchor(sig)
	return sig

def loadPatFile(path):
	path = os.path.normpath(os.path.abspath(str(path)))
	libraryName = os.path.splitext(os.path.basename(path))[0]
	sigs = []
	with openTextMaybeLong(path) as f:
		for line in f:
			try:
				sig = parsePatLine(line, sourceFile=path, library=libraryName)
			except Exception:
				continue
			if sig is None:
				continue
			if len(sig.anchor) < patMinAnchorLen:
				continue
			sigs.append(sig)
	return sigs

def loadPatTree(patRoot):
	patRoot = os.path.normpath(os.path.abspath(str(patRoot)))
	out = []
	seenFiles = 0
	openedFiles = 0
	for dirpath, dirs, files in os.walk(patRoot):
		for fn in files:
			if not fn.lower().endswith(".pat"):
				continue
			full = os.path.normpath(os.path.join(dirpath, fn))
			seenFiles += 1
			sigs = loadPatFile(full)
			out.extend(sigs)
			openedFiles += 1
	print("[PAT] loaded signatures={} seen={} opened={} failed=0".format(len(out), seenFiles, openedFiles))
	return out

def getPatCachePath(patRoot):
	return os.path.join(os.path.normpath(os.path.abspath(str(patRoot))), patCacheName)

def patSigToCacheRecord(sig):
	return {"sourceFile": sig.sourceFile, "library": sig.library, "firstPattern": sig.firstPattern, "firstMask": sig.firstMask, "alen": sig.alen, "asum": sig.asum, "totalLen": sig.totalLen, "publics": [(p.offset, p.name, p.local) for p in sig.publics], "refs": [(r.offset, r.name) for r in sig.refs], "tailPattern": sig.tailPattern, "tailMask": sig.tailMask, "rawLine": sig.rawLine, "anchor": sig.anchor, "anchorOffset": sig.anchorOffset}

def patSigFromCacheRecord(d):
	sig = PatSignature(sourceFile=d.get("sourceFile", ""), library=d.get("library", ""), firstPattern=d.get("firstPattern", b""), firstMask=d.get("firstMask", b""), alen=int(d.get("alen", 0) or 0), asum=int(d.get("asum", 0) or 0), totalLen=int(d.get("totalLen", 0) or 0), rawLine=d.get("rawLine", ""))
	sig.publics = [PatPublicName(int(o), str(n), bool(l)) for o, n, l in d.get("publics", [])]
	sig.refs = [PatReferenceName(int(o), str(n)) for o, n in d.get("refs", [])]
	sig.tailPattern = d.get("tailPattern", b"")
	sig.tailMask = d.get("tailMask", b"")
	sig.anchor = d.get("anchor", b"")
	sig.anchorOffset = int(d.get("anchorOffset", -1) or -1)
	if not sig.anchor or sig.anchorOffset < 0:
		assignAnchor(sig)
	return sig

def savePatCache(patRoot, sigs):
	cachePath = getPatCachePath(patRoot)
	payload = {"version": patCacheVersion, "createdTime": time.time(), "patRoot": os.path.normpath(os.path.abspath(str(patRoot))), "signatureCount": len(sigs), "signatures": [patSigToCacheRecord(x) for x in sigs]}
	with open(cachePath, "wb") as f:
		pickle.dump(payload, f, protocol=pickle.HIGHEST_PROTOCOL)
	print("[PAT CACHE] saved {} signatures to {}".format(len(sigs), cachePath))
	return cachePath

def loadPatCache(patRoot):
	cachePath = getPatCachePath(patRoot)
	with open(cachePath, "rb") as f:
		payload = pickle.load(f)
	if not isinstance(payload, dict) or payload.get("version") != patCacheVersion or "signatures" not in payload:
		raise ValueError("bad or old PAT cache")
	sigs = [patSigFromCacheRecord(x) for x in payload.get("signatures", [])]
	print("[PAT CACHE] loaded {} signatures from {}".format(len(sigs), cachePath))
	return sigs

def loadPatDb(patRoot):
	cachePath = getPatCachePath(patRoot)
	if os.path.isfile(cachePath):
		try:
			return loadPatCache(patRoot)
		except Exception as e:
			print("[PAT CACHE] cache could not be loaded; rebuilding:", e)
	sigs = loadPatTree(patRoot)
	savePatCache(patRoot, sigs)
	return sigs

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

def buildPatAnchorIndex(signatures):
	idx = {}
	for sig in signatures:
		if not sig.anchor or len(sig.anchor) < patMinAnchorLen:
			continue
		keyLen = min(patPrefixLen, len(sig.anchor))
		key = sig.anchor[:keyLen]
		idx.setdefault(key, []).append(sig)
	return idx

def getPeInfoImageBase(peInfo):
	imageBase = int(getattr(peInfo, "imageBase", 0) or 0)
	try:
		if imageBase == 0 and getattr(peInfo, "pe", None):
			imageBase = int(peInfo.pe.OPTIONAL_HEADER.ImageBase or 0)
	except Exception:
		pass
	return imageBase

def matchPatSignaturesOnPeInfo(peInfo, signatures):
	matches = []
	seen = set()
	emBase = int(getattr(peInfo, "emBase", 0) or 0)
	imageBase = getPeInfoImageBase(peInfo)
	anchorIdx = buildPatAnchorIndex(signatures)
	if not anchorIdx:
		peInfo.patLibraryMatches = []
		return []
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
			cands = anchorIdx.get(key)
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
				matchKey = (rva, sig.primaryName(), sig.library, sig.totalLen)
				if matchKey in seen:
					continue
				seen.add(matchKey)
				match = {"name": sig.primaryName(), "allPublics": [(p.offset, p.name, p.local) for p in sig.publics], "library": sig.library, "sourceFile": sig.sourceFile, "rva": rva, "va": imageBase + rva if imageBase else None, "emuVa": emBase + rva if emBase else None, "size": sig.totalLen, "endRva": rva + sig.totalLen, "fixedBytes": sig.fixedByteCount(), "refs": [(r.offset, r.name) for r in sig.refs], "crcStatus": reason, "matchType": "pat"}
				matches.append(match)
	matches.sort(key=lambda x: (x["rva"], x["name"]))
	peInfo.patLibraryMatches = matches
	return matches

def collapsePatLibraryMatches(peInfo):
	raw = getattr(peInfo, "patLibraryMatches", []) or []
	grouped = {}
	for m in raw:
		key = (int(m["rva"]), int(m["size"]))
		grouped.setdefault(key, []).append(m)
	collapsed = []
	for key, items in sorted(grouped.items()):
		names = sorted(set(str(x["name"]) for x in items))
		libs = sorted(set(str(x["library"]) for x in items))
		sources = sorted(set(str(x.get("sourceFile", "")) for x in items))
		best = items[0].copy()
		best["aliases"] = names
		best["libraries"] = libs
		best["sources"] = sources
		best["aliasCount"] = len(items)
		best["confidence"] = "medium" if len(names) == 1 else "collision"
		collapsed.append(best)
	peInfo.patLibraryMatchesCollapsed = collapsed
	return collapsed

def markPatLibraryRanges(peInfo):
	ranges = []
	matches = getattr(peInfo, "patLibraryMatchesCollapsed", []) or collapsePatLibraryMatches(peInfo)
	for m in matches:
		if m.get("confidence") == "collision":
			continue
		if m.get("emuVa") is None:
			continue
		start = int(m["emuVa"])
		end = start + int(m["size"])
		ranges.append((start, end, m["name"], m["library"]))
	peInfo.patLibraryRanges = ranges
	return ranges

def scanPeInfo(peInfo, signatures):
	matchPatSignaturesOnPeInfo(peInfo, signatures)
	collapsePatLibraryMatches(peInfo)
	markPatLibraryRanges(peInfo)
	return getattr(peInfo, "patLibraryMatchesCollapsed", [])

def runPatScan(peInfo, patRoot):
	signatures = loadPatDb(patRoot)
	return scanPeInfo(peInfo, signatures)

def dumpPatLibraryMatches(peInfo, limit=None):
	limit=None
	print ("hardcoded limit")
	matches = getattr(peInfo, "patLibraryMatches", []) or []
	print("\n[PAT LIBRARY MATCHES] {}".format(getattr(peInfo, "peName", "<?>")))
	print("count:", len(matches))
	shown = 0
	t=0
	for m in matches:
		emu = hex(int(m["emuVa"])) if m.get("emuVa") is not None else "None"
		va = hex(int(m["va"])) if m.get("va") is not None else "None"
		print (t)
		print("{}\trva=0x{:X}\tva={}\tsize=0x{:X}\t{}!{}\tcrc={}".format(emu, int(m["rva"]), va, int(m["size"]), m["library"], m["name"], m["crcStatus"]))
		shown += 1
		t=t+1
		if limit and shown >= int(limit):
			break
	return shown

def dumpCollapsedPatLibraryMatches(peInfo, limit=None):
	rows = getattr(peInfo, "patLibraryMatchesCollapsed", None)
	if rows is None:
		rows = collapsePatLibraryMatches(peInfo)
	print("\n[PAT LIBRARY MATCHES COLLAPSED] {}".format(getattr(peInfo, "peName", "<?>")))
	print("count:", len(rows))
	shown = 0
	for m in rows:
		emu = hex(int(m["emuVa"])) if m.get("emuVa") is not None else "None"
		aliases = ", ".join(m["aliases"][:4])
		if len(m["aliases"]) > 4:
			aliases += ", ... +{}".format(len(m["aliases"]) - 4)
		print("{}\trva=0x{:X}\tsize=0x{:X}\tconf={}\taliases={}\t{}".format(emu, int(m["rva"]), int(m["size"]), m["confidence"], m["aliasCount"], aliases))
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
