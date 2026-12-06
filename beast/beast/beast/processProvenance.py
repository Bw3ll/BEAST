import hashlib
import json
import ntpath
import re
from bisect import bisect_right, insort
from datetime import datetime
from pathlib import Path
from weakref import WeakSet
from . import classificationEvents
from .reportPaths import ReportPaths

from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_RIP

from . import state
from .DLLs.emu_helpers import sim_values, binaryArtifacts, sectionHelpers


provenanceEvents = []
nextMappingId = 1
reportCaptureId = None
trackedEngines = WeakSet()
trackedMaps = WeakSet()
reportLogRoot = Path(__file__).resolve().parent / 'logs'



def resetProvenance():
	global nextMappingId, reportCaptureId
	for maps in tuple(trackedMaps):
		for entry in maps.all():
			entry.pop('provenanceId', None)
		maps.provenanceBases = []
	for uc in tuple(trackedEngines):
		for obj in getattr(uc, 'beastSectionBackings', {}).values():
			obj.pop('provenanceWrites', None)
		uc.beastProvenancePages = {}
		uc.beastProvenanceSeen = set()
		uc.beastProvenanceTargets = {}
		uc.beastProvenanceWriter = None
		uc.beastProvenanceWriteSource = None
	trackedEngines.clear()
	trackedMaps.clear()
	for obj in sectionHelpers.Handle.sectionObjects.values():
		obj.pop('provenanceWrites', None)
	provenanceEvents.clear()
	nextMappingId = 1
	reportCaptureId = None


def callerIdentity():
	return {'callerPid': sim_values.emuSimVals.currentProcess, 'callerTid': sim_values.emuSimVals.currentThread}


def recordEvent(uc, eventType, source, address=0, size=0, entry=None, actor=None, **details):
	if not provenanceEnabled(uc):
		return None
	process = getattr(uc, 'beastProcess', None)
	if process is None:
		return None
	trackedEngines.add(uc)
	actor = callerIdentity() if actor is None else actor
	event = {'eventId': len(provenanceEvents) + 1, 'event': eventType, 'source': source,
		**actor, 'targetPid': process.processInfo.getProcessID(), 'address': address, 'size': size}
	if entry is not None:
		event.update(mappingId=entry['provenanceId'], mappingBase=entry['base'], mappingSize=entry['size'], mappingName=entry['name'])
		if 'sectionId' in entry:
			event.update(sectionId=entry['sectionId'], sectionOffset=entry['sectionOffset'] + address - entry['base'])
	event.update(details)
	for name in ('protection', 'oldProtection'):
		if event.get(name) is not None:
			event[name + 'Name'] = sectionHelpers.describeSectionProtection(event[name])
	provenanceEvents.append(event)
	owner = state.processes.get(actor['callerPid'], process)
	event['targetProcessName'] = process.processInfo.getName()
	event['callerProcessName'] = owner.processInfo.getName() if owner.processInfo.getProcessID() == actor['callerPid'] else None
	return event


def trackedEntries(uc, address, size):
	if not provenanceEnabled(uc):
		return
	process = getattr(uc, 'beastProcess', None)
	if process is None or size <= 0:
		return
	maps = process.maps
	bases = getattr(maps, 'provenanceBases', ())
	index = max(0, bisect_right(bases, address) - 1)
	while index < len(bases) and bases[index] < address + size:
		entry = maps.getByBase(bases[index])
		if entry is not None and entry['end'] > address:
			yield entry, max(address, entry['base']), min(address + size, entry['end'])
		index += 1


def markWrite(uc, entry, begin, end, event):
	for page in range(begin & ~0xFFF, (end + 0xFFF) & ~0xFFF, 0x1000):
		start, stop = max(begin, page), min(end, page + 0x1000)
		writes = []
		for mappingId, oldBegin, oldEnd, eventId in uc.beastProvenancePages.get(page, ()):
			if mappingId != entry['provenanceId'] or oldEnd <= start or oldBegin >= stop:
				writes.append((mappingId, oldBegin, oldEnd, eventId))
			else:
				if oldBegin < start:
					writes.append((mappingId, oldBegin, start, eventId))
				if oldEnd > stop:
					writes.append((mappingId, stop, oldEnd, eventId))
		writes.append((entry['provenanceId'], start, stop, event['eventId']))
		uc.beastProvenancePages[page] = writes



def trackMapping(uc, entry, source, address, size, eventType, **details):
	global nextMappingId
	if not provenanceEnabled(uc):
		return None
	process = getattr(uc, 'beastProcess', None)
	if process is None:
		return None
	maps = process.maps
	uc.beastProvenanceWriter = observeHostWrite
	trackedMaps.add(maps)
	if not hasattr(maps, 'provenanceBases'):
		maps.provenanceBases = []
	if not hasattr(uc, 'beastProvenancePages'):
		uc.beastProvenancePages = {}
	if not hasattr(uc, 'beastProvenanceSeen'):
		uc.beastProvenanceSeen = set()
	if 'provenanceId' not in entry:
		entry['provenanceId'] = nextMappingId
		nextMappingId += 1
		insort(maps.provenanceBases, entry['base'])
		if 'sectionId' in entry:
			obj = uc.beastSectionBackings[entry['sectionId']]
			for offset, end, event in obj.get('provenanceWrites', ()):
				begin = max(offset, entry['sectionOffset'])
				limit = min(end, entry['sectionOffset'] + entry['size'])
				if begin < limit:
					markWrite(uc, entry, entry['base'] + begin - entry['sectionOffset'], entry['base'] + limit - entry['sectionOffset'], event)
	return recordEvent(uc, eventType, source, address, size, entry, **details)

def recordRange(uc, eventType, source, address, size, **details):
	if not provenanceEnabled(uc):
		return
	observeExistingMappings(uc, address, size, source)
	for entry, begin, end in trackedEntries(uc, address, size):
		recordEvent(uc, eventType, source, begin, end - begin, entry, **details)

def observeExistingMappings(uc, address, size, source):
	if not provenanceEnabled(uc):
		return
	process = getattr(uc, 'beastProcess', None)
	if process is None:
		return
	for entry in process.maps.all():
		if 'provenanceId' not in entry and address < entry['end'] and entry['base'] < address + size:
			trackMapping(uc, entry, source, entry['base'], entry['size'], 'existingMappingObserved')


def recordMemoryWrite(uc, address, size, source, actor=None, callAddress=None, phase='completed'):
	if not provenanceEnabled(uc):
		return
	process = getattr(uc, 'beastProcess', None)
	if process is None or size <= 0:
		return
	if source != 'guestInstruction':
		observeExistingMappings(uc, address, size, source)
	for entry, begin, end in trackedEntries(uc, address, size):
		position = begin
		while position < end:
			limit = min(end, (position & ~0xFFF) + 0x1000)
			shared = 'sectionId' in entry and (not entry.get('imageSection') or position & ~0xFFF in entry['imageSharedPages'])
			event = recordEvent(uc, 'memoryWrite', source, position, limit - position, entry, actor,
				callAddress=callAddress, phase=phase, shared=shared)
			if shared:
				obj = uc.beastSectionBackings[entry['sectionId']]
				offset = entry['sectionOffset'] + position - entry['base']
				obj.setdefault('provenanceWrites', []).append((offset, offset + limit - position, event))
				for (engine, base), view in obj['views'].items():
					if 'provenanceId' not in view:
						continue
					start = max(offset, view['sectionOffset'])
					stop = min(offset + limit - position, view['sectionOffset'] + view['size'])
					if start < stop:
						markWrite(engine, view, base + start - view['sectionOffset'], base + stop - view['sectionOffset'], event)
			else:
				markWrite(uc, entry, position, limit, event)
			position = limit


def observeGuestWrite(uc, address, size):
	if not provenanceEnabled(uc):
		return
	process = getattr(uc, 'beastProcess', None)
	if process is None or not getattr(process.maps, 'provenanceBases', None):
		return
	if next(trackedEntries(uc, address, size), None) is None:
		return
	if process.maps.getVirtualAccessSize(uc, process.em, address, size, 2) != size:
		return
	register = UC_X86_REG_EIP if process.em.arch == 32 else UC_X86_REG_RIP
	recordMemoryWrite(uc, address, size, 'guestInstruction', callAddress=uc.reg_read(register), phase='writeHook')


def prepareMemoryWrite(uc, address, size, source, callAddress):
	if not provenanceEnabled(uc):
		return
	observeExistingMappings(uc, address, size, source)
	uc.beastProvenanceWriteSource = (source, callAddress)


def observeHostWrite(uc, address, size, source):
	if not provenanceEnabled(uc):
		return
	if next(trackedEntries(uc, address, size), None) is None:
		return
	recordMemoryWrite(uc, address, size, source[0] if source else 'emulatedMemoryWrite', callAddress=source[1] if source else None)


def observeInstruction(uc, address, size):
	if not provenanceEnabled(uc):
		return
	pages = getattr(uc, 'beastProvenancePages', None)
	targets = getattr(uc, 'beastProvenanceTargets', None)
	if not pages and not targets:
		return
	threadId = sim_values.emuSimVals.currentThread
	transfers = targets.pop((threadId, address), []) if targets else []
	writes = pages.get(address & ~0xFFF, ()) if pages else ()
	if (address & ~0xFFF) != ((address + size - 1) & ~0xFFF):
		writes = tuple(writes) + tuple((pages or {}).get((address + size - 1) & ~0xFFF, ()))
	if not writes and not transfers:
		return
	process = uc.beastProcess
	if transfers:
		entry = process.maps.containsAddr(address)
		recordEvent(uc, 'executionReached', 'instructionHook', address, size,
			entry if entry is not None and 'provenanceId' in entry else None,
			targetTid=threadId, transferEventIds=transfers,
			instructionBytes=bytes(uc.mem_read(address, size)).hex(), instructionRetirementConfirmed=False)
	grouped = {}
	for mappingId, begin, end, eventId in writes:
		if begin < address + size and address < end:
			grouped.setdefault(mappingId, set()).add(eventId)
	for mappingId, eventIds in grouped.items():
		entry = process.maps.containsAddr(address)
		if entry is None or entry.get('provenanceId') != mappingId:
			continue
		unseen = sorted(eventId for eventId in eventIds if (mappingId, threadId, eventId) not in uc.beastProvenanceSeen)
		if not unseen:
			continue
		data = bytes(uc.mem_read(address, size))
		recordEvent(uc, 'executionReached', 'instructionHook', address, size, entry,
			targetTid=threadId, writeEventIds=unseen, instructionBytes=data.hex(),
			protection=process.maps.perms.getProtect(address), instructionRetirementConfirmed=False)
		uc.beastProvenanceSeen.update((mappingId, threadId, eventId) for eventId in unseen)


def captureBeforeRelease(uc, address, size, source):
	if not binaryArtifacts.captureMemory or not provenanceEnabled(uc):
		return []
	pages = getattr(uc, 'beastProvenancePages', {})
	captures = []
	for entry, begin, end in trackedEntries(uc, address, size):
		for page in sorted(page for page in pages if begin <= page < end):
			writes = [item for item in pages[page] if item[0] == entry['provenanceId']]
			if not writes or uc.beastProcess.maps.getVirtualAccessSize(uc, uc.beastProcess.em, page, 0x1000) != 0x1000:
				continue
			data = bytes(uc.mem_read(page, 0x1000))
			captureId = binaryArtifacts.recordBinaryArtifact(data, 'process_' + str(uc.beastProcess.processInfo.getProcessID()) + '_mapping_' + str(entry['provenanceId']) + '_' + format(page, 'x') + '.bin',
				artifactType='memoryBeforeRelease', processId=uc.beastProcess.processInfo.getProcessID(), mappingId=entry['provenanceId'], baseAddress=page, api=source, sha256=hashlib.sha256(data).hexdigest())
			event = recordEvent(uc, 'memoryCapture', source, page, len(data), entry,
				captureId=captureId, sha256=hashlib.sha256(data).hexdigest(), writeEventIds=sorted({item[3] for item in writes}))
			captures.append(event['eventId'])
	return captures


def releaseRange(uc, address, size, source, eventType, captureEventIds):
	process = getattr(uc, 'beastProcess', None)
	if process is not None and eventType in ('memoryRelease', 'viewUnmap'):
		entry = process.maps.getByBase(address)
		if entry is not None:
			kind = entry.get('kind') or ('image' if eventType == 'viewUnmap' else 'private')
			process.maps.recentReleases.append((address, size, entry['name'], kind, source))
	if not provenanceEnabled(uc):
		return
	for entry, begin, end in trackedEntries(uc, address, size):
		recordEvent(uc, eventType, source, begin, end - begin, entry, captureEventIds=captureEventIds)
		for page in tuple(getattr(uc, 'beastProvenancePages', {})):
			if begin <= page < end:
				uc.beastProvenancePages.pop(page)
		if eventType in ('memoryRelease', 'viewUnmap'):
			uc.beastProcess.maps.provenanceBases.remove(entry['base'])
			uc.beastProvenanceSeen = {key for key in uc.beastProvenanceSeen if key[0] != entry['provenanceId']}


def recordThread(thread, eventType, source, address, actor=None, arm=False, **details):
	if not provenanceEnabled(thread.process.uc):
		return None
	entry = thread.process.maps.containsAddr(address)
	if entry is not None:
		details.update(mappingName=entry['name'], mappingBase=entry['base'], mappingOffset=address - entry['base'])
	if entry is None or 'provenanceId' not in entry:
		entry = None
	event = recordEvent(thread.process.uc, eventType, source, address, entry=entry, actor=actor,
		targetTid=thread.threadId, threadState=thread.state, **details)
	if arm and event is not None:
		uc = thread.process.uc
		if not hasattr(uc, 'beastProvenanceTargets'):
			uc.beastProvenanceTargets = {}
		uc.beastProvenanceTargets.setdefault((thread.threadId, address), []).append(event['eventId'])
	return event


def finishThread(thread):
	uc = thread.process.uc
	recordThread(thread, 'threadCompleted', 'completeProcessThread', thread.startAddress, exitCode=thread.exitCode)
	if hasattr(uc, 'beastProvenanceTargets'):
		uc.beastProvenanceTargets = {key: value for key, value in uc.beastProvenanceTargets.items() if key[0] != thread.threadId}
	if hasattr(thread, 'provenanceApcQueues'):
		thread.provenanceApcQueues = {False: [], True: []}

def provenanceEnabled(uc=None):
	if uc is not None:
		process = getattr(uc, 'beastProcess', None)
		return process is not None and process.em.enableProcessProvenance
	from .helper.emu import EMU
	return EMU().enableProcessProvenance

def exportReport():
	if not provenanceEnabled():
		return {'schemaVersion': 1, 'events': []}
	return {'schemaVersion': 1, 'events': list(provenanceEvents)}


def captureProcessMemory(process, source):
	if not binaryArtifacts.captureMemory or not provenanceEnabled(process.uc):
		return
	if process.uc is None:
		return
	for base in tuple(getattr(process.maps, 'provenanceBases', ())):
		entry = process.maps.getByBase(base)
		if entry is not None:
			captureBeforeRelease(process.uc, base, entry['size'], source)

def reportFolderName(uc):
    process = getattr(uc, 'beastProcess', None)
    peDict = (getattr(process, 'peDict', None) or {}) if process is not None else {}
    main = peDict.get('main')
    name = getattr(main, 'peName', '') or getattr(main, 'path', '')
    if not name and process is not None:
        name = process.processInfo.getName()
    return ReportPaths.safeAppName(name or 'primary')


def availableReportPath(path):
	if not path.exists():
		return path
	for number in range(2, 10000):
		candidate = path.with_name(path.stem + '_' + str(number) + path.suffix)
		if not candidate.exists():
			return candidate
	raise FileExistsError('cannot allocate an execution provenance report name')



def writeReports(uc, data):
    if not provenanceEnabled(uc):
        return None
    paths = ReportPaths(reportFolderName(uc))
    defaultDirectory = paths.defaultDirectory()
    namedDirectory = paths.jsonDirectory('executionProvenance')
    defaultDirectory.mkdir(parents=True, exist_ok=True)
    namedDirectory.mkdir(parents=True, exist_ok=True)
    defaultPath = defaultDirectory / 'executionProvenance.json'
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    namedPath = availableReportPath(namedDirectory / ('executionProvenance_' + timestamp + '.json'))
    defaultPath.write_bytes(data)
    namedPath.write_bytes(data)
    classificationEvents.writeReports(data, defaultPath, namedPath)
    return defaultPath, namedPath


def captureReport(uc=None):
	global reportCaptureId
	if not provenanceEnabled(uc):
		return None
	if binaryArtifacts.captureMemory and uc is not None:
		for process in state.processes.values():
			captureProcessMemory(process, 'EndOfEmulation')
	data = (json.dumps(exportReport(), indent=2) + '\n').encode('utf-8')
	if reportCaptureId is not None and reportCaptureId in binaryArtifacts.Handle.binaryArtifacts:
		binaryArtifacts.Handle.binaryArtifacts[reportCaptureId]['data'] = data
	else:
		reportCaptureId = binaryArtifacts.recordBinaryArtifact(data, 'executionProvenance.json', artifactType='executionProvenance')
	if uc is not None:
		writeReports(uc, data)
	return reportCaptureId
