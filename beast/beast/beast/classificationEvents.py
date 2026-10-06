import argparse
import hashlib
import json
from pathlib import Path
from .reportPaths import ReportPaths


processInjectionRule = 'processInjection.crossProcessWrittenBytesReached'


def updateOrigins(pages, address, size, eventId):
	for page in range(address >> 12, ((address + size - 1) >> 12) + 1):
		begin, end = max(address, page << 12), min(address + size, (page + 1) << 12)
		spans = []
		for oldBegin, oldEnd, oldId in pages.get(page, ()):
			if oldEnd <= begin or oldBegin >= end:
				spans.append((oldBegin, oldEnd, oldId))
			else:
				if oldBegin < begin:
					spans.append((oldBegin, begin, oldId))
				if oldEnd > end:
					spans.append((end, oldEnd, oldId))
		spans.append((begin, end, eventId))
		pages[page] = spans


def overlappingOrigins(pages, address, size):
	for page in range(address >> 12, ((address + size - 1) >> 12) + 1):
		for begin, end, eventId in pages.get(page, ()):
			if begin < address + size and address < end:
				yield max(begin, address), min(end, address + size), eventId


def indexEvents(report):
	if not isinstance(report, dict) or report.get('schemaVersion') != 1 or not isinstance(report.get('events'), list):
		raise ValueError('classificationEvents requires execution provenance schemaVersion 1')
	byId = {}
	previousId = 0
	for event in report['events']:
		for name in ('eventId', 'callerPid', 'callerTid', 'targetPid', 'address', 'size'):
			if type(event.get(name)) is not int or event[name] < 0:
				raise ValueError('invalid provenance field: ' + name)
		if event['eventId'] <= previousId or not isinstance(event.get('event'), str):
			raise ValueError('provenance event IDs must be unique, positive and ordered')
		for name in ('writeEventIds', 'transferEventIds', 'captureEventIds'):
			for reference in event.get(name, ()):
				if reference not in byId:
					raise ValueError('provenance references missing or future evidence')
		previousId = event['eventId']
		byId[previousId] = event
	return byId


def matchingWriteRanges(write, reached, origins, byId):
	if write.get('event') != 'memoryWrite' or write['callerPid'] <= 0 or write['callerPid'] == reached['targetPid']:
		return []
	if write.get('source') in ('WriteProcessMemory', 'NtWriteVirtualMemory'):
		if write.get('phase') != 'completed':
			return []
	elif write.get('source') == 'guestInstruction':
		if write.get('phase') != 'writeHook' or write['callerPid'] != write['targetPid']:
			return []
	else:
		return []
	if write.get('shared'):
		if write.get('sectionId') is None or write.get('sectionId') != reached.get('sectionId'):
			return []
		address, other = reached['sectionOffset'], write['sectionOffset']
		pages = origins.get(('section', write['sectionId']), {})
	else:
		if (write['targetPid'], write['mappingId']) != (reached['targetPid'], reached['mappingId']):
			return []
		address, other = reached['address'], write['address']
		pages = origins.get(('mapping', write['mappingId']), {})
	begin, end = max(address, other), min(address + reached['size'], other + write['size'])
	if begin >= end:
		return []
	ranges = []
	for start, stop, eventId in overlappingOrigins(pages, begin, end - begin):
		if eventId != write['eventId']:
			continue
		virtualAddress = reached['address'] + start - address
		if write.get('shared'):
			localPages = origins.get(('mapping', reached['mappingId']), {})
			blocked = False
			for page in range(virtualAddress >> 12, ((virtualAddress + stop - start - 1) >> 12) + 1):
				for localBegin, localEnd, localId in localPages.get(page, ()):
					if localId < 0 or not byId[localId].get('shared'):
						blocked = True
				if blocked:
					break
			if blocked:
				continue
		ranges.append({'address': virtualAddress, 'size': stop - start})
	return ranges


def classifyProcessInjection(report, byId):
	mappings, origins, protections, groups, byThread = {}, {}, {}, {}, {}
	retired, completed = set(), set()
	previousEntry = None
	for event in report['events']:
		eventType, eventId = event['event'], event['eventId']
		mappingId = event.get('mappingId')
		threadKey = (event['targetPid'], event.get('targetTid'))
		if eventType in ('memoryAllocate', 'memoryCommit', 'viewMap', 'existingMappingObserved'):
			if type(mappingId) is not int or mappingId <= 0 or mappingId in retired:
				raise ValueError('invalid or reused provenance mapping identity')
			mappings.setdefault(mappingId, event)
		if mappingId in mappings:
			mapping = mappings[mappingId]
			if any(event.get(name) != mapping.get(name) for name in ('targetPid', 'mappingBase', 'mappingSize', 'sectionId')):
				raise ValueError('conflicting provenance mapping identity')
			if event.get('sectionId') is not None and event.get('sectionOffset') != mapping['sectionOffset'] + event['address'] - mapping['address']:
				raise ValueError('conflicting provenance section offset')
		if eventType in ('memoryRelease', 'viewUnmap'):
			retired.add(mappingId)
			origins.pop(('mapping', mappingId), None)
			protections.pop(mappingId, None)
		if eventType == 'memoryDecommit':
			updateOrigins(origins.setdefault(('mapping', mappingId), {}), event['address'], event['size'], -eventId)
		if eventType == 'memoryProtect' and mappingId in mappings and mappingId not in retired:
			updateOrigins(protections.setdefault(mappingId, {}), event['address'], event['size'], eventId)
		if eventType == 'memoryWrite' and mappingId in mappings and mappingId not in retired:
			if event['size'] > 0:
				updateOrigins(origins.setdefault(('mapping', mappingId), {}), event['address'], event['size'], eventId)
				if event.get('shared') and event.get('sectionId') is not None:
					updateOrigins(origins.setdefault(('section', event['sectionId']), {}), event['sectionOffset'], event['size'], eventId)
		if eventType == 'threadCompleted':
			completed.add(threadKey)
			for group in byThread.get(threadKey, ()):
				group['evidence']['completionEventIds'].add(eventId)
		if eventType != 'executionReached':
			previousEntry = None
			continue
		if event.get('source') != 'instructionHook' or event['size'] <= 0:
			continue
		if (event['callerPid'], event['callerTid']) != threadKey or event['targetPid'] <= 0 or not event.get('targetTid'):
			raise ValueError('execution identity differs from the active process/thread')
		transfers = set()
		entryEventIds = {eventId}
		for reference in event.get('transferEventIds', ()):
			transfer = byId[reference]
			if transfer['event'] not in ('threadQueued', 'contextChanged', 'contextRestored', 'apcDispatched'):
				raise ValueError('execution references an unsupported transfer event')
			if any(transfer.get(name) != event.get(name) for name in ('targetPid', 'targetTid', 'address')):
				raise ValueError('execution and transfer identities differ')
			transfers.add(reference)
		if previousEntry is not None and previousEntry[0] == (threadKey, event['address'], event['size']):
			transfers.update(previousEntry[1])
			entryEventIds.update(previousEntry[2])
		previousEntry = ((threadKey, event['address'], event['size']), transfers, entryEventIds)
		if mappingId not in mappings or mappingId in retired or threadKey in completed:
			continue
		mapping = mappings[mappingId]
		if not mapping['mappingBase'] <= event['address'] < mapping['mappingBase'] + mapping['mappingSize']:
			raise ValueError('instruction entry is outside its mapping')
		for reference in dict.fromkeys(event.get('writeEventIds', ())):
			write = byId[reference]
			ranges = matchingWriteRanges(write, event, origins, byId)
			if not ranges:
				continue
			mechanism = 'sharedSection' if write.get('shared') else 'remoteWrite'
			key = (write['callerPid'], event['targetPid'], event['targetTid'], mappingId, mechanism)
			if key not in groups:
				group = {'classificationEventId': len(groups) + 1, 'classification': 'processInjection', 'name': 'Process Injection',
					'ruleId': processInjectionRule, 'ruleVersion': 1,
					'mitreAttack': {'techniqueId': 'T1055', 'technique': 'Process Injection', 'subTechniqueId': None},
					'observation': 'instructionEntryObserved', 'instructionRetirementConfirmed': False, 'maliciousness': 'notAssessed',
					'writerPid': write['callerPid'], 'writerProcessName': write.get('callerProcessName'),
					'targetPid': event['targetPid'], 'targetProcessName': event.get('targetProcessName'), 'targetTid': event['targetTid'],
					'mechanism': mechanism, 'mappingId': mappingId, 'mappingBase': mapping['mappingBase'],
					'mappingSize': mapping['mappingSize'], 'mappingName': mapping.get('mappingName'),
					'reason': 'Instruction entry in the target overlaps bytes written by a different process within the recorded mapping or shared-section lifetime.',
					'writeExecutionLinks': [], 'evidence': {name: set() for name in ('mappingEventIds', 'writeEventIds', 'protectionEventIds', 'transferEventIds', 'executionEventIds', 'completionEventIds')}}
				if event.get('sectionId') is not None:
					group['sectionId'] = event['sectionId']
				groups[key] = group
				byThread.setdefault(threadKey, []).append(group)
			group = groups[key]
			group['writeExecutionLinks'].append({'writeEventId': reference, 'executionEventId': eventId, 'overlappingRanges': ranges})
			evidence = group['evidence']
			evidence['writeEventIds'].add(reference)
			evidence['mappingEventIds'].update((mappings[write['mappingId']]['eventId'], mapping['eventId']))
			evidence['executionEventIds'].update(entryEventIds)
			evidence['transferEventIds'].update(transfers)
			for begin, end, protectionId in overlappingOrigins(protections.get(mappingId, {}), event['address'], event['size']):
				evidence['protectionEventIds'].add(protectionId)
	for group in groups.values():
		group['evidence'] = {name: sorted(references) for name, references in group['evidence'].items()}
	return list(groups.values())


def describeRanges(ranges, location='at'):
	merged = []
	for begin, end in sorted(ranges):
		if end <= begin:
			continue
		if merged and begin <= merged[-1][1]:
			merged[-1][1] = max(merged[-1][1], end)
		else:
			merged.append([begin, end])
	count = sum(end - begin for begin, end in merged)
	addresses = [hex(begin) if end == begin + 1 else hex(begin) + '-' + hex(end - 1) for begin, end in merged[:3]]
	if len(merged) > 3:
		addresses.append('+' + str(len(merged) - 3) + ' more ranges')
	return str(count) + (' byte ' if count == 1 else ' bytes ') + location + ' ' + ', '.join(addresses)


def describeEventIds(references):
	merged = []
	for reference in sorted(set(references)):
		if merged and reference == merged[-1][1] + 1:
			merged[-1][1] = reference
		else:
			merged.append([reference, reference])
	text = [str(begin) if begin == end else str(begin) + '-' + str(end) for begin, end in merged[:3]]
	if len(merged) > 3:
		text.append('+' + str(len(merged) - 3) + ' more ID ranges')
	return ', '.join(text)


def explainProcessInjection(group, byId):
	evidence = group['evidence']
	writes = [byId[reference] for reference in evidence['writeEventIds']]
	links = group['writeExecutionLinks']
	ranges = [(item['address'], item['address'] + item['size']) for link in links for item in link['overlappingRanges']]
	sources = ', '.join(dict.fromkeys('guest stores' if item['source'] == 'guestInstruction' else item['source'] for item in writes))
	writer, target, thread = str(group['writerPid']), str(group['targetPid']), str(group['targetTid'])
	if group['mechanism'] == 'sharedSection':
		section = str(group['sectionId'])
		written = describeRanges([(item['sectionOffset'], item['sectionOffset'] + item['size']) for item in writes], 'at offsets')
		writeText = 'PID ' + writer + ' changed section ' + section + ' using ' + sources + ': ' + written + '.'
		entryText = 'Thread ' + thread + ' in PID ' + target + ' reached ' + describeRanges(ranges) + '; these bytes share section ' + section + ' and offsets with the writes.'
		reason = 'Thread ' + thread + ' in PID ' + target + ' reached bytes written by PID ' + writer + ' through shared section ' + section + '.'
	else:
		written = describeRanges([(item['address'], item['address'] + item['size']) for item in writes])
		writeText = sources + ' from PID ' + writer + ' into PID ' + target + ' covered ' + written + '.'
		entryText = 'Thread ' + thread + ' reached ' + describeRanges(ranges) + ' within those writes; the write and entry share mapping lifetime ' + str(group['mappingId']) + '.'
		reason = 'Thread ' + thread + ' in PID ' + target + ' reached bytes written by PID ' + writer + ' using ' + sources + ' in mapping ' + str(group['mappingId']) + '.'
	reasons = [{'kind': 'match', 'text': writeText, 'eventIds': evidence['writeEventIds']},
		{'kind': 'match', 'text': entryText, 'eventIds': sorted(set(evidence['mappingEventIds']) | {link['executionEventId'] for link in links})}]
	protectionIds = evidence['protectionEventIds']
	protectionTexts = []
	for reference in protectionIds:
		item = byId[reference]
		old = item.get('oldProtectionName') or (hex(item['oldProtection']) if type(item.get('oldProtection')) is int else 'unrecorded')
		new = item.get('protectionName') or (hex(item['protection']) if type(item.get('protection')) is int else 'unrecorded')
		protectionTexts.append(item.get('source', 'memoryProtect') + ': ' + old + ' -> ' + new)
	if protectionTexts:
		changes = list(dict.fromkeys(protectionTexts))
		protectionText = '; '.join(changes[:3]) + ('; +' + str(len(changes) - 3) + ' more changes' if len(changes) > 3 else '')
		reasons.append({'kind': 'support', 'text': protectionText + '.', 'eventIds': protectionIds})
	else:
		for reference in evidence['mappingEventIds']:
			item = byId[reference]
			if item.get('mappingId') == group['mappingId'] and item.get('protectionName'):
				reasons.append({'kind': 'support', 'text': 'Recorded initial target mapping protection: ' + item['protectionName'] + '.', 'eventIds': [reference]})
				break
	completionIds = evidence['completionEventIds']
	if completionIds:
		codes = list(dict.fromkeys(hex(byId[reference]['exitCode']) for reference in completionIds if type(byId[reference].get('exitCode')) is int))
		completionText = 'Thread ' + thread + ' later completed'
		if codes:
			completionText += '; recorded exit ' + ('code ' if len(codes) == 1 else 'codes ') + ', '.join(codes[:3])
			if len(codes) > 3:
				completionText += '; +' + str(len(codes) - 3) + ' more codes'
		reasons.append({'kind': 'support', 'text': completionText + '.', 'eventIds': completionIds})
	return {'reason': reason, 'reasons': reasons}


def buildReport(data, provenanceFile='executionProvenance.json'):
	provenance = json.loads(data)
	byId = indexEvents(provenance)
	classifications = classifyProcessInjection(provenance, byId)
	for group in classifications:
		group.update(explainProcessInjection(group, byId))
	references = {reference for group in classifications for values in group['evidence'].values() for reference in values}
	pending = list(references)
	while pending:
		event = byId[pending.pop()]
		for name in ('writeEventIds', 'transferEventIds', 'captureEventIds', 'queueEventId'):
			values = (event[name],) if name == 'queueEventId' and event.get(name) is not None else event.get(name, ())
			for reference in values or ():
				if reference not in byId:
					raise ValueError('classification references missing evidence')
				if reference not in references:
					references.add(reference)
					pending.append(reference)
	return {'schemaVersion': 1, 'provenance': {'file': provenanceFile, 'sha256': hashlib.sha256(data).hexdigest(), 'eventCount': len(byId)},
		'evaluatedRules': [processInjectionRule], 'classificationCount': len(classifications), 'classificationEvents': classifications,
		'interpretation': 'Behavioral evidence, not a maliciousness verdict. Instruction entry is observed before retirement; later thread completion is separate evidence.',
		'coverage': 'Explicit memory-copy API writes and observed guest stores through shared sections, linked to target instruction entry. No match does not establish absence of process injection.',
		'evidenceEvents': [byId[reference] for reference in sorted(references)]}


def formatFields(value, indent=''):
	lines = []
	for name, item in value.items():
		if isinstance(item, dict):
			lines.append(indent + name + ':')
			lines.extend(formatFields(item, indent + '  '))
		elif isinstance(item, list) and item and isinstance(item[0], dict):
			lines.append(indent + name + ':')
			for index, child in enumerate(item, 1):
				lines.append(indent + '  [' + str(index) + ']')
				lines.extend(formatFields(child, indent + '    '))
		else:
			if isinstance(item, list):
				text = ', '.join(str(part) for part in item) if item else 'none'
			elif type(item) is int and any(part in name.lower() for part in ('address', 'base', 'offset', 'protection', 'exitcode', 'flags')):
				text = hex(item)
			elif item is None:
				text = 'none'
			elif isinstance(item, bool):
				text = 'true' if item else 'false'
			else:
				text = str(item)
			lines.append(indent + name + ': ' + text.replace('\r', '\\r').replace('\n', '\\n').replace('\x1b', '\\x1b'))
	return lines


def formatReport(report):
	lines = ['BEAST classificationEvents', 'Classifications: ' + str(report['classificationCount']), '']
	if not report['classificationEvents']:
		lines.extend(['No classifications recorded.', ''])
	for event in report['classificationEvents']:
		route = {'remoteWrite': 'remote memory write', 'sharedSection': 'shared section'}.get(event.get('mechanism'), event.get('mechanism', ''))
		lines.append('[' + str(event['classificationEventId']) + '] ' + event['name'] + ' (' + route + ') | PID ' + str(event['writerPid']) + ' -> PID ' + str(event['targetPid']) + ' | thread ' + str(event['targetTid']))
		for item in event.get('reasons', [{'kind': 'match', 'text': event.get('reason', ''), 'eventIds': []}]):
			prefix = 'Supporting: ' if item['kind'] == 'support' else ''
			references = ' [events ' + describeEventIds(item['eventIds']) + ']' if item['eventIds'] else ''
			lines.append('  - ' + prefix + item['text'] + references)
		lines.append('')
	lines.extend(['Reached means observed instruction entry. Thread completion is separate supporting evidence.', 'Detailed records', ''])
	lines.extend(formatFields({name: value for name, value in report.items() if name not in ('classificationEvents', 'evidenceEvents')}))
	lines.append('')
	for event in report['classificationEvents']:
		lines.append('[' + str(event['classificationEventId']) + '] ' + event['name'])
		lines.extend(formatFields(event, '  '))
		lines.append('')
	if report['evidenceEvents']:
		lines.append('Supporting provenance events')
		for event in report['evidenceEvents']:
			lines.append('')
			lines.extend(formatFields(event, '  '))
	return '\n'.join(line.replace('\r', '\\r').replace('\n', '\\n').replace('\x1b', '\\x1b') for line in lines) + '\n'

def availablePair(directory, stem, textDirectory=None):
    directory = Path(directory)
    textDirectory = directory if textDirectory is None else Path(textDirectory)
    directory.mkdir(parents=True, exist_ok=True)
    textDirectory.mkdir(parents=True, exist_ok=True)
    for number in range(1, 10000):
        candidate = stem if number == 1 else stem + '_' + str(number)
        jsonPath, textPath = directory / (candidate + '.json'), textDirectory / (candidate + '.txt')
        if not jsonPath.exists() and not textPath.exists():
            return jsonPath, textPath
    raise FileExistsError('cannot allocate classificationEvents report names')

def writeReports(data, defaultProvenancePath, namedProvenancePath):
    defaultProvenancePath, namedProvenancePath = Path(defaultProvenancePath), Path(namedProvenancePath)
    logRoot = defaultProvenancePath.parent.parent
    provenanceFile = namedProvenancePath.relative_to(logRoot).as_posix()
    appName = namedProvenancePath.relative_to(logRoot).parts[0]
    paths = ReportPaths(appName, root=logRoot)
    report = buildReport(data, provenanceFile)
    jsonData = (json.dumps(report, indent=2) + '\n').encode('utf-8')
    textData = formatReport(report).encode('utf-8')
    stem = namedProvenancePath.stem.replace('executionProvenance', 'classificationEvents', 1)
    if stem == namedProvenancePath.stem:
        stem = 'classificationEvents_' + namedProvenancePath.stem
    namedJson, namedText = availablePair(paths.jsonDirectory('classificationEvents'), stem, paths.textDirectory('classificationEvents'))
    defaultJson, defaultText = paths.defaultDirectory() / 'classificationEvents.json', paths.defaultDirectory() / 'classificationEvents.txt'
    namedJson.write_bytes(jsonData)
    namedText.write_bytes(textData)
    defaultJson.write_bytes(jsonData)
    defaultText.write_bytes(textData)
    return defaultJson, defaultText, namedJson, namedText


def main():
    parser = argparse.ArgumentParser(description='Classify an existing BEAST execution provenance report without rerunning emulation.')
    parser.add_argument('report', type=Path)
    arguments = parser.parse_args()
    stem = arguments.report.stem.replace('executionProvenance', 'classificationEvents', 1)
    if stem == arguments.report.stem:
        stem = 'classificationEvents'
    if arguments.report.parent.name == 'executionProvenance' and arguments.report.parent.parent.name == '.json':
        jsonDirectory = arguments.report.parent.parent / 'classificationEvents'
        textDirectory = arguments.report.parent.parent.parent / 'classificationEvents'
        provenanceFile = arguments.report.relative_to(textDirectory.parent.parent).as_posix()
        jsonPath, textPath = availablePair(jsonDirectory, stem, textDirectory)
    else:
        provenanceFile = arguments.report.name
        jsonPath, textPath = availablePair(arguments.report.parent, stem)
    report = buildReport(arguments.report.read_bytes(), provenanceFile)
    jsonPath.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    textPath.write_text(formatReport(report), encoding='utf-8')
    print('Process Injection classifications: ' + str(report['classificationCount']))
    print('JSON: ' + str(jsonPath))
    print('Text: ' + str(textPath))

if __name__ == '__main__':
	main()
