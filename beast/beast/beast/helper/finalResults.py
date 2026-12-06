import datetime
import bisect
import itertools
import enum
import hashlib
import json
import math
import ntpath
import os
import pathlib
import re
import tempfile
import shutil
import copy
from contextlib import contextmanager
from beast.beast.DLLs.emu_helpers.sharem_artifacts import Artifacts_regex, Artifacts_emulation
from beast.beast.reportPaths import ReportPaths


class LiveExportEvent(tuple):
    __slots__ = ()
    liveExport = True


class CallJournal:
    nextOrder = staticmethod(itertools.count().__next__)

    @classmethod
    def record(cls, em, order, kind, call, liveExport=False):
        journal = getattr(em, 'callJournal', None)
        if journal is None:
            journal = em.callJournal = []
        if order is None:
            order = cls.nextOrder()
        entry = (order, kind, call)
        if liveExport or getattr(call, 'mfcGuestEntry', False) or getattr(call, 'verifiedExport', False) or getattr(call, 'consoleEntryOnly', False):
            entry = LiveExportEvent(entry)
        if journal and journal[-1][0] > order:
            bisect.insort(journal, entry)
        else:
            journal.append(entry)

    @staticmethod
    def ordered(em, apis, syscalls, firstOrder=None):
        retained = {id(call) for call in apis if not getattr(call, 'isDefaultResult', False)}
        retained.update(id(call) for call in syscalls)
        return [entry for entry in getattr(em, 'callJournal', ())
                if (firstOrder is None or entry[0] >= firstOrder) and id(entry[2]) in retained]

    @staticmethod
    def discard(em, call):
        journal = getattr(em, 'callJournal', ())
        for index in range(len(journal) - 1, -1, -1):
            if journal[index][2] is call:
                del journal[index]
                break

    @classmethod
    def prune(cls, em, apis, syscalls):
        journal = getattr(em, 'callJournal', None)
        if journal:
            journal[:] = cls.ordered(em, apis, syscalls)

    @staticmethod
    def syscallIndex(groups):
        first = {}
        for calls in groups:
            for order, kind, call in calls:
                if kind == 'Syscall':
                    name = call[0]
                    if name not in first or order < first[name]:
                        first[name] = order
        if not first:
            return ''
        return '*** Syscalls ***\n\n' + '\n'.join(sorted(first, key=first.get))


class DefaultResultCall(tuple):
    __slots__ = ()
    isDefaultResult = True

class BeastResults:
    firstCallOrder = None
    writeDefaultReports = os.environ.get('BEAST_WRITE_DEFAULT_REPORTS') != '0'
    ansiPattern = re.compile(r'(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]')
    controlPattern = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]')
    addressFields = frozenset(('address', 'base', 'mappingBase', 'baseAddress', 'startAddress', 'endAddress', 'instructionAddress', 'sourceAddress', 'targetAddress', 'sectionOffset', 'offset', 'entryPoint', 'syscallId'))

    def __init__(self, sourcePath, sampleData, sections, reportRoot=None):
        self.sourcePath = os.fsdecode(sourcePath or '')
        self.appName = self.safeAppName(self.sourcePath)
        self.reportRoot = pathlib.Path(reportRoot) if reportRoot is not None else self.findReportRoot()
        self.sample = {
            'name': ntpath.basename(self.sourcePath.split('::')[-1]),
            'size': len(sampleData),
            'hashes': self.hashes(sampleData),
            'sections': self.sectionRecords(sections)
        }
        self.data = {}

    @staticmethod
    def hashes(data):
        return {'md5': hashlib.md5(data).hexdigest(), 'sha256': hashlib.sha256(data).hexdigest()}

    @classmethod
    def sectionRecords(cls, sections):
        return [{'name': section.get('name', ''), 'hashes': cls.hashes(section['data'])} for section in sections]


    @staticmethod
    def safeAppName(sourcePath):
        return ReportPaths.safeAppName(sourcePath)

        
    @staticmethod
    def findReportRoot():
        return ReportPaths.findRoot()

    @classmethod
    def cleanText(cls, value):
        text = str(value)
        if text.isascii() and '\x1b' not in text:
            return text
        return cls.ansiPattern.sub('', text).replace('\x1b', '').encode('utf-8', errors='backslashreplace').decode('utf-8')

    @classmethod
    def jsonValue(cls, value, field=''):
        if type(value) is str:
            return cls.cleanText(value)
        if isinstance(value, enum.Enum):
            return cls.jsonValue(value.value, field)
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, int):
            if field in cls.addressFields:
                return hex(value)
            return str(value) if abs(value) > 9007199254740991 else value
        if isinstance(value, float):
            return value if math.isfinite(value) else None
        if isinstance(value, str):
            return cls.cleanText(value)
        if isinstance(value, (bytes, bytearray, memoryview)):
            return {'encoding': 'hex', 'value': value.hex()}
        if isinstance(value, dict):
            return {cls.cleanText(key): cls.jsonValue(item, str(key)) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [cls.jsonValue(item, field) for item in value]
        if isinstance(value, (set, frozenset)):
            return sorted((cls.jsonValue(item, field) for item in value), key=cls.sortValue)
        if isinstance(value, os.PathLike):
            return cls.cleanText(os.fsdecode(value))
        if isinstance(value, (datetime.date, datetime.datetime)):
            return value.isoformat()
        return cls.cleanText(value)

    @staticmethod
    def sortValue(value):
        return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)

    @classmethod
    def uniqueValues(cls, values):
        result = {}
        for value in values:
            normalized = cls.jsonValue(value)
            result.setdefault(cls.sortValue(normalized), normalized)
        return [result[key] for key in sorted(result)]

    @staticmethod
    def isStructure(value):
        value = getattr(value, 'resultValue', value)
        return isinstance(value, (tuple, list)) and len(value) in (3, 4) and all(isinstance(part, (tuple, list)) for part in value[:3]) and len(value[0]) == len(value[1]) == len(value[2]) and all(isinstance(item, str) for item in value[0]) and all(isinstance(item, str) for item in value[1])


    @classmethod
    def callValue(cls, value):
        value = getattr(value, 'resultValue', value)
        if cls.isStructure(value):
            record = {'fields': cls.callParameters(value[2], value[0], value[1])}
            if len(value) == 4:
                record['address'] = value[3]
            return record
        if isinstance(value, (list, tuple)):
            return [cls.callValue(item) for item in value]
        if isinstance(value, dict):
            return {key: cls.callValue(item) for key, item in value.items()}
        return value

    @classmethod
    def callParameters(cls, values, types, names):
        values = values if isinstance(values, (list, tuple)) else [values]
        types = types if isinstance(types, (list, tuple)) else [types]
        names = names if isinstance(names, (list, tuple)) else [names]
        result = []
        for index in range(max(len(values), len(types), len(names))):
            value = values[index] if index < len(values) else None
            parameter = {'name': names[index] if index < len(names) else None, 'type': types[index] if index < len(types) else None}
            if cls.isStructure(value):
                parameter.update(cls.callValue(value))
            else:
                parameter['value'] = cls.callValue(value)
            result.append(parameter)
        return result



    @staticmethod
    def resultCalls(calls):
        return [call for call in calls if not getattr(call, 'isDefaultResult', False)]


    @classmethod
    def callRecords(cls, calls, *, normalize=False):
        result = []
        for _, kind, call in calls:
            record = {'callType': kind, 'name': call[0], 'address': call[1], 'returnType': call[3], 'returnValue': cls.callValue(call[2]), 'parameters': cls.callParameters(call[4], call[5], call[6]), 'bruteForced': bool(call[7])}
            if getattr(call[2], 'callState', None):
                record['callState'] = call[2].callState
                record['returnValue'] = None
            elif str(call[3]).strip().casefold() == 'void':
                record['returnValue'] = None
                if call[2] == 'PENDING':
                    record['callState'] = 'pending'
            if getattr(call, 'mfcGuestEntry', False) or getattr(call, 'returnOnly', False):
                record.update(dll=call[8], ordinal=call[9])
            if getattr(call, 'winsockError', None) is not None:
                record['winsockError'] = call.winsockError
            if kind == 'Syscall':
                record['syscallId'] = call[8] if len(call) > 8 else None
            result.append(cls.jsonValue(record) if normalize else record)
        return result

    @staticmethod
    def commandTexts(events):
        texts = set()
        for event in events:
            if event['kind'] == 'batch file':
                value = event.get('script', {}).get('text')
            else:
                value = event.get('commandLine') or event.get('arguments')
            if isinstance(value, str) and value:
                texts.add(value)
        return texts

    @classmethod
    def addCommandTexts(cls, artifacts, records, events):
        texts = cls.commandTexts(events)
        if texts:
            artifacts.savedCommandTexts = texts
            entries = records.setdefault('commandLines', [])
            existing = {item for item in entries if isinstance(item, str)}
            entries.extend(sorted(texts - existing))

    def artifactRecords(self, artifacts):
        if artifacts is None:
            return {}
        paths = {'observed': 'path_artifacts', 'copied': 'path_copy', 'moved': 'path_move', 'directoriesCreated': 'directories_created', 'directoriesRemoved': 'directories_removed'}
        files = {'observed': 'file_artifacts', 'created': 'files_create', 'written': 'files_write', 'deleted': 'files_delete', 'read': 'files_access', 'copied': 'files_copy', 'moved': 'files_move', 'hashes': 'files_hashes'}
        registry = {'observed': 'registry_artifacts', 'added': 'registry_add_keys', 'edited': 'registry_edit_keys', 'deleted': 'registry_delete_keys', 'miscellaneous': 'registry_misc', 'persistence': 'registry_persistence', 'credentials': 'registry_credentials', 'discovery': 'registry_discovery', 'hkeyClassesRoot': 'reg_HKCR', 'hkeyCurrentUser': 'reg_HKCU', 'hkeyLocalMachine': 'reg_HKLM', 'hkeyUsers': 'reg_HKU', 'hkeyCurrentConfig': 'reg_HKCC'}
        result = {}
        web = artifacts.webRecords()
        if web:
            result['web'] = self.uniqueValues(web)
        result.update(copy.deepcopy(artifacts.identity_activity.groups))
        result.update(copy.deepcopy(artifacts.desktop_activity.groups))
        if artifacts.network_activity.events:
            result['networkActivity'] = copy.deepcopy(artifacts.network_activity.events)
        services = getattr(artifacts, 'service_activity', ())
        if services:
            result['serviceActivity'] = copy.deepcopy(services)
        activity = artifacts.processRecords()
        if activity:
            result['processActivity'] = copy.deepcopy(activity)
        for name, fields in (('paths', paths), ('files', files), ('registry', registry)):
            entries = {key: self.uniqueValues(getattr(artifacts, field, ())) for key, field in fields.items() if getattr(artifacts, field, ())}
            if entries:
                result[name] = entries
        for key, field in (('activity','registry_activity'), ('findings','registry_findings')):
            rows = getattr(artifacts, field, {})
            if rows:
                result.setdefault('registry', {})[key] = [row.copy() for row in rows.values()]
        for key, field in (('io', 'file_io'), ('mappedWrites', 'mapped_writes')):
            records = getattr(artifacts, field, {})
            if records:
                result.setdefault('files', {})[key] = [records[k].copy() for k in sorted(records)]
        resizes = getattr(artifacts, 'file_resizes', ())
        if resizes:
            result.setdefault('files', {})['resizes'] = list(resizes)
        registryTx = getattr(artifacts, 'registry_transactions', {})
        if registryTx:
            result.setdefault('registry', {})['transactions'] = copy.deepcopy(list(registryTx.values()))
        transactions = artifacts.reportFileTransactions()
        if transactions:
            result['fileTransactions'] = copy.deepcopy(transactions)
        links = getattr(artifacts, 'files_links', ())
        if links:
            result.setdefault('files', {})['hardLinks'] = self.uniqueValues({'source': source, 'link': link} for source, link in links)
        changes = getattr(artifacts, 'metadata_changes', ())
        if changes:
            result['metadataChanges'] = self.uniqueValues(dict(zip(('path', 'kind', 'field', 'before', 'after'), entry)) for entry in changes)
        result.update({key: self.uniqueValues(getattr(artifacts, field)) for key, field in {'correlations': 'correlation', 'observedExecutables': 'exe_dll_artifacts'}.items() if getattr(artifacts, field, ())})
        commandLines = self.uniqueValues(list(getattr(artifacts, 'commandLine_artifacts', ())) + list(getattr(artifacts, 'commandLine_HookApis', ())))
        if commandLines:
            result['commandLines'] = commandLines
        return result

    @classmethod
    def networkRecords(cls, urls, dns):
        entries = []
        for entry in dns:
            record = {key: entry[key] for key in ('api', 'statusCode', 'status') if key in entry}
            record['queries'] = []
            for query in entry.get('queries', ()):
                item = {key: query[key] for key in ('name', 'type', 'options', 'statusCode', 'status', 'error') if key in query}
                item['records'] = [{key: answer[key] for key in ('name', 'type', 'ttl', 'value', 'segmentsHex') if key in answer} for answer in query.get('records', ())]
                record['queries'].append(item)
            entries.append(record)
        return {'urls': [{'url': url, 'api': api} for url, api in urls], 'dns': entries}

    @staticmethod
    def childValue(execution, name, default):
        moduleName = 'beast.beast.sharemu' if name in ('art', 'logged_defaults') else 'beast.beast.DLLs.hookAPIs'
        return getattr(execution, 'moduleValues', {}).get((moduleName, name), getattr(execution, 'values', {}).get(name, default))


    @staticmethod
    def collectArtifacts(artifacts, parameters):
        result = copy.deepcopy(artifacts) if artifacts is not None else Artifacts_emulation()
        expressions = Artifacts_regex()
        expressions.initializeRegex()
        for name in ('path_artifacts', 'file_artifacts', 'commandLine_artifacts', 'web_artifacts', 'registry_artifacts', 'exe_dll_artifacts'):
            setattr(result, name, list(getattr(result, name)))
        expressions.collectParameters(result, parameters)
        result.combineRegexEmuCMDline()
        result.exePathToCategory()
        result.regexIntoMisc()
        result.regTechniquesFind()
        result.hierarchyFind()
        result.removeDuplicates()
        result.removeStructures(expressions)
        return result


    @staticmethod
    def childExecutionStatus(process):
        status = {}
        if getattr(process, 'exited', False) and getattr(process, 'exitCode', None) is not None:
            status['exitCode'] = process.exitCode
        fault = getattr(process, 'unhandledFault', None)
        if fault is not None:
            from ..peDiagnostics import GuestFault
            status['unhandledException'] = GuestFault.report(process, process.em.arch, fault)
        stops = []
        for thread in getattr(process, 'threads', {}).values():
            if thread.state not in ('limited', 'faulted', 'error', 'stopped'):
                continue
            item = {'threadId': thread.threadId, 'state': thread.state, 'instructionCount': thread.instructions}
            if thread.state == 'limited':
                item['instructionLimit'] = thread.instructionLimit
            if thread.faultCode is not None:
                item['faultCode'] = hex(thread.faultCode)
            if thread.faultKind:
                item['faultKind'] = thread.faultKind
            if thread.error:
                item['reason'] = thread.error
            stops.append(item)
        if stops:
            status['threadStops'] = stops
        return status

    def childRecords(self, processes, primaryEm, *, normalize=False):
        result = {}
        self.childTextSources = []
        for processId, process in processes.items():
            execution = getattr(process, 'execution', None)
            if getattr(process, 'em', None) is primaryEm or getattr(execution, 'primary', False):
                continue
            created = hasattr(process, 'creationFlags') and hasattr(process, 'startup')
            if not created and not isinstance(getattr(execution, 'values', None), dict):
                continue
            apiCalls = self.resultCalls(self.childValue(execution, 'loggedList', ()))
            syscalls = self.resultCalls(self.childValue(execution, 'logged_syscalls', ()))
            calls = CallJournal.ordered(getattr(process, 'em', None), apiCalls, syscalls, self.firstCallOrder)
            urls = self.childValue(execution, 'logged_URLs', ())
            dns = self.childValue(execution, 'logged_DNS', ())
            artifacts = self.collectArtifacts(self.childValue(execution, 'art', None), self.childValue(execution, 'paramValues', ()))
            artifacts.service_activity = getattr(getattr(process, 'em', None), 'serviceActivityRows', ())
            artifactData = self.artifactRecords(artifacts)
            console = self.consoleText(getattr(process, 'em', None))
            defaults = dict(self.childValue(execution, 'logged_defaults', {}) or {})
            failures = getattr(execution, 'libraryLoadFailures', ())
            status = self.childExecutionStatus(process)
            if not (created or apiCalls or syscalls or artifactData or urls or dns or console or defaults or failures or status or getattr(process.em, "syscallDiagnostics", None) or getattr(process.em, "apiCallCounts", None)):
                continue
            label = str(process.processInfo.getName()) + ' (PID ' + str(processId) + ')'
            row = {'calls': [], 'artifacts': artifactData, 'network': self.networkRecords(urls, dns), 'consoleOutput': console, 'hookDefaults': defaults}
            if failures:
                row['metadata'] = {'libraryLoadFailures': self.jsonValue(failures)}
            if status:
                row.setdefault('metadata', {}).update(status)
            if getattr(process, 'creationRecord', None):
                row['creation'] = dict(process.creationRecord)
            from ..DLLs.emu_helpers.emuSubsystems import NoisyApis
            row['api_repeat_summary'] = self.jsonValue(NoisyApis.repeatSummary(process.em))
            if getattr(process.em, 'syscallProfileInfo', None):
                row['syscallProfile'] = self.jsonValue(process.em.syscallProfileInfo)
            if getattr(process.em, 'syscallDiagnostics', None):
                row['syscallDiagnostics'] = self.jsonValue(list(process.em.syscallDiagnostics.values()))
            if normalize:
                row = self.jsonValue(row)
            journal = getattr(process, 'shellCommandJournal', None)
            if journal:
                self.addCommandTexts(artifacts, row['artifacts'], journal['events'])
            row['calls'] = self.callRecords(calls, normalize=normalize)
            result[self.cleanText(label) if normalize else label] = row
            self.childTextSources.append({'label': label, 'dlls': self.childValue(execution, 'logged_dlls', ()), 'calls': calls, 'artifacts': artifacts, 'urls': urls, 'dns': dns, 'em': getattr(process, 'em', None) or primaryEm, 'console': console, 'hookDefaults': defaults})
        return result


    @classmethod
    def binaryRecords(cls, captures):
        result = []
        for captureId, entry in captures.items():
            if entry.get('artifactType') == 'executionProvenance':
                continue
            data = entry.get('data')
            record = {'id': captureId, 'name': entry.get('fileName', ''), 'size': len(data) if data is not None else None, 'hashes': cls.hashes(data) if data is not None else {}}
            fields = {'type': 'artifactType', 'sourcePath': 'sourcePath', 'api': 'api', 'address': 'baseAddress', 'offset': 'sectionOffset', 'sectionId': 'sectionId', 'sectionName': 'sectionName', 'sectionSize': 'sectionSize', 'capturedSize': 'capturedSize', 'truncatedTrailingBytes': 'truncatedTrailingBytes', 'views': 'views', 'sectionSources': 'sectionSources', 'processId': 'processId', 'mappingId': 'mappingId', 'privatePageOffsets': 'privatePageOffsets'}
            record.update({key: entry[field] for key, field in fields.items() if field in entry})
            result.append(record)
        return result

    @staticmethod
    def classificationRecords(events, classifier):
        report = {'schemaVersion': 1, 'events': events}
        byId = classifier.indexEvents(report)
        findings = classifier.classifyProcessInjection(report, byId)
        for finding in findings:
            finding.update(classifier.explainProcessInjection(finding, byId))
        references = {reference for finding in findings for values in finding['evidence'].values() for reference in values}
        pending = list(references)
        while pending:
            event = byId[pending.pop()]
            for name in ('writeEventIds', 'transferEventIds', 'captureEventIds', 'queueEventId'):
                values = (event[name],) if name == 'queueEventId' and event.get(name) is not None else event.get(name, ())
                for reference in values or ():
                    if reference not in references:
                        references.add(reference)
                        pending.append(reference)
        return {'findings': findings, 'evidence': [byId[reference] for reference in sorted(references)]}

    @staticmethod
    def completedCoverage(execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, libraryStats):
        result = {'executedBytes': execBytes, 'dataBytes': dataBytes, 'coveredBytes': totalBytes, 'executionPercent': pctExec, 'dataPercent': pctData, 'coveredPercent': pctTotal}
        fields = {'libraryBytes': 'libraryBytes', 'libraryPercent': 'pctLibrary', 'accountedBytes': 'accountedBytes', 'accountedPercent': 'pctAccounted', 'uncoveredBytes': 'missingBytesBeforeLibrary', 'uncoveredPercent': 'pctMissingBeforeLibrary', 'unaccountedBytes': 'missingBytes', 'unaccountedPercent': 'pctMissing'}
        result.update({key: libraryStats.get(field, 0) for key, field in fields.items()})
        result['uncoveredRanges'] = list(libraryStats.get('missingRanges', ()))
        return result

    @staticmethod
    def coverageRecords(em):
        source = getattr(em, 'finalResultsCoverage', {}) if em.codeCoverage else {}
        if not source:
            return {}
        fields = ('executedBytes', 'dataBytes', 'coveredBytes', 'executionPercent', 'dataPercent', 'coveredPercent', 'libraryBytes', 'libraryPercent', 'accountedBytes', 'accountedPercent', 'uncoveredBytes', 'uncoveredPercent', 'unaccountedBytes', 'unaccountedPercent')
        result = {key: source[key] for key in fields if key in source}
        result['uncoveredRanges'] = [{'startAddress': start, 'endAddress': end, 'size': size} for start, end, size in source.get('uncoveredRanges', ())]
        return result

    @classmethod
    def consoleText(cls, em):
        console = getattr(em, 'conout', b'')
        if isinstance(console, (bytes, bytearray, memoryview)):
            console = bytes(console).decode('utf-8', errors='replace')
        return cls.cleanText(console)


    def collect(self, em, apiCalls, syscalls, artifacts, excludedNames, urls, dns, processes, captures, events, classifier, printer, verbose, deduplicateDns):
        self.printer = printer
        self.verbose = verbose
        self.deduplicateDns = deduplicateDns
        apiCalls = self.resultCalls(apiCalls)
        syscalls = self.resultCalls(syscalls)
        calls = CallJournal.ordered(em, apiCalls, syscalls, self.firstCallOrder)
        artifacts = copy.deepcopy(artifacts) if artifacts is not None else Artifacts_emulation()
        self.textSources = {'em': em, 'calls': calls, 'artifacts': artifacts, 'urls': urls, 'dns': dns}
        from ..DLLs.emu_helpers.emuSubsystems import NoisyApis
        self.data = {
            'sample': self.jsonValue(self.sample),
            'api_repeat_summary': self.jsonValue(NoisyApis.repeatSummary(em)),
            'calls': self.callRecords(calls, normalize=True),
            'artifacts': self.jsonValue(self.artifactRecords(artifacts)),
            'network': self.jsonValue(self.networkRecords(urls, dns)),
            'consoleOutput': self.cleanText(self.consoleText(em)),
            'coverage': {},
            'hookDefaults': self.jsonValue(dict(excludedNames)) if hasattr(excludedNames, 'items') else {},
            'childProcesses': self.childRecords(processes, em, normalize=True),
            'binaryArtifacts': self.jsonValue(self.binaryRecords(captures)),
            'classifications': self.jsonValue(self.classificationRecords(events, classifier))
        }
        from ..DLLs.emu_helpers.emuSubsystems import ShellCommandArtifacts
        commands = ShellCommandArtifacts.collect(em, processes, self.data['childProcesses'])
        if commands['events']:
            self.data['artifacts']['shellCommands'] = commands
            self.addCommandTexts(artifacts, self.data['artifacts'], commands['events'])
        if getattr(em, 'syscallProfileInfo', None):
            self.data['syscallProfile'] = self.jsonValue(em.syscallProfileInfo)
        metadata = getattr(em, 'peRunMetadata', None)
        if metadata is not None:
            self.data['metadata'] = self.reportMetadata(metadata)
        if getattr(em, 'syscallDiagnostics', None):
            self.data['syscallDiagnostics'] = self.jsonValue(list(em.syscallDiagnostics.values()))
        monitor = getattr(getattr(getattr(em, 'timer', None), 'clockState', None), 'guestEventMonitor', None)
        if monitor is not None:
            self.data.update(self.jsonValue(monitor.results(em)))
        return self.data


    @staticmethod
    def controlEscape(match):
        return '\\x' + format(ord(match.group()), '02x')

    @classmethod
    def displayValue(cls, value):
        if value is None:
            return 'None'
        if isinstance(value, bool):
            return 'true' if value else 'false'
        if isinstance(value, str):
            return cls.controlPattern.sub(cls.controlEscape, value).replace('\r', '\\r').replace('\n', '\\n')
        return str(value)

    @staticmethod
    def fieldLabel(name):
        labels = {'md5': 'MD5', 'sha256': 'SHA256', 'apis': 'APIs', 'dns': 'DNS', 'urls': 'URLs', 'api': 'API'}
        return labels.get(name, re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', str(name)).capitalize())

    @staticmethod
    def callColumns(calls):
        return tuple([call[index] if len(call) > index else 0 for call in calls] for index in (0, 4, 5, 6, 1, 2, 3, 7, 8))

    def summaryTextParts(self, calls, artifacts, urls, dns, em, excludedNames=(), console=None, apiConsole=False, loadedDlls=()):
        yield self.printer.callsOut(self.verbose, calls, em, console=apiConsole), True
        if not apiConsole:
            yield from self.diagnosticSections(em)
        if artifacts is not None:
            yield self.artifactText(artifacts, omitEmpty=apiConsole, loadedDlls=loadedDlls, includeProcessActivity=not apiConsole, em=em), True
        console = self.consoleText(em) if console is None else console
        if console or not apiConsole:
            yield '*** CONSOLE OUTPUT ***\n' + console, False
        if urls or not apiConsole:
            yield self.printer.urlsOut(urls), False
        if dns or not apiConsole:
            entries = self.deduplicateDns(dns)
            yield (self.printer.dnsOut(entries, showSource=True) if apiConsole else self.printer.dnsOut(entries, recordLimit=None, textLimit=None)), False

    @classmethod
    def valueLines(cls, value, indent=''):
        if isinstance(value, dict) and value:
            for name, item in value.items():
                label = cls.displayValue(cls.fieldLabel(name))
                if isinstance(item, (dict, list)) and item:
                    yield indent + label + ':\n'
                    yield from cls.valueLines(item, indent + '\t')
                else:
                    yield indent + label + ': ' + ('None' if isinstance(item, (dict, list)) else cls.displayValue(item)) + '\n'
        elif isinstance(value, list) and value:
            for item in value:
                if isinstance(item, (dict, list)):
                    yield from cls.valueLines(item, indent)
                else:
                    yield indent + cls.displayValue(item) + '\n'
                yield '\n'
        else:
            yield indent + ('None' if isinstance(value, (dict, list)) else cls.displayValue(value)) + '\n'

    @classmethod
    def parameterLines(cls, parameters, indent='  '):
        for parameter in parameters:
            label = ' '.join(cls.displayValue(parameter[key]) for key in ('type', 'name') if parameter.get(key))
            if 'fields' in parameter:
                yield indent + label + ':\n'
                yield from cls.parameterLines(parameter['fields'], indent + '  ')
            elif isinstance(parameter.get('value'), (dict, list)):
                yield indent + label + ':\n'
                yield from cls.valueLines(parameter['value'], indent + '  ')
            else:
                yield indent + label + ': ' + cls.displayValue(parameter.get('value')) + '\n'

    @classmethod
    def callLines(cls, calls):
        if not calls:
            yield 'None\n'
        for call in calls:
            if 'ordinal' in call and not call['parameters']:
                yield cls.displayValue(call['name']) + '\n'
                continue
            line = cls.displayValue(call['name']) + ' @ ' + cls.displayValue(call['address'])
            if call.get('syscallId') is not None:
                line += ' [' + cls.displayValue(call['syscallId']) + ']'
            yield line + '\n'
            yield from cls.parameterLines(call['parameters'])
            if call.get('callState') == 'threadExited':
                yield '  Status: thread exited before return\n'
                continue
            if str(call['returnType']).strip().casefold() == 'void':
                if call.get('callState') == 'pending':
                    yield '  Status: pending\n'
                continue
            if isinstance(call['returnValue'], (dict, list)):
                yield '  Return (' + cls.displayValue(call['returnType']) + '):\n'
                yield from cls.valueLines(call['returnValue'], '    ')
            else:
                yield '  Return (' + cls.displayValue(call['returnType']) + '): ' + cls.displayValue(call['returnValue']) + '\n'

    def artifactText(self, artifacts, omitEmpty=False, loadedDlls=(), includeProcessActivity=True, em=None):
        text = self.cleanText(self.printer.artifactsOut(loadedDlls, includeDlls=bool(loadedDlls), artifacts=artifacts, omitEmpty=omitEmpty, includeProcessActivity=includeProcessActivity, em=em))
        return re.sub(r'\n+(?=\*{2,} [^\n]+ \*{2,}[ \t]*(?:\n|$))', '\n\n', text)


    @staticmethod
    def reportMetadata(metadata):
        privateCounts = ('stopInstructionCount', 'stopThreadId', 'totalInstructionsAtStop',
                         'batchedInstructionCount', 'primaryBatchedInstructionCount', 'replayBatchedInstructionCount')
        public = dict(metadata)
        snapshots = [public]
        if 'coverageReplayStop' in public:
            public['coverageReplayStop'] = dict(public['coverageReplayStop'])
            snapshots.append(public['coverageReplayStop'])
        for snapshot in snapshots:
            for key in privateCounts:
                snapshot.pop(key, None)
        return public

    @staticmethod
    def executionSummary(metadata, *, includeExitOrigin=False):
        line = f"* Total PE time: {metadata['elapsedSeconds']:.3f} s"
        count = metadata['instructionCount']
        if count is not None:
            line += f" | Instructions executed: {count:,}"
        if 'executionMode' in metadata:
            coverage = 'on' if metadata['coverageEnabled'] else 'off'
            line += f" | Mode: {metadata['executionMode']} | Coverage: {coverage}"
        if 'setupError' in metadata:
            line += f" | PE setup error: {metadata['setupError']}"
        for label, stop in (('Reason primary PE stopped', metadata), ('Coverage replay stop', metadata.get('coverageReplayStop', {})),
                            ('Run failure', metadata.get('runFailure', {}))):
            if 'stopReason' in stop:
                if stop is metadata and stop.get('hostError', {}).get('guest', {}).get('processRole') in ('child', 'target'):
                    label = 'Reason run stopped'
                line += f"\n* {label}: {stop['stopReason']}"
                origin = stop.get('exitOrigin', {}) if includeExitOrigin else {}
                if origin.get('kind') == 'entryPointReturn':
                    line += ' | Returned from entry point'
                elif origin.get('kind') == 'guestExit':
                    line += ' | Guest called ' + origin['api']
                for register in ('EIP', 'RIP'):
                    if 'final' + register in stop:
                        line += f" | Final {register}: {stop['final' + register]}"
            if 'hostError' in stop:
                error = stop['hostError']
                guest = error['guest']
                line += f" | Phase: {error['phase']}"
                if 'threadId' in guest:
                    line += f" | Guest PID/TID: {guest['processId']:#x}/{guest['threadId']:#x}"
                    if 'processRole' in guest and 'threadRole' in guest:
                        line += f" ({guest['processRole']} process, {guest['threadRole']} thread)"
                for key, name in (('sliceStartPc', 'Guest slice start'), ('engineCallStartPc', 'Guest engine-call start'),
                                  ('lastTrackedPc', 'Last tracked guest PC')):
                    if key in guest:
                        line += f" | {name}: {guest[key]}"
        return line

    @staticmethod
    def diagnosticSections(em):
        if getattr(em, 'syscallDiagnostics', None):
            lines = [f"{row['service']} {row['id']}  {row['reason']}  {row['status']}  count={row['count']}" for row in em.syscallDiagnostics.values()]
            yield '*** SYSCALL DIAGNOSTICS ***\n' + '\n'.join(lines), True

    def eventSections(self):
        for key, title in (('classicEventLogs','Classic Event Logs'), ('classicEtwEvents','Classic ETW'), ('etwProviderEvents','ETW Provider Events'), ('guestShutdown','Guest Shutdown')):
            if self.data.get(key):
                yield '*** ' + title + ' ***\n' + ''.join(self.valueLines(self.data[key])), True

    @staticmethod
    def hookDefaultText(counts):
        rows = '\n'.join(f'{name}: {count}' for name, count in counts.items())
        return '*** HOOK DEFAULTS ***\n' + (rows or 'None')

    def screenDetails(self):
        yield from self.eventSections()
        yield from self.childAndCaptureSections(apiConsole=True)

    @staticmethod
    def profileLine(em):
        from .versioning import giveOsMajorMinorVersions
        try:
            number = int(giveOsMajorMinorVersions(em)[2], 16)
        except (KeyError, TypeError, ValueError):
            number = 0
        build = f' (build {number})' if number else ''
        return f'OS build: {em.winVersion} {em.winSP}{build}'

    def syscallProfileLine(self):
        for source in (self.textSources, *self.childTextSources):
            if any(kind == 'Syscall' for _, kind, _ in source['calls']):
                return self.profileLine(source['em'])
        return ''

    def resultTextSections(self, apiConsole=False):
        profile = self.syscallProfileLine()
        if profile:
            yield profile, False
        source = self.textSources
        from ..DLLs.emu_helpers.emuSubsystems import NoisyApis
        yield from self.summaryTextParts(source['calls'], source['artifacts'], source['urls'], source['dns'], source['em'], apiConsole=apiConsole)
        yield from self.eventSections()
        if not apiConsole and 'shellCommands' in self.data['artifacts']:
            yield '*** Batch Files and Commands ***\n\n' + ''.join(self.valueLines(self.data['artifacts']['shellCommands'])), True
        if not apiConsole:
            summary = NoisyApis.text(source['em'])
            if summary:
                yield summary, True
        if not apiConsole and self.data.get('api_repeat_summary'):
            yield NoisyApis.patternText(self.data['api_repeat_summary']), True
        yield '*** Sample ***\n\n' + ''.join(self.valueLines({key: value for key, value in self.data['sample'].items() if key != 'sections'})), True
        if self.data['sample']['sections'] or not apiConsole:
            yield '*** Section Hashes ***\n\n' + ''.join(self.valueLines(self.data['sample']['sections'])), True
        yield from self.childAndCaptureSections(apiConsole)
        if not apiConsole:
            index = CallJournal.syscallIndex([source['calls'], *(child['calls'] for child in self.childTextSources)])
            if index:
                yield index, True
        if 'metadata' in self.data:
            metadata = self.data['metadata']
            yield '*** Run Metadata ***\n\n' + self.executionSummary(metadata, includeExitOrigin=not apiConsole), True
            for stop in (metadata, metadata.get('coverageReplayStop', {}), metadata.get('runFailure', {})):
                if 'hostError' in stop:
                    error = stop['hostError']
                    components = ', '.join(f'{key}={value}' for key, value in error['components'].items())
                    lines = ['*** Host Error ***', components]
                    for call in error['guest'].get('pendingApiCalls', ()):
                        lines.append(f"Pending API: {call['dll']}!{call['name']}")
                    lines.append(error['traceback'])
                    yield '\n'.join(lines), True
        if not apiConsole:
            yield from self.libraryFailureText(self.data)
        yield self.hookDefaultText(self.data['hookDefaults']), True

    @staticmethod
    def libraryFailureText(processReport):
        for issue in processReport.get('metadata', {}).get('libraryLoadFailures', ()):
            detail = f"* DLL load failed ({issue['stage']}): {issue['requested']} | {issue['detail']} | NTSTATUS {issue['status']} | Win32 {issue['win32']} | count {issue['count']}"
            if issue.get('image'):
                detail += f" | Image: {issue['image']}"
            yield detail, False

    def childAndCaptureSections(self, apiConsole):
        from ..DLLs.emu_helpers.emuSubsystems import NoisyApis
        if apiConsole:
            labels = [child['label'] for child in self.childTextSources if child['calls']]
            if labels:
                yield '*** Other PIDs ***\n' + '\n'.join(labels), True
        elif self.childTextSources:
            yield '*** Child Processes ***', True
            for child in self.childTextSources:
                yield child['label'], False
                yield from self.summaryTextParts(child['calls'], child['artifacts'], child['urls'], child['dns'], child['em'], console=child['console'], apiConsole=apiConsole, loadedDlls=child['dlls'] if apiConsole else ())
                summary = NoisyApis.text(child['em'])
                if summary:
                    yield summary, True
                childReport = self.data['childProcesses'][child['label']]
                yield from self.libraryFailureText(childReport)
                if not apiConsole:
                    metadata = childReport.get('metadata', {})
                    if 'exitCode' in metadata:
                        yield f"* Child process exit code: {metadata['exitCode']:#x}", False
                    if 'unhandledException' in metadata:
                        fault = metadata['unhandledException']
                        label = f"* Unhandled child exception {fault['code']} at {fault['pc']} (TID {fault['threadId']:#x})"
                        if 'access' in fault:
                            label += f" | {fault['access']} at " + fault.get('address', 'unknown address')
                        yield label, False
                    for stop in metadata.get('threadStops', ()):
                        label = f"* Child thread {stop['threadId']:#x} {stop['state']} after {stop['instructionCount']:,} instructions"
                        if stop.get('faultCode'):
                            label += f" ({stop.get('faultKind', 'fault')} {stop['faultCode']})"
                        if stop.get('reason'):
                            label += ' | ' + stop['reason']
                        yield label, False
                repeats = childReport.get('api_repeat_summary')
                if not apiConsole and repeats:
                    yield NoisyApis.patternText(repeats), True
                if child['hookDefaults'] or not apiConsole:
                    yield '*** HOOK DEFAULTS ***\n' + ('\n'.join(f'{name}: {count}' for name, count in child['hookDefaults'].items()) or 'None'), False
        elif not apiConsole:
            yield '*** Child Processes ***\n\nNone', True
        if self.data['binaryArtifacts'] or not apiConsole:
            yield '*** Binary Artifacts ***\n\n' + ''.join(self.valueLines(self.data['binaryArtifacts'])), True
        classifications = self.data['classifications']
        if classifications['findings'] or not apiConsole:
            yield '*** Execution Classifications ***\n\n' + (''.join(self.valueLines(classifications)) if classifications['findings'] else 'None'), True


    def textParts(self, apiConsole=False):
        first = True
        headings = {'************* Calls *************': '*** Calls ***', '************* Artifacts *************': '*** Artifacts ***'}
        for section, major in self.resultTextSections(apiConsole=apiConsole):
            text = self.cleanText(section).replace('\r\n', '\n').strip('\r\n')
            if not text:
                continue
            for original, replacement in headings.items():
                if text.startswith(original):
                    text = replacement + text[len(original):]
                    break
            if not first:
                yield '\n\n'
                if major:
                    yield '* ' * 42
                    yield '\n\n'
            yield text
            first = False
        yield '\n'

    def renderText(self):
        return ''.join(self.textParts())


    @contextmanager
    def timestampedReportPaths(self):
        appDirectory = self.reportRoot / self.appName
        jsonDirectory = appDirectory / '.json'
        jsonDirectory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.datetime.now(datetime.timezone.utc)
        while True:
            stem = self.appName + '_' + stamp.strftime('%Y%m%dT%H%M%S%fZ')
            jsonPath = jsonDirectory / (stem + '.json')
            textPath = appDirectory / (stem + '.txt')
            reservation = jsonDirectory / (stem + '.reserve')
            try:
                reservation.touch(exist_ok=False)
            except FileExistsError:
                pass
            else:
                try:
                    if not jsonPath.exists() and not textPath.exists():
                        yield textPath, jsonPath
                        return
                finally:
                    reservation.unlink()
            stamp += datetime.timedelta(microseconds=1)

    def save(self):
        if 'metadata' in self.data:
            self.data['metadata'] = self.reportMetadata(self.data['metadata'])
        with self.timestampedReportPaths() as (textPath, jsonPath):
            self.atomicWrite(jsonPath, self.jsonParts())
            self.atomicWrite(textPath, self.textParts())
            commands = self.data.get('artifacts', {}).get('shellCommands')
            if commands:
                self.atomicWrite(textPath.with_suffix('.commands.json'), json.JSONEncoder(indent=2, ensure_ascii=True).iterencode(commands))
        if self.writeDefaultReports:
            self.atomicWrite(self.reportRoot / 'default' / 'default.txt', textPath)
            self.atomicWrite(self.reportRoot / 'default' / 'default.json', jsonPath)
        return {'json': jsonPath, 'text': textPath}

    def printText(self):
        from beast.beast_main import mag, res
        footer = self.hookDefaultText(self.data['hookDefaults'])
        for part in self.textParts(apiConsole=True):
            print(mag + part + res if part == footer else part, end='')

    def jsonParts(self):
        encoder = json.JSONEncoder(indent=2, ensure_ascii=True, allow_nan=False)
        parts = []
        size = 0
        for token in encoder.iterencode(self.data):
            parts.append(token)
            size += len(token)
            if size >= 65536:
                yield ''.join(parts).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
                parts.clear()
                size = 0
        parts.append('\n')
        yield ''.join(parts).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')


    @staticmethod
    def atomicWrite(path, parts):
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', suffix='.tmp', dir=str(path.parent))
        try:
            if isinstance(parts, os.PathLike):
                os.close(descriptor)
                shutil.copyfile(parts, temporary)
            else:
                with os.fdopen(descriptor, 'wb') as destination:
                    for part in parts:
                        destination.write(part.encode('utf-8') if isinstance(part, str) else part)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
