import datetime
import enum
import hashlib
import json
import math
import ntpath
import os
import pathlib
import re
import tempfile
import copy
from beast.beast.DLLs.emu_helpers.sharem_artifacts import Artifacts_regex, Artifacts_emulation
from beast.beast.reportPaths import ReportPaths


class DefaultResultCall(tuple):
    __slots__ = ()
    isDefaultResult = True

class BeastResults:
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
        return cls.ansiPattern.sub('', str(value)).replace('\x1b', '').encode('utf-8', errors='backslashreplace').decode('utf-8')

    @classmethod
    def jsonValue(cls, value, field=''):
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
    def callRecords(cls, calls, excludedNames=(), syscall=False):
        result = []
        for call in cls.resultCalls(calls):
            record = {'name': call[0], 'address': call[1], 'returnType': call[3], 'returnValue': cls.callValue(call[2]), 'parameters': cls.callParameters(call[4], call[5], call[6]), 'bruteForced': bool(call[7])}
            if syscall:
                record['syscallId'] = call[8] if len(call) > 8 else None
            result.append(record)
        return result

    def artifactRecords(self, artifacts):
        if artifacts is None:
            return {}
        paths = {'observed': 'path_artifacts', 'copied': 'path_copy', 'moved': 'path_move'}
        files = {'observed': 'file_artifacts', 'created': 'files_create', 'written': 'files_write', 'deleted': 'files_delete', 'read': 'files_access', 'copied': 'files_copy', 'moved': 'files_move', 'hashes': 'files_hashes'}
        registry = {'observed': 'registry_artifacts', 'added': 'registry_add_keys', 'edited': 'registry_edit_keys', 'deleted': 'registry_delete_keys', 'miscellaneous': 'registry_misc', 'persistence': 'registry_persistence', 'credentials': 'registry_credentials', 'discovery': 'registry_discovery', 'hkeyClassesRoot': 'reg_HKCR', 'hkeyCurrentUser': 'reg_HKCU', 'hkeyLocalMachine': 'reg_HKLM', 'hkeyUsers': 'reg_HKU', 'hkeyCurrentConfig': 'reg_HKCC'}
        result = {}
        for name, fields in (('paths', paths), ('files', files), ('registry', registry)):
            entries = {key: self.uniqueValues(getattr(artifacts, field, ())) for key, field in fields.items() if getattr(artifacts, field, ())}
            if entries:
                result[name] = entries
        result.update({key: self.uniqueValues(getattr(artifacts, field)) for key, field in {'correlations': 'correlation', 'web': 'web_artifacts'}.items() if getattr(artifacts, field, ())})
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
        return getattr(execution, 'moduleValues', {}).get((moduleName, name), execution.values.get(name, default))


    @staticmethod
    def collectArtifacts(artifacts, parameters):
        result = copy.deepcopy(artifacts) if artifacts is not None else Artifacts_emulation()
        expressions = Artifacts_regex()
        expressions.initializeRegex()
        for name in ('path_artifacts', 'file_artifacts', 'commandLine_artifacts', 'web_artifacts', 'registry_artifacts', 'exe_dll_artifacts'):
            setattr(result, name, list(getattr(result, name)))
        for parameter in parameters:
            value = str(parameter)
            for candidate in expressions.pathTexts(parameter):
                result.path_artifacts += re.findall(expressions.total_findPaths, candidate, re.IGNORECASE)
            result.file_artifacts += re.findall(expressions.find_totalFiles, value)
            result.file_artifacts += re.findall(expressions.find_totalFilesBeginning, value, re.IGNORECASE)
            result.commandLine_artifacts += re.findall(expressions.total_commandLineArguments, value, re.IGNORECASE)
            result.web_artifacts += re.findall(expressions.total_webTraffic, value, re.IGNORECASE)
            result.registry_artifacts += re.findall(expressions.total_Registry, value, re.IGNORECASE)
            result.exe_dll_artifacts.extend(expressions.executablePaths(parameter))
        result.combineRegexEmuCMDline()
        result.exePathToCategory()
        result.regexIntoMisc()
        result.regTechniquesFind()
        result.hierarchyFind()
        result.removeDuplicates()
        result.removeStructures(expressions)
        return result


    def childRecords(self, processes, primaryEm):
        result = {}
        self.childTextSources = []
        for processId, process in processes.items():
            execution = getattr(process, 'execution', None)
            if getattr(process, 'em', None) is primaryEm or getattr(execution, 'primary', False) or not isinstance(getattr(execution, 'values', None), dict):
                continue
            apiCalls = self.resultCalls(self.childValue(execution, 'loggedList', ()))
            syscalls = self.resultCalls(self.childValue(execution, 'logged_syscalls', ()))
            urls = self.childValue(execution, 'logged_URLs', ())
            dns = self.childValue(execution, 'logged_DNS', ())
            artifacts = self.collectArtifacts(self.childValue(execution, 'art', None), self.childValue(execution, 'paramValues', ()))
            artifactData = self.artifactRecords(artifacts)
            console = self.consoleText(getattr(process, 'em', None))
            defaults = dict(self.childValue(execution, 'logged_defaults', {}) or {})
            if not (apiCalls or syscalls or artifactData or urls or dns or console or defaults):
                continue
            label = str(process.processInfo.getName()) + ' (PID ' + str(processId) + ')'
            result[label] = {'apis': self.callRecords(apiCalls), 'syscalls': self.callRecords(syscalls, syscall=True), 'artifacts': artifactData, 'network': self.networkRecords(urls, dns), 'consoleOutput': console, 'hookDefaults': defaults}
            self.childTextSources.append({'label': label, 'apis': apiCalls, 'syscalls': syscalls, 'artifacts': artifacts, 'urls': urls, 'dns': dns, 'em': getattr(process, 'em', None) or primaryEm, 'console': console, 'hookDefaults': defaults})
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
        artifacts = copy.deepcopy(artifacts)
        self.textSources = {'em': em, 'apis': apiCalls, 'syscalls': syscalls, 'artifacts': artifacts, 'urls': urls, 'dns': dns}
        self.data = self.jsonValue({'sample': self.sample, 'apis': self.callRecords(apiCalls), 'syscalls': self.callRecords(syscalls, syscall=True), 'artifacts': self.artifactRecords(artifacts), 'network': self.networkRecords(urls, dns), 'consoleOutput': self.consoleText(em), 'coverage': {}, 'hookDefaults': dict(excludedNames) if hasattr(excludedNames, 'items') else {}, 'childProcesses': self.childRecords(processes, em), 'binaryArtifacts': self.binaryRecords(captures), 'classifications': self.classificationRecords(events, classifier)})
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

    def summaryTextParts(self, apiCalls, syscalls, artifacts, urls, dns, em, excludedNames=(), console=None, apiConsole=False):
        if apiConsole:
            yield self.printer.apisConsoleOut(self.verbose, *self.callColumns(self.resultCalls(apiCalls)), em=em), True
        else:
            yield self.printer.apisOut(self.verbose, *self.callColumns(self.resultCalls(apiCalls))), True
        if syscalls:
            yield self.printer.syscallsOut(self.verbose, *self.callColumns(self.resultCalls(syscalls)), em), True
        if artifacts is not None:
            yield self.artifactText(artifacts), True
        yield '*** CONSOLE OUTPUT ***\n' + (self.consoleText(em) if console is None else console), False
        yield self.printer.urlsOut(urls), False
        yield self.printer.dnsOut(self.deduplicateDns(dns), recordLimit=None, textLimit=None), False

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
            line = cls.displayValue(call['name']) + ' @ ' + cls.displayValue(call['address'])
            if call.get('syscallId') is not None:
                line += ' [' + cls.displayValue(call['syscallId']) + ']'
            yield line + '\n'
            yield from cls.parameterLines(call['parameters'])
            if isinstance(call['returnValue'], (dict, list)):
                yield '  Return (' + cls.displayValue(call['returnType']) + '):\n'
                yield from cls.valueLines(call['returnValue'], '    ')
            else:
                yield '  Return (' + cls.displayValue(call['returnType']) + '): ' + cls.displayValue(call['returnValue']) + '\n'

    def artifactText(self, artifacts):
        text = self.cleanText(self.printer.artifactsOut((), includeDlls=False, artifacts=artifacts))
        return re.sub(r'\n+(?=\*{2,} [^\n]+ \*{2,}[ \t]*(?:\n|$))', '\n\n', text)


    def resultTextSections(self, apiConsole=False):
        source = self.textSources
        yield from self.summaryTextParts(source['apis'], source['syscalls'], source['artifacts'], source['urls'], source['dns'], source['em'], apiConsole=apiConsole)
        yield '*** HOOK DEFAULTS ***\n' + ('\n'.join(f'{name}: {count}' for name, count in self.data['hookDefaults'].items()) or 'None'), False
        yield '*** Sample ***\n\n' + ''.join(self.valueLines({key: value for key, value in self.data['sample'].items() if key != 'sections'})), True
        yield '*** Section Hashes ***\n\n' + ''.join(self.valueLines(self.data['sample']['sections'])), True
        if self.childTextSources:
            yield '*** Child Processes ***', True
            for child in self.childTextSources:
                yield child['label'], False
                yield from self.summaryTextParts(child['apis'], child['syscalls'], child['artifacts'], child['urls'], child['dns'], child['em'], console=child['console'], apiConsole=apiConsole)
                yield '*** HOOK DEFAULTS ***\n' + ('\n'.join(f'{name}: {count}' for name, count in child['hookDefaults'].items()) or 'None'), False
        else:
            yield '*** Child Processes ***\n\nNone', True
        yield '*** Binary Artifacts ***\n\n' + ''.join(self.valueLines(self.data['binaryArtifacts'])), True
        classifications = self.data['classifications']
        yield '*** Execution Classifications ***\n\n' + (''.join(self.valueLines(classifications)) if classifications['findings'] else 'None'), True


    def textParts(self, apiConsole=False):
        first = True
        headings = {'************* APIs *************': '*** APIs ***', '************* Syscalls *************': '*** Syscalls ***', '************* Artifacts *************': '*** Artifacts ***'}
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


    def save(self):
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        stem = self.appName + '_' + stamp
        appDirectory = self.reportRoot / self.appName
        jsonPath = appDirectory / '.json' / (stem + '.json')
        textPath = appDirectory / (stem + '.txt')
        self.atomicWrite(jsonPath, self.jsonParts())
        self.atomicWrite(textPath, self.textParts())
        self.atomicWrite(self.reportRoot / 'default' / 'default.txt', self.fileChunks(textPath))
        self.atomicWrite(self.reportRoot / 'default' / 'default.json', self.fileChunks(jsonPath))
        return {'json': jsonPath, 'text': textPath}

    def printText(self):
        for part in self.textParts(apiConsole=True):
            print(part, end='')

    def jsonParts(self):
        encoder = json.JSONEncoder(indent=2, ensure_ascii=True, allow_nan=False)
        for part in encoder.iterencode(self.data):
            yield part.replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
        yield '\n'

    @staticmethod
    def fileChunks(path):
        with open(path, 'rb') as source:
            while True:
                block = source.read(1024 * 1024)
                if not block:
                    break
                yield block

    @staticmethod
    def atomicWrite(path, parts):
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', suffix='.tmp', dir=str(path.parent))
        try:
            with os.fdopen(descriptor, 'wb') as destination:
                for part in parts:
                    destination.write(part.encode('utf-8') if isinstance(part, str) else part)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
