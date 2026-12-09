import colorama
import textwrap3
from beast.beast.helper.variable import Variables
import json

colorama.init()

class PrintingOutput:
    def __init__(self):
        self.txtOut = ""
        
        self.red ='\u001b[31;1m'
        self.gre = '\u001b[32;1m'
        self.yel = '\u001b[33;1m'
        self.blu = '\u001b[34;1m'
        self.mag = '\u001b[35;1m'
        self.cya = '\u001b[36;1m'
        self.whi = '\u001b[37m'
        self.res = '\u001b[0m'
        self.res2 = '\u001b[0m'



    def colors(self):
        #keep
        red ='\u001b[31;1m'
        gre = '\u001b[32;1m'
        yel = '\u001b[33;1m'
        blu = '\u001b[34;1m'
        mag = '\u001b[35;1m'
        cya = '\u001b[36;1m'
        whi = '\u001b[37m'
        res = '\u001b[0m'
        res2 = '\u001b[0m'

        return red,gre,yel,blu,mag,cya,whi,res,res2

#####################
#######  TEXT  ######
#####################
    def apisConsoleOut(self, emulation_verbose, api_names, api_params_values, api_params_types, api_params_names, api_address, ret_values, ret_type, api_bruteforce, syscallID, em=None):
        from .emuHelpers import ApiConsoleTrace

        if em is None:
            em = Variables().emu
        settings = getattr(em, 'apiTraceSettings', None) or {}
        if not api_names or settings.get('suppressCallsOutput', False):
            return ''
        columns = (api_names, api_params_values, api_params_types, api_params_names, api_address, ret_values, ret_type, api_bruteforce, syscallID)
        from ..DLLs.emu_helpers.emuSubsystems import NoisyApis
        visible = [i for i, name in enumerate(api_names) if NoisyApis.consoleVisible(name, ret_values[i], settings)]
        if not visible:
            return ''
        if not settings.get('suppress', True):
            return self.apisOut(emulation_verbose, *([column[i] if i < len(column) else 0 for i in visible] for column in columns))
        header = self.apisOut(emulation_verbose, *([] for column in columns))

        def renderCall(index):
            values = ([column[index]] if len(column) > index else [0] for column in columns)
            text = self.apisOut(emulation_verbose, *values)
            return text[len(header):] if text.startswith(header) else text

        trace = ApiConsoleTrace(dict(settings, console=True), renderCall, getattr(em, 'pid', None))
        for index in visible:
            name = api_names[index]
            call = trace.begin(index, name, '', noisy=name in NoisyApis.names)
            if call is not None:
                trace.end(call, None)
        trace.finish()
        return header + ''.join(trace.parts) if trace.parts else ''

    def callsOut(self, verbose, calls, em, console=False):
        settings = getattr(em, 'apiTraceSettings', None) or {}
        if console and settings.get('suppressCallsOutput', False):
            return ''
        if not calls and not console:
            return ''
        from .emuHelpers import ApiConsoleTrace
        from ..DLLs.hookAPIs import NoisyApis

        def render(index):
            _, kind, call = calls[index]
            return self.callRow(verbose, kind, call, em, console=console)

        if console:
            visible = getattr(NoisyApis, 'consoleVisible', None)
            trace = ApiConsoleTrace(dict(settings, console=True), render, getattr(em, 'pid', None))
            for index, event in enumerate(calls):
                _, kind, call = event
                name = call[0]
                if kind == 'WinAPI' and visible and not visible(name, call[2], settings):
                    continue
                event = trace.begin(index, name, kind, noisy=kind == 'WinAPI' and name in NoisyApis.names)
                if event is not None:
                    trace.end(event, None)
            trace.finish()
            parts = trace.parts
            if not parts:
                parts = ['All recorded calls were filtered from this summary.\n' if calls else 'No calls recorded for this process.\n']
        else:
            parts = [render(index) for index in range(len(calls))]
        if not parts:
            return ''
        return self.mag + '\n************* Calls *************\n\n' + self.res + ''.join(parts)

    @staticmethod
    def callStatus(result, void):
        if getattr(result, 'callState', None):
            return str(result)
        if void and result == 'PENDING':
            return 'pending'
        return None

    def callRow(self, verbose, kind, call, em, console=False):
        name, address, result, resultType, values, types, names, bruteForced = call[:8]
        if console:
            name = name.removesuffix(' (shared export)')
        prefix = self.gre + address + self.res + ' '
        if getattr(call, 'mfcGuestEntry', False) and not types and not console:
            return self.yel + name + self.res + '\n'
        if kind == 'Syscall':
            prefix += self.blu + 'Syscall' + self.res + ' '
        prefix += self.yel + name + self.res
        params = [typ + ' ' + key for typ, key in zip(types, names)]
        if not verbose and params and values and 'CRITICAL_SECTION' in types[0]:
            value = values[0]
            if isinstance(value, (list, tuple)):
                value = value[3] if len(value) == 4 else None
            if isinstance(value, int) or isinstance(value, str) and value.isdecimal():
                value = hex(int(value))
            if isinstance(value, str):
                params[0] += '=' + value
        signature = ', '.join(params).replace(',', self.cya + ',' + self.res)
        entry = prefix + self.cya + '(' + self.res + signature + self.cya + ')' + self.res
        if getattr(call, 'returnOnly', False):
            if verbose:
                return entry + '\n' + ''.join(f'\t{self.cya}{typ} {key}:{self.res} {value}\n' for typ, key, value in zip(types, names, values))
            return entry + '\n'
        void = resultType.strip().casefold() == 'void'
        status = self.callStatus(result, void)
        returned = None if void or status or (console and result is None) else resultType + ' ' + str(result)
        if returned is not None and getattr(call, 'winsockError', None) is not None:
            returned += ' (Winsock error ' + str(call.winsockError) + ')'
        service = f'{self.red}EAX:{self.res} {call[8]:#x}' if kind == 'Syscall' else ''
        gateNote = ''
        if getattr(call, 'heavens_gate', False):
            gateNote = "\tExecuted via Heaven's Gate\n"
            if console:
                gateNote = self.gre + gateNote.rstrip('\n') + self.res + '\n'
        if not verbose:
            suffix = '  ' + service if service else ''
            if void or status:
                return entry + ('  Status: ' + status if status else '') + suffix + '\n' + gateNote
            return entry + ' ' + self.cya + 'Ret: ' + self.res + self.red + returned + self.res + suffix + '\n' + gateNote
        parts = [textwrap3.fill(entry, width=150, break_long_words=False) + '\n']
        if gateNote:
            parts.append(gateNote)
        if any(isinstance(value, (tuple, list, dict)) for value in values):
            parts.append(self.printTuples(values, types, names, returned))
        else:
            parts.extend(f'\t{self.cya}{typ} {key}:{self.res} {value}\n' for typ, key, value in zip(types, names, values))
            if returned is not None:
                parts.append(f'\t{self.red}Return:{self.res} {returned}\n')
        if status:
            parts.append('\tStatus: ' + status + '\n')
        if service:
            parts.append('\t' + service + '\n')
        if bruteForced:
            parts.append('\t' + self.whi + 'Brute-forced' + self.res + '\n')
        parts.append('\n')
        return ''.join(parts)

    def structuredItems(self, values, depth):
        text = ''
        red, gre, yel, blu, mag, cya, whi, res, res2 = self.colors()
        entries = values.items() if isinstance(values, dict) else enumerate(values)
        for name, value in entries:
            label = str(name) if isinstance(values, dict) else '[' + str(name) + ']'
            if self.isStructure(value):
                text += ('\t' * depth) + cya + label + ':' + res + '\n'
                text += self.structureFields(value, depth + 1)
            elif isinstance(value, (list, tuple, dict)):
                text += ('\t' * depth) + cya + label + ':' + res + '\n'
                text += self.structuredItems(value, depth + 1)
            else:
                text += ('\t' * depth) + '{} {}\n'.format(gre + label + ':' + res, value)
        return text


    def urlsOut(self, entries):
        return '\n*** Logged URLs ***\n' + ''.join(apiName + ' -> ' + repr(address) + '\n' for address, apiName in entries)

    def dnsOut(self, entries, recordLimit=4, textLimit=240, showSource=False):
        text = '\n*** DNS ***\n'
        if not entries:
            return text + 'No DNS lookups recorded.\n'
        for entryIndex, entry in enumerate(entries, 1):
            mode = f"mode={entry['mode']} | " if showSource and 'mode' in entry else ''
            count = f" | calls={entry['count']}" if showSource and 'count' in entry else ''
            text += f"{entryIndex}. {entry['api']} | {mode}API status={entry['status']} ({entry['statusCode']}){count}\n"
            for query in entry['queries']:
                parts = []
                for record in query['records'][:recordLimit]:
                    value = json.dumps(record['value'], ensure_ascii=True)
                    if textLimit is not None and len(value) > textLimit:
                        value = value[:textLimit - 3] + '...'
                    parts.append(f'{record["type"]}={value} TTL={record["ttl"]}')
                if recordLimit is not None and len(query['records']) > recordLimit:
                    parts.append(f'+{len(query["records"]) - recordLimit} more records')
                detail = ('\n        ' if recordLimit is None else '; ').join(parts) or 'no records'
                if query['error'] is not None:
                    detail = json.dumps(query['error'], ensure_ascii=True)
                if textLimit is not None and len(detail) > textLimit:
                    detail = detail[:textLimit - 3] + '...'
                name = json.dumps(query['name'], ensure_ascii=True)
                if textLimit is not None and len(name) > textLimit:
                    name = name[:textLimit - 3] + '...'
                separator = '\n        ' if recordLimit is None and parts and query['error'] is None else ' | '
                source = f'source={query.get("source") or "n/a"} | ' if showSource else ''
                text += f'    {name} [{query["type"]}] | {source}{query["status"]} ({query["statusCode"]}){separator}{detail}\n'
            text += '\n'
        return text



    def apisOut(self,emulation_verbose,api_names, api_params_values, api_params_types, api_params_names, api_address, ret_values, ret_type, api_bruteforce, syscallID):
        text_output = ""

        red,gre,yel,blu,mag,cya,whi,res,res2 = self.colors()

        text_output += mag + "\n************* APIs *************\n\n" + res
            # no_colors_out += "\n************* APIs *************\n\n"

        verbose_mode = emulation_verbose
        t = 0
        for eachApi in api_names:
            tuple_flag = 0
            apName = api_names[t]
            offset = api_address[t]
            pType = api_params_types[t]
            pName = api_params_names[t]
            TypeBundle = []
            retVal = ret_values[t]
            retType = ret_type[t]
            paramVal = api_params_values[t]
            paramVal_tuple = api_params_values[t]
            aBruteForce = api_bruteforce[t]
            # print(paramVal)
            for potentialTuple in paramVal:
                if isinstance(potentialTuple, (tuple, list, dict)):
                    # print("is a tuple")
                    # print(potentialTuple)
                    tuple_flag = 1
                    

            # DLL = dll_name[t]
            for v, typ in zip(pType, pName):
                TypeBundle.append(v + " " + typ)
            if not verbose_mode and TypeBundle and paramVal and 'CRITICAL_SECTION' in pType[0]:
                section = paramVal[0]
                if isinstance(section, (list, tuple)):
                    section = section[3] if len(section) == 4 else None
                if isinstance(section, int) or isinstance(section, str) and section.isdecimal():
                    section = hex(int(section))
                if isinstance(section, str):
                    TypeBundle[0] += '=' + section
            joinedBund = ', '.join(TypeBundle)
            try:
                joinedBund= (textwrap3.fill(joinedBund, width=150, break_long_words=False))
            except:
                pass
            joinedBundclr = joinedBund.replace(",", cya + "," + res)
            void = retType.strip().casefold() == 'void'
            status = self.callStatus(retVal, void)
            retBundle = None if void or status else retType + " " + retVal

            if verbose_mode:
                temp = '{} {}{}\n'.format(gre + offset + res, yel + apName + res,
                                                cya + "(" + res + joinedBundclr + cya + ")" + res)  # Example: WinExec(LPCSTR lpCmdLine, UINT uCmdShow)
                text_output+= (textwrap3.fill(temp, width=150, break_long_words=False))
                text_output+="\n"

            elif void or status:
                suffix = '  Status: ' + status if status else ''
                text_output += '{} {}{}{}\n'.format(gre + offset + res, yel + apName + res, cya + '(' + res + joinedBundclr + cya + ')' + res, suffix)
            else:
                text_output += '{} {}{} {}{}\n'.format(gre + offset + res, yel + apName + res,
                                                    cya + "(" + res + joinedBundclr + cya + ")" + res,
                                                    cya + "Ret: " + res,
                                                    red + retBundle + res)  # Example: WinExec(LPCSTR lpCmdLine, UINT uCmdShow)

            if status and verbose_mode:
                text_output += "\tStatus: " + status + "\n"
            t += 1
            if verbose_mode:
                if (tuple_flag == 1):
                    text_output += self.printTuples(paramVal,pType,pName,retBundle)
                else:
                    for ptyp, pname, pval in zip(pType, pName, paramVal):
                        text_output += '\t{} {} {}\n'.format(cya + ptyp, pname + ":" + res, pval)
                    if retBundle is not None:
                        text_output += "\t{} {}\n".format(red + "Return:" + res, retBundle)
                if aBruteForce:
                    text_output += "\t{}\n\n".format(whi + "Brute-forced" + res, )
                else:
                    text_output += "\n"

                # no_colors_out += "\t{} {}\n\n".format( "Return:", retVal)

                    
        return text_output


    def syscallsOut(self,emulation_verbose,syscall_names, syscall_params_values, syscall_params_types, syscall_params_names, syscall_address, ret_values, ret_type, syscall_bruteforce, syscallID,em):
        text_output = ""

        red,gre,yel,blu,mag,cya,whi,res,res2 = self.colors()
        
        text_output += mag + "\n************* Syscalls *************\n\n" + res
        verbose_mode = emulation_verbose
        t = 0
        for eachApi in syscall_names:
            apName = syscall_names[t]
            offset = syscall_address[t]
            pType = syscall_params_types[t]
            pName = syscall_params_names[t]
            TypeBundle = []
            retVal = ret_values[t]
            retType = ret_type[t]
            paramVal = syscall_params_values[t]
            sBruteForce = syscall_bruteforce[t]
            sid = syscallID[t]
            # DLL = dll_name[t]
            tuple_flag = 0
            for potentialTuple in paramVal:
                if isinstance(potentialTuple, (tuple, list, dict)):
                    # print("is a tuple")
                    # print(potentialTuple)
                    tuple_flag = 1
            for v, typ in zip(pType, pName):
                TypeBundle.append(v + " " + typ)
            joinedBund = ', '.join(TypeBundle)
            joinedBundclr = joinedBund.replace(",", cya + "," + res)
            void = retType.strip().casefold() == 'void'
            pending = void and retVal == 'PENDING'
            retBundle = None if void else retType + " " + retVal

            if verbose_mode:
                text_output += '{} {}{}\n'.format(gre + offset + res, yel + apName + res,
                                                    cya + "(" + res + joinedBundclr + cya + ")" + res)  # Example: WinExec(LPCSTR lpCmdLine, UINT uCmdShow)
            elif void:
                text_output += '{} {}{}\n'.format(gre + offset + res, yel + apName + res, cya + '(' + res + joinedBundclr + cya + ')' + res)
            else:
                text_output += '{} {}{} {}{}\n'.format(gre + offset + res, yel + apName + res,
                                                    cya + "(" + res + joinedBundclr + cya + ")" + res,
                                                    cya + "Ret: " + res,
                                                    red + retBundle + res)  # Example: WinExec(LPCSTR lpCmdLine, UINT uCmdShow)

            if pending:
                text_output += "\tStatus: pending\n"
            t += 1
            if verbose_mode:
                if (tuple_flag == 1):
                    text_output += self.printTuples(paramVal,pType,pName,retBundle)
                else:
                    for ptyp, pname, pval in zip(pType, pName, paramVal):
                        text_output += '\t{} {} {}\n'.format(cya + ptyp, pname + ":" + res, pval)
                    if retBundle is not None:
                        text_output += "\t{} {}\n".format(red + "Return:" + res, retBundle)
                text_output += "\t{} {} - ({}, SP {})\n".format(red + "EAX: " + res, hex(sid) + res, em.winVersion + res, em.winSP + res)
                if sBruteForce:
                    text_output += "\t{}\n\n".format(whi + "Brute-forced" + res, )
                else:
                    text_output += "\n"

        return text_output


    @staticmethod
    def artifactRows(entries, multiline, separator=' : ', web=False):
        rows = set()
        for entry in entries:
            if isinstance(entry, (tuple, list)):
                values = [str(value) for value in entry]
                if web and values:
                    row = values[0] + ''.join(' [' + value + ']' for value in values[1:])
                else:
                    row = separator.join(values)
            else:
                row = str(entry)
            if row:
                rows.add(row)
        ordered = sorted(rows, key=lambda row: (row.casefold(), row))
        if multiline and ordered:
            return '\n' + '\n'.join(ordered) + '\n'
        return ', '.join(ordered)

    def artifactsOut(self, logged_dlls, includeDlls=True, artifacts=None, omitEmpty=False, includeProcessActivity=True, em=None):
        var = Variables()
        art = var.art if artifacts is None else artifacts
        emulation_multiline = var.emulation_multiline
        dlls = ''
        if includeDlls and (logged_dlls or not omitEmpty):
            dlls = self.mag + "\n************* DLLs *************\n" + self.res
            dlls += "{}{:<18} {}\n".format(self.cya + "DLLs" + self.res, "", self.artifactRows(logged_dlls, emulation_multiline))
        text_output = ''
        emu_correlation_list = self.artifactRows(art.correlation, emulation_multiline, ' -> ')
        emu_path_list = self.artifactRows(art.path_artifacts, emulation_multiline)
        emu_pathMove_list = self.artifactRows(art.path_move, emulation_multiline, ' -> ')
        emu_pathCopy_list = self.artifactRows(art.path_copy, emulation_multiline, ' -> ')
        emu_filesMisc_list = self.artifactRows(art.file_artifacts, emulation_multiline)
        emu_filesCreate_list = self.artifactRows(art.files_create, emulation_multiline)
        emu_filesWrite_list = self.artifactRows(self.fileTransferLines(art, True), emulation_multiline)
        emu_filesDelete_list = self.artifactRows(art.files_delete, emulation_multiline)
        emu_filesAccess_list = self.artifactRows(self.fileTransferLines(art, False), emulation_multiline)
        emu_filesCopy_list = self.artifactRows(art.files_copy, emulation_multiline, ' -> ')
        emu_filesMoved_list = self.artifactRows(art.files_move, emulation_multiline, ' -> ')
        emu_filesHashes_list = self.artifactRows(art.files_hashes, emulation_multiline)
        commandLines = art.commandLine_artifacts
        em = var.emu if em is None else em
        owner = getattr(em, 'process', None) or em
        journal = getattr(owner, 'shellCommandJournal', None)
        multilineCommands = emulation_multiline
        if omitEmpty:
            if journal and commandLines:
                savedCommands = {row.get('commandLine', row['arguments']) for row in journal['events'] if row['kind'] == 'command'}
                commandLines = [] if journal['omittedCount'] else [line for line in commandLines if line not in savedCommands]
        else:
            texts = getattr(art, 'savedCommandTexts', None)
            if texts is None and journal:
                from .finalResults import BeastResults
                texts = BeastResults.commandTexts(journal['events'])
            if texts:
                commandLines = [*commandLines, *texts]
                multilineCommands = True
        emu_commandline_list = self.artifactRows(commandLines, multilineCommands)
        emu_webArtifacts_list = self.artifactRows(art.webRecords(), emulation_multiline, web=True)
        emu_exe_dll_list = self.artifactRows(art.exe_dll_artifacts, emulation_multiline)
        emu_registry_list = self.artifactRows(art.registry_misc, emulation_multiline, ' : ')
        emu_registry_add_list = self.artifactRows(art.registry_add_keys, emulation_multiline)
        emu_registry_edit_list = self.artifactRows(art.registry_edit_keys, emulation_multiline, ' | ')
        emu_registry_delete_list = self.artifactRows(art.registry_delete_keys, emulation_multiline, ' | ')
        emu_registry_persistence_list = self.artifactRows(art.registry_persistence, emulation_multiline)
        emu_registry_credentials_list = self.artifactRows(art.registry_credentials, emulation_multiline)
        emu_registry_discovery_list = self.artifactRows(art.registry_discovery, emulation_multiline)
        emu_registry_hkcr_list = self.artifactRows(art.reg_HKCR, emulation_multiline)
        emu_registry_hkcu_list = self.artifactRows(art.reg_HKCU, emulation_multiline)
        emu_registry_hklm_list = self.artifactRows(art.reg_HKLM, emulation_multiline)
        emu_registry_hku_list = self.artifactRows(art.reg_HKU, emulation_multiline)
        emu_registry_hkcc_list = self.artifactRows(art.reg_HKCC, emulation_multiline)
        services = getattr(art, 'service_activity', ())
        if services:
            from ..processServices import ServiceActivity
            text_output += self.cya + "*** Service Activity ***" + self.res + "\n"
            text_output += "\n".join(ServiceActivity.text(row) for row in services) + "\n"
        activity = art.processRecords() if includeProcessActivity else ()
        if activity:
            from ..DLLs.emu_helpers.sharem_artifacts import ProcessActivity
            text_output += self.cya + "*** Process Activity ***" + self.res + "\n"
            text_output += "\n".join(ProcessActivity.text(row) for row in activity) + "\n"
        #correlation
        if len(art.correlation) > 0:
            text_output += "{}{:<8} {}\n".format(self.cya + "*** Correlations ***" + self.res,"", emu_correlation_list)

        #paths
        text_output += self.Ppaths(art,emu_path_list,emu_pathCopy_list,emu_pathMove_list)

        # files 
        text_output += self.Pfiles(art,emu_filesCreate_list,emu_filesWrite_list,emu_filesDelete_list,emu_filesAccess_list,emu_filesCopy_list,emu_filesMoved_list,emu_filesMisc_list,emu_filesHashes_list)
        changes = getattr(art, 'metadata_changes', ())
        if changes:
            rows = [f'{path} ({kind}) {field}: {before} -> {after}' for path, kind, field, before, after in sorted(set(changes))]
            text_output += self.cya + "*** File and Directory Metadata ***" + self.res + "\n"
            text_output += ("\n" if emulation_multiline else ", ").join(rows) + "\n"
        transactions = art.reportFileTransactions()
        if transactions:
            text_output += self.cya + "*** File Transactions ***" + self.res + "\n"
            for tx in transactions:
                description = ' ' + tx['description'] if tx['description'] else ''
                reason = ' (' + tx['reason'] + ')' if tx.get('reason') else ''
                text_output += f"{tx['id']}{description}  {tx['outcome']}{reason}\n"
                rows = []
                for entry in tx['operations']:
                    detail = entry['operation'] + ' ' + entry['path']
                    if 'destination' in entry:
                        detail += ' -> ' + entry['destination']
                    elif 'bytes' in entry:
                        byteUnit = 'byte' if entry['bytes'] == 1 else 'bytes'
                        operationUnit = 'operation' if entry['count'] == 1 else 'operations'
                        detail += f" ({entry['bytes']} {byteUnit}, {entry['count']} {operationUnit})"
                    elif 'before' in entry:
                        detail += f" {entry.get('field', 'size')} {entry['before']} -> {entry['after']}"
                    rows.append(detail)
                if rows:
                    text_output += ('\n' if emulation_multiline else ', ').join(rows) + '\n'
        # commandline artifacts
        if commandLines:
            text_output += "{}{:<8} {}\n".format(self.cya + "*** Command Line ***" + self.res,"", emu_commandline_list)
        #web
        if emu_webArtifacts_list:
            text_output += "{}{:<13} {}\n".format(self.cya + "*** Web ***" + self.res,"", emu_webArtifacts_list)
        for activity in (art.identity_activity, art.desktop_activity):
            for name, title in activity.titles.items():
                if activity.groups.get(name):
                    text_output += self.cya + '*** ' + title + ' ***' + self.res + '\n'
                    text_output += '\n'.join(activity.text(row) for row in activity.groups[name]) + '\n'
        if art.network_activity.events:
            text_output += self.cya + "*** Network Activity ***" + self.res + "\n"
            text_output += "\n".join(art.network_activity.text(row) for row in art.network_activity.events) + "\n"
        #exe dlls
        if art.exe_dll_artifacts:
            text_output += "{}{:<8} {}\n".format(self.cya + "*** EXE / DLLs ***" + self.res,"", emu_exe_dll_list)
        
        # registry
        text_output += self.Pregistry(art,emu_registry_add_list,emu_registry_edit_list,emu_registry_delete_list,emu_registry_persistence_list,emu_registry_credentials_list,emu_registry_discovery_list,emu_registry_hkcr_list,emu_registry_hkcu_list,emu_registry_hklm_list,emu_registry_hku_list,emu_registry_hkcc_list,emu_registry_list)

        if text_output or not omitEmpty:
            return dlls + self.mag + "\n************* Artifacts *************\n" + self.res + text_output
        return dlls



#####################
####  Artifacts  ####
#####################

    def Ppaths(self,art,emu_path_list,emu_pathCopy_list,emu_pathMove_list):
        text_output = ''

        if (len(art.path_artifacts) > 0 or len(art.path_copy) > 0 or len(art.path_move) > 0 or getattr(art, 'directories_created', ()) or getattr(art, 'directories_removed', ())):
            text_output += "{}{:<9}\n".format(self.cya + "*** Paths ***" + self.res,"")
        for label, field in (('Directories Created', 'directories_created'), ('Directories Removed', 'directories_removed')):
            rows = sorted(set(getattr(art, field, ())))
            if rows:
                values = self.multiLine(rows) if Variables().emulation_multiline else ', '.join(rows)
                text_output += self.red + "** " + label + " **" + self.res + " " + values + "\n"
        if(len(art.path_copy) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Copy **" + self.res,"", emu_pathCopy_list)
        if(len(art.path_move) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Move **" + self.res,"", emu_pathMove_list)
        if(len(art.path_artifacts) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Misc **" + self.res,"", emu_path_list)  

        return text_output

    def fileTransferLines(self, art, writing):
        records = getattr(art, 'file_io', {})
        lines = []
        for path in sorted(set(art.files_write if writing else art.files_access)):
            row = records.get(path.casefold())
            count = row['writes' if writing else 'reads'] if row else 0
            if count:
                size = row['writtenBytes' if writing else 'readBytes']
                label = 'write' if writing else 'read'
                unit = 'byte' if size == 1 else 'bytes'
                lines.append(f"{path} ({size} {unit}, {count} {label}{'s' if count != 1 else ''})")
            else:
                lines.append(path)
        return lines

    def Pfiles(self,art,emu_filesCreate_list,emu_filesWrite_list,emu_filesDelete_list,emu_filesAccess_list,emu_filesCopy_list,emu_filesMoved_list,emu_filesMisc_list,emu_filesHashes_list):
        text_output = ""
        if(len(art.files_create) > 0 or len(art.files_write) > 0 or len(art.files_delete) > 0 or len(art.files_access) > 0 or len(art.files_copy) > 0 or len(art.files_move) > 0 or len(art.file_artifacts) > 0 or len(art.files_hashes) > 0 or getattr(art, 'files_links', ()) or getattr(art, 'file_resizes', ()) or getattr(art, 'mapped_writes', ())):
            text_output += "{}{:<9}\n".format(self.cya + "*** Files ***" + self.res,"")
        links = getattr(art, 'files_links', ())
        if links:
            rows = [source + ' -> ' + link for source, link in sorted(set(links))]
            values = self.multiLine(rows) if Variables().emulation_multiline else ', '.join(rows)
            text_output += self.red + "** Hard Links **" + self.res + " " + values + "\n"
        mapped = getattr(art, 'mapped_writes', {})
        resizes = getattr(art, 'file_resizes', ())
        if mapped or resizes:
            separator = "\n" if Variables().emulation_multiline else ", "
            if mapped:
                rows = []
                for key in sorted(mapped):
                    row = mapped[key]
                    rows.append(f"{row['path']} offset {row['offset']:#x}, {row['length']} bytes, flushes {row['flushes']}")
                text_output += self.red + "** Mapped Writeback **" + self.res + " " + separator.join(rows) + "\n"
            if resizes:
                rows = [f"{row['path']} {row['before']} -> {row['after']} bytes ({row['operation']})" for row in resizes]
                text_output += self.red + "** Resized **" + self.res + " " + separator.join(rows) + "\n"
        if(len(art.files_hashes) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Hashes **" + self.res,"", emu_filesHashes_list) 
        if(len(art.files_create) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Create **" + self.res,"", emu_filesCreate_list)
        if(len(art.files_write) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Written **" + self.res,"", emu_filesWrite_list)
        if(len(art.files_delete) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Delete **" + self.res,"", emu_filesDelete_list)
        if(len(art.files_access) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Read **" + self.res,"", emu_filesAccess_list)
        if(len(art.files_copy) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Copy **" + self.res,"", emu_filesCopy_list)
        if(len(art.files_move) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Move **" + self.res,"", emu_filesMoved_list)    
        if(len(art.file_artifacts) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Misc **" + self.res,"", emu_filesMisc_list) 

        return text_output


    def Pregistry(self,art,emu_registry_add_list,emu_registry_edit_list,emu_registry_delete_list,emu_registry_persistence_list,emu_registry_credentials_list,emu_registry_discovery_list,emu_registry_hkcr_list,emu_registry_hkcu_list,emu_registry_hklm_list,emu_registry_hku_list,emu_registry_hkcc_list,emu_registry_list):
        text_output = ""
        from ..DLLs.emu_helpers.sharem_artifacts import RegistryArtifacts
        txRows = getattr(art, 'registry_transactions', {})
        if txRows:
            text_output += self.cya + '*** Registry Transactions ***' + self.res + '\n'
            for row in txRows.values():
                reason = ' (' + row['reason'] + ')' if 'reason' in row else ''
                text_output += f"{row['id']} {row['description']} {row['outcome']}{reason}\n"
                for pending in row.get('pending', ()):
                    text_output += '  ' + RegistryArtifacts.display(pending) + '\n'
        activity = getattr(art, 'registry_activity', {})
        if activity:
            text_output += self.cya + '*** Registry Activity ***' + self.res + '\n'
            text_output += '\n'.join(RegistryArtifacts.display(row) for row in activity.values()) + '\n'
        ####### Registry Actiions #########
        if (len(art.registry_add_keys) > 0 or len(art.registry_edit_keys) > 0 or len(art.registry_delete_keys) > 0):
            text_output += "{}{:<9}\n".format(self.cya + "*** Registry Actions ***" + self.res,"")
        if len(art.registry_add_keys) > 0:
            text_output += "{}{:<9} {}\n".format(self.red + "** Add **" + self.res,"", emu_registry_add_list)
        if len(art.registry_edit_keys) > 0:
            text_output += "{}{:<9} {}\n".format(self.red + "** Edit **" + self.res,"", emu_registry_edit_list)
        if len(art.registry_delete_keys) > 0:
            text_output += "{}{:<9} {}\n".format(self.red + "** Delete **" + self.res,"", emu_registry_delete_list)

        ####### Registry Techniques #########
        if (len(art.registry_persistence) > 0 or len(art.registry_credentials) > 0 or len(art.registry_discovery) > 0):
            text_output += "{}{:<9}\n".format(self.cya + "*** Registry Techniques ***" + self.res,"")
        if (len(art.registry_persistence) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Persistence **" + self.res,"", emu_registry_persistence_list)
        if (len(art.registry_credentials) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Credentials **" + self.res,"", emu_registry_credentials_list)
        if (len(art.registry_discovery) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Discovery **" + self.res,"", emu_registry_discovery_list)

        ####### Registry Hierarchy #########
        if(len(art.reg_HKCR) > 0 or len(art.reg_HKCU) > 0 or len(art.reg_HKLM) > 0 or len(art.reg_HKU) > 0 or len(art.reg_HKCC) > 0):
            text_output += "{}{:<9}\n".format(self.cya + "*** Registry Hierarchy ***" + self.res,"")
        if(len(art.reg_HKCR) > 0 ):
            text_output += "{}{:<9} {}\n".format(self.red + "** HKEY_Classes_Root **" + self.res,"", emu_registry_hkcr_list)
        if(len(art.reg_HKCU) > 0 ):
            text_output += "{}{:<9} {}\n".format(self.red + "** HKEY_Current_User **" + self.res,"", emu_registry_hkcu_list)
        if(len(art.reg_HKLM) > 0 ):
            text_output += "{}{:<9} {}\n".format(self.red + "** HKEY_Local_Machine **" + self.res,"", emu_registry_hklm_list)
        if(len(art.reg_HKU) > 0 ):
            text_output += "{}{:<9} {}\n".format(self.red + "** HKEY_Users **" + self.res,"", emu_registry_hku_list)
        if(len(art.reg_HKCC) > 0 ):
            text_output += "{}{:<9} {}\n".format(self.red + "** HKEY_Current_Config **" + self.res,"", emu_registry_hkcc_list)

        ####### Registry Miscellaneous #########
        if len(art.registry_misc) > 0:
            text_output += "{}{:<9} {}\n".format(self.cya + "*** Registry Miscellaneous ***" + self.res,"", emu_registry_list)

        return text_output

#####################
#####  Helpers  #####
#####################

    @staticmethod
    def isStructure(value):
        return isinstance(value, (tuple, list)) and len(value) in (3, 4) and all(isinstance(part, (tuple, list)) for part in value[:3]) and all(isinstance(item, str) for item in value[0]) and all(isinstance(item, str) for item in value[1])


    def printTuples(self, paramVal, pType, pName, retBundle):
        text_output = ''
        red, gre, yel, blu, mag, cya, whi, res, res2 = self.colors()
        for ptyp, pname, pval in zip(pType, pName, paramVal):
            # if there is a structure
            if self.isStructure(pval):
                address = str(pval[3]) if len(pval) == 4 and 'CRITICAL_SECTION' in ptyp else ''
                text_output += '\t{} {} {}\n'.format(cya + ptyp, pname + ':', address)
                # prints the variables within the strucutes
                text_output += self.structureFields(pval, 2)
            elif isinstance(pval, (list, tuple, dict)):
                text_output += '\t{} {} \n'.format(cya + ptyp, pname + ':')
                text_output += self.structuredItems(pval, 2)
            else:
                #normal printing
                text_output += '\t{} {} {}\n'.format(cya + ptyp, pname + ':' + res, pval)
        if retBundle is not None:
            text_output += '\t{} {}\n'.format(red + 'Return:' + res, retBundle)
        return text_output

    def structureFields(self, structureValues, depth):
        text = ''
        red, gre, yel, blu, mag, cya, whi, res, res2 = self.colors()
        pTypes, pNames, pVals = structureValues[:3]
        for pType, pName, pValue in zip(pTypes, pNames, pVals):
            if self.isStructure(pValue):
                text += self.subStruct(pValue, pType, pName, depth)
            elif isinstance(pValue, (list, tuple, dict)):
                text += ('\t' * depth) + '{} {} \n'.format(cya + pType, pName + ':')
                text += self.structuredItems(pValue, depth + 1)
            else:
                text += ('\t' * depth) + '{} {} {}\n'.format(gre + pType, pName + ':' + res, pValue)
        return text


    def subStruct(self, structure_values, pType, pName, depth=2):
        red, gre, yel, blu, mag, cya, whi, res, res2 = self.colors()
        #structure name
        text_output = ('\t' * depth) + '{} {} \n'.format(cya + pType, pName + ':')
        text_output += self.structureFields(structure_values, depth + 1)
        return text_output

    def multiLine(self,artifact):
        if(len(artifact) > 0):
            emu_artifact_list = "\n"
            emu_artifact_list += "\n".join(artifact)
            emu_artifact_list += "\n"
            return emu_artifact_list


    def multiLineTuple(self,artifact,string:str):
        emu_artifact_list = ''
        if(len(artifact) > 0):
                for each in artifact:
                    if (type(each) == tuple):
                        p = 0
                        for o in each:
                            if p == 0:
                                emu_artifact_list += "\n"+o
                            else:
                                emu_artifact_list += string+o
                            p+=1
                    else:
                        emu_artifact_list += "\n"+each
        emu_artifact_list += "\n"
        return emu_artifact_list


    def multilineWeb(self,artifact):
        emu_artifact_list = ''
        if(len(artifact) > 0):
                for each in artifact:
                    if (type(each) == tuple):
                        p = 0
                        for o in each:
                            if p == 0:
                                emu_artifact_list += "\n"+o
                            else:
                                emu_artifact_list += " ["+str(o)+"]"
                            p+=1
                    else:
                        emu_artifact_list += "\n"+each
        emu_artifact_list += "\n"
        return emu_artifact_list


    def multiLineTransition(self,artifact):
        emu_artifact_list = ''
        if(len(artifact) > 0):
                for each in artifact:
                    if (type(each) == tuple):
                        p = 0
                        for o in each:
                            if p == 0:
                                emu_artifact_list += "\n"+o
                            else:
                                emu_artifact_list += " -> "+o
                            p+=1
                    else:
                        emu_artifact_list += "\n"+each
        emu_artifact_list += "\n"
        return emu_artifact_list


    def multiLineTupleRegistry(self,artifact):
        emu_artifact_list = ''
        if(len(artifact) > 0):
                for each in artifact:
                    if (type(each) == tuple):
                        p = 0
                        for o in each:
                            if p == 0:
                                emu_artifact_list += "\n"+str(o)
                            else:
                                emu_artifact_list += "\n\t"+str(o)
                            p+=1
                    else:
                        emu_artifact_list += "\n"+str(each)
                    emu_artifact_list += "\n"
        return emu_artifact_list




############################################################################################
############################            Documentation            ############################
############################################################################################
#    Generates the text and screen output for the main program. 