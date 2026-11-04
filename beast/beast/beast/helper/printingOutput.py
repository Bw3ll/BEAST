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
        if not settings.get('console', True):
            return ''
        columns = (api_names, api_params_values, api_params_types, api_params_names, api_address, ret_values, ret_type, api_bruteforce, syscallID)
        if not settings.get('suppress', True):
            return self.apisOut(emulation_verbose, *columns)
        header = self.apisOut(emulation_verbose, *([] for column in columns))

        def renderCall(index):
            values = ([column[index]] if len(column) > index else [0] for column in columns)
            text = self.apisOut(emulation_verbose, *values)
            return text[len(header):] if text.startswith(header) else text

        trace = ApiConsoleTrace(settings, renderCall, getattr(em, 'pid', None))
        for index, name in enumerate(api_names):
            call = trace.begin(index, name, '')
            if call is not None:
                trace.end(call, None)
        trace.finish()
        return header + ''.join(trace.parts)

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

    def dnsOut(self, entries, recordLimit=4, textLimit=240):
        text = '\n*** DNS ***\n'
        if not entries:
            return text + 'No DNS lookups recorded.\n'
        for entryIndex, entry in enumerate(entries, 1):
            text += f"{entryIndex}. {entry['api']} | API status={entry['status']} ({entry['statusCode']})\n"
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
                text += f'    {name} [{query["type"]}] | {query["status"]} ({query["statusCode"]}){separator}{detail}\n'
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
            joinedBund = ', '.join(TypeBundle)
            try:
                joinedBund= (textwrap3.fill(joinedBund, width=150, break_long_words=False))
            except:
                pass
            joinedBundclr = joinedBund.replace(",", cya + "," + res)
            retBundle = retType + " " + retVal

            if verbose_mode:
                temp = '{} {}{}\n'.format(gre + offset + res, yel + apName + res,
                                                cya + "(" + res + joinedBundclr + cya + ")" + res)  # Example: WinExec(LPCSTR lpCmdLine, UINT uCmdShow)
                text_output+= (textwrap3.fill(temp, width=150, break_long_words=False))
                text_output+="\n"

            else:
                text_output += '{} {}{} {}{}\n'.format(gre + offset + res, yel + apName + res,
                                                    cya + "(" + res + joinedBundclr + cya + ")" + res,
                                                    cya + "Ret: " + res,
                                                    red + retBundle + res)  # Example: WinExec(LPCSTR lpCmdLine, UINT uCmdShow)

            t += 1
            if verbose_mode:
                if (tuple_flag == 1):
                    text_output += self.printTuples(paramVal,pType,pName,retBundle)
                else:
                    for ptyp, pname, pval in zip(pType, pName, paramVal):
                        text_output += '\t{} {} {}\n'.format(cya + ptyp, pname + ":" + res, pval)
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
            retBundle = retType + " " + retVal

            if verbose_mode:
                text_output += '{} {}{}\n'.format(gre + offset + res, yel + apName + res,
                                                    cya + "(" + res + joinedBundclr + cya + ")" + res)  # Example: WinExec(LPCSTR lpCmdLine, UINT uCmdShow)
            else:
                text_output += '{} {}{} {}{}\n'.format(gre + offset + res, yel + apName + res,
                                                    cya + "(" + res + joinedBundclr + cya + ")" + res,
                                                    cya + "Ret: " + res,
                                                    red + retBundle + res)  # Example: WinExec(LPCSTR lpCmdLine, UINT uCmdShow)

            t += 1
            if verbose_mode:
                if (tuple_flag == 1):
                    text_output += self.printTuples(paramVal,pType,pName,retBundle)
                else:
                    for ptyp, pname, pval in zip(pType, pName, paramVal):
                        text_output += '\t{} {} {}\n'.format(cya + ptyp, pname + ":" + res, pval)
                    text_output += "\t{} {}\n".format(red + "Return:" + res, retBundle)
                text_output += "\t{} {} - ({}, SP {})\n".format(red + "EAX: " + res, hex(sid) + res, em.winVersion + res, em.winSP + res)
                if sBruteForce:
                    text_output += "\t{}\n\n".format(whi + "Brute-forced" + res, )
                else:
                    text_output += "\n"

        return text_output


    def artifactsOut(self,logged_dlls,includeDlls=True,artifacts=None):
        text_output = ""
        var = Variables()
        art = var.art if artifacts is None else artifacts
        emulation_multiline = var.emulation_multiline
        
        red,gre,yel,blu,mag,cya,whi,res,res2 = var.colors()
        if emulation_multiline:
            emu_dll_list = self.multiLine(logged_dlls)
            if includeDlls:
                text_output += self.mag + "\n************* DLLs *************\n" + self.res
                text_output += "{}{:<18} {}\n".format(self.cya + "DLLs" + self.res, "",emu_dll_list)

            emu_correlation_list = self.multiLineTuple(art.correlation,' -> ')

            emu_path_list = self.multiLine(art.path_artifacts)
            emu_pathMove_list = self.multiLineTuple(art.path_move,' -> ')
            emu_pathCopy_list = self.multiLineTuple(art.path_copy,' -> ')
            
            emu_filesMisc_list = self.multiLineTuple(art.file_artifacts,' : ')
            emu_filesCreate_list = self.multiLine(art.files_create)
            emu_filesWrite_list = self.multiLine(art.files_write)
            emu_filesDelete_list = self.multiLine(art.files_delete)
            emu_filesAccess_list = self.multiLine(art.files_access)
            emu_filesCopy_list = self.multiLineTuple(art.files_copy, ' -> ')
            emu_filesMoved_list = self.multiLineTuple(art.files_move, ' -> ')
            emu_filesHashes_list = self.multiLineTuple(art.files_hashes,' : ')
            
            emu_commandline_list = self.multiLine(art.commandLine_artifacts)
            
            emu_webArtifacts_list = self.multilineWeb(art.web_artifacts)
            
            emu_exe_dll_list = self.multiLine(art.exe_dll_artifacts)
            
            emu_registry_list = self.multiLineTupleRegistry(art.registry_misc)
            emu_registry_add_list = self.multiLine(art.registry_add_keys)
            emu_registry_edit_list = self.multiLineTuple(art.registry_edit_keys,'\t\n')
            emu_registry_delete_list = self.multiLineTuple(art.registry_delete_keys,'\t\n')
            emu_registry_persistence_list = self.multiLine(art.registry_persistence)
            emu_registry_credentials_list = self.multiLine(art.registry_credentials)
            emu_registry_discovery_list = self.multiLine(art.registry_discovery)
            emu_registry_hkcr_list = self.multiLine(art.reg_HKCR)
            emu_registry_hkcu_list = self.multiLine(art.reg_HKCU)
            emu_registry_hklm_list = self.multiLine(art.reg_HKLM)
            emu_registry_hku_list = self.multiLine(art.reg_HKU)
            emu_registry_hkcc_list = self.multiLine(art.reg_HKCC)
            
        else:
            emu_dll_list= ', '.join(logged_dlls)
            if includeDlls:
                text_output += mag + "\n************* DLLs *************\n" + res
                text_output += "{}{:<18} {}\n".format(self.cya + "DLLs" + self.res, "",emu_dll_list)
            emu_correlation_list = ', '.join(str(art.correlation))
            emu_path_list = ', '.join(art.path_artifacts)
            # emu_fileArtifacts_list = ", ".join(art.file_artifacts)
            emu_commandline_list = ", ".join(art.commandLine_artifacts)
            emu_webArtifacts_list = ', '.join(art.web_artifacts)
            emu_registry_list = ', '.join(' : '.join(str(value) for value in entry) if isinstance(entry, tuple) else str(entry) for entry in art.registry_misc)
            emu_exe_dll_list = ", ".join(art.exe_dll_artifacts)
            emu_registry_add_list = ', '.join(art.registry_add_keys)
            emu_registry_edit_list = ', '.join(art.registry_edit_keys)
            emu_registry_delete_list = ', '.join(art.registry_delete_keys)
            emu_registry_persistence_list = ', '.join(art.registry_persistence)
            emu_registry_credentials_list = ', '.join(art.registry_credentials)
            emu_registry_discovery_list = ', '.join(art.registry_discovery)
            emu_registry_hkcr_list = ', '.join(art.reg_HKCR)
            emu_registry_hkcu_list = ', '.join(art.reg_HKCU)
            emu_registry_hklm_list = ', '.join(art.reg_HKLM)
            emu_registry_hku_list = ', '.join(art.reg_HKU)
            emu_registry_hkcc_list = ', '.join(art.reg_HKCC)
            emu_filesCreate_list = ', '.join(art.files_create)
            emu_filesWrite_list = ', '.join(art.files_write)
            emu_filesDelete_list = ', '.join(art.files_delete)
            emu_filesAccess_list = ', '.join(art.files_access)
            emu_filesCopy_list = ', '.join(art.files_copy)
            emu_filesMoved_list = ', '.join(art.files_move)
            emu_filesMisc_list = ', '.join(art.file_artifacts)
            emu_pathCopy_list = ', '.join(art.path_copy)
            emu_pathMove_list = ', '.join(art.path_move)
            emu_filesHashes_list = ', '.join(art.files_hashes)
        text_output += self.mag + "\n************* Artifacts *************\n" 
        #correlation
        if len(art.correlation) > 0:
            text_output += "{}{:<8} {}\n".format(self.cya + "*** Correlations ***" + self.res,"", emu_correlation_list)

        #paths
        text_output += self.Ppaths(art,emu_path_list,emu_pathCopy_list,emu_pathMove_list)

        # files 
        text_output += self.Pfiles(art,emu_filesCreate_list,emu_filesWrite_list,emu_filesDelete_list,emu_filesAccess_list,emu_filesCopy_list,emu_filesMoved_list,emu_filesMisc_list,emu_filesHashes_list)
        # commandline artifacts
        if len(art.commandLine_artifacts) > 0:
            text_output += "{}{:<8} {}\n".format(self.cya + "*** Command Line ***" + self.res,"", emu_commandline_list)
        #web
        if len(art.web_artifacts) > 0:
            text_output += "{}{:<13} {}\n".format(self.cya + "*** Web ***" + self.res,"", emu_webArtifacts_list)
        #exe dlls
        if includeDlls and len(art.exe_dll_artifacts) > 0:
            text_output += "{}{:<8} {}\n".format(self.cya + "*** EXE / DLLs ***" + self.res,"", emu_exe_dll_list)
        
        # registry
        text_output += self.Pregistry(art,emu_registry_add_list,emu_registry_edit_list,emu_registry_delete_list,emu_registry_persistence_list,emu_registry_credentials_list,emu_registry_discovery_list,emu_registry_hkcr_list,emu_registry_hkcu_list,emu_registry_hklm_list,emu_registry_hku_list,emu_registry_hkcc_list,emu_registry_list)

        return text_output



#####################
####  Artifacts  ####
#####################

    def Ppaths(self,art,emu_path_list,emu_pathCopy_list,emu_pathMove_list):
        text_output = ''

        if (len(art.path_artifacts) > 0 or len(art.path_copy) > 0 or len(art.path_move) > 0):
            text_output += "{}{:<9}\n".format(self.cya + "*** Paths ***" + self.res,"")
        if(len(art.path_copy) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Copy **" + self.res,"", emu_pathCopy_list)
        if(len(art.path_move) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Move **" + self.res,"", emu_pathMove_list)
        if(len(art.path_artifacts) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Misc **" + self.res,"", emu_path_list)  

        return text_output

    def Pfiles(self,art,emu_filesCreate_list,emu_filesWrite_list,emu_filesDelete_list,emu_filesAccess_list,emu_filesCopy_list,emu_filesMoved_list,emu_filesMisc_list,emu_filesHashes_list):
        text_output = ""
        if(len(art.files_create) > 0 or len(art.files_write) > 0 or len(art.files_delete) > 0 or len(art.files_access) > 0 or len(art.files_copy) > 0 or len(art.files_move) > 0 or len(art.file_artifacts) > 0 or len(art.files_hashes) > 0):
            text_output += "{}{:<9}\n".format(self.cya + "*** Files ***" + self.res,"")
        if(len(art.files_hashes) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Hashes **" + self.res,"", emu_filesHashes_list) 
        if(len(art.files_create) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Create **" + self.res,"", emu_filesCreate_list)
        if(len(art.files_write) > 0):
            text_output += "{}{:<9} {}\n".format(self.red + "** Write **" + self.res,"", emu_filesWrite_list)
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
                text_output += '\t{} {} \n'.format(cya + ptyp, pname + ':')
                # prints the variables within the strucutes
                text_output += self.structureFields(pval, 2)
            elif isinstance(pval, (list, tuple, dict)):
                text_output += '\t{} {} \n'.format(cya + ptyp, pname + ':')
                text_output += self.structuredItems(pval, 2)
            else:
                #normal printing
                text_output += '\t{} {} {}\n'.format(cya + ptyp, pname + ':' + res, pval)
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