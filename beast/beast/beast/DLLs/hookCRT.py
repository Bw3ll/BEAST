from . import hookAPIs
from .emu_helpers import crt, crtCore
from .emu_helpers.crtCore import CrtCore, CrtFormatArguments
from .emu_helpers.crt import CrtParameterError
from .emu_helpers.handles import HandleOperationError
from .emu_helpers.sim_values import emuSimVals
from .emu_helpers.structures import readExceptionRegistration
from .. import exceptions, peInfo, processThreads
from .emu_helpers.crtCore import *
from ..helper import emuHelpers
from ..helper.emu import EMU
from ..helper.structHelpers import DWORD, makeStructVals
from ..helper.emuHelpers import *
from ctypes import c_char, c_int64
from struct import unpack
from unicorn import Uc, UcError
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EDX, UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP
import traceback
from ..helper.emuHelpers import add_alias
from ..helper.structHelpers import read_string
from ..helper.structHelpers import LONG, LONGLONG


class CustomCRTs:
    crtCore = CrtCore()
    characterNames = {0: 'NUL', 9: 'TAB', 10: 'LF', 13: 'CR'}

    def strchr(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const char *', 'int']
        pNames = ['str', 'character']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=False, maxUnits=None)
        character = secondValue & 0xFF
        retVal = self.crtCore.findCharacter(sourceReader, character, reverse=False)
        characterText = repr(chr(character)) if chr(character).isprintable() else emuHelpers.getLookUpVal(character, self.characterNames)
        pVals[1] = hex(secondValue) + ' -> ' + characterText
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('strchr', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strstr(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['str', 'search']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=False, maxUnits=None)
        secondReader = self.crtCore.makeReader(uc, em, secondValue, wide=False)
        retVal = self.crtCore.findString(sourceReader, secondReader)
        pVals[1] = hex(secondValue) + ' -> ' + repr(secondReader.previewValue()) + (' [preview]' if secondReader.unitsRead - int(secondReader.terminated) > secondReader.previewUnits else '')
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('strstr', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strspn(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['str', 'accept']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=False, maxUnits=None)
        secondReader = self.crtCore.makeReader(uc, em, secondValue, wide=False)
        spanLength, matchAddress = self.crtCore.scanSet(sourceReader, secondReader, accept=True)
        retVal = spanLength
        pVals[1] = hex(secondValue) + ' -> ' + repr(secondReader.previewValue()) + (' [preview]' if secondReader.unitsRead - int(secondReader.terminated) > secondReader.previewUnits else '')
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('strspn', hex(callAddr), hex(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strcspn(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['str', 'reject']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=False, maxUnits=None)
        secondReader = self.crtCore.makeReader(uc, em, secondValue, wide=False)
        spanLength, matchAddress = self.crtCore.scanSet(sourceReader, secondReader, accept=False)
        retVal = spanLength
        pVals[1] = hex(secondValue) + ' -> ' + repr(secondReader.previewValue()) + (' [preview]' if secondReader.unitsRead - int(secondReader.terminated) > secondReader.previewUnits else '')
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('strcspn', hex(callAddr), hex(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strpbrk(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['str', 'characterSet']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=False, maxUnits=None)
        secondReader = self.crtCore.makeReader(uc, em, secondValue, wide=False)
        spanLength, matchAddress = self.crtCore.scanSet(sourceReader, secondReader, accept=False)
        retVal = matchAddress
        pVals[1] = hex(secondValue) + ' -> ' + repr(secondReader.previewValue()) + (' [preview]' if secondReader.unitsRead - int(secondReader.terminated) > secondReader.previewUnits else '')
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('strpbrk', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_strncnt')
    @add_alias('__strncnt')
    def strnlen(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const char *', 'size_t']
        pNames = ['str', 'maxCount']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=False, maxUnits=secondValue)
        retVal = self.crtCore.getLength(sourceReader)
        pVals[1] = str(secondValue)
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('strnlen', hex(callAddr), hex(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    # def strnlen(self, uc, eip, esp, exportDict, callAddr, em):
    #     pTypes = ['const char *', 'size_t']
    #     pNames = ['str', 'maxCount']
    #     pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
    #     stringAddress, secondValue = pVals
    #     sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=False, maxUnits=secondValue)
    #     retVal = self.crtCore.getLength(sourceReader)
    #     pVals[1] = str(secondValue)
    #     pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
    #     regWriteEax(uc, em, retVal)
    #     loggedCalls = ('strnlen', hex(callAddr), hex(retVal), 'size_t', pVals, pTypes, pNames, False)
    #     return loggedCalls, 0

    def wcschr(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t']
        pNames = ['str', 'character']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=True, maxUnits=None)
        character = secondValue & 0xFFFF
        retVal = self.crtCore.findCharacter(sourceReader, character, reverse=False)
        characterText = repr(chr(character)) if chr(character).isprintable() else emuHelpers.getLookUpVal(character, self.characterNames)
        pVals[1] = hex(secondValue) + ' -> ' + characterText
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('wcschr', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsrchr(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t']
        pNames = ['str', 'character']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=True, maxUnits=None)
        character = secondValue & 0xFFFF
        retVal = self.crtCore.findCharacter(sourceReader, character, reverse=True)
        characterText = repr(chr(character)) if chr(character).isprintable() else emuHelpers.getLookUpVal(character, self.characterNames)
        pVals[1] = hex(secondValue) + ' -> ' + characterText
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('wcsrchr', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsspn(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['str', 'accept']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=True, maxUnits=None)
        secondReader = self.crtCore.makeReader(uc, em, secondValue, wide=True)
        spanLength, matchAddress = self.crtCore.scanSet(sourceReader, secondReader, accept=True)
        retVal = spanLength
        pVals[1] = hex(secondValue) + ' -> ' + repr(secondReader.previewValue()) + (' [preview]' if secondReader.unitsRead - int(secondReader.terminated) > secondReader.previewUnits else '')
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('wcsspn', hex(callAddr), hex(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcscspn(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['str', 'reject']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=True, maxUnits=None)
        secondReader = self.crtCore.makeReader(uc, em, secondValue, wide=True)
        spanLength, matchAddress = self.crtCore.scanSet(sourceReader, secondReader, accept=False)
        retVal = spanLength
        pVals[1] = hex(secondValue) + ' -> ' + repr(secondReader.previewValue()) + (' [preview]' if secondReader.unitsRead - int(secondReader.terminated) > secondReader.previewUnits else '')
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('wcscspn', hex(callAddr), hex(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcspbrk(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['str', 'characterSet']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=True, maxUnits=None)
        secondReader = self.crtCore.makeReader(uc, em, secondValue, wide=True)
        spanLength, matchAddress = self.crtCore.scanSet(sourceReader, secondReader, accept=False)
        retVal = matchAddress
        pVals[1] = hex(secondValue) + ' -> ' + repr(secondReader.previewValue()) + (' [preview]' if secondReader.unitsRead - int(secondReader.terminated) > secondReader.previewUnits else '')
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('wcspbrk', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0


    @add_alias('_wcsncnt')
    @add_alias('__wcsncnt')
    def wcsnlen(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const wchar_t *', 'size_t']
        pNames = ['str', 'maxCount']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, secondValue = pVals
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=True, maxUnits=secondValue)
        retVal = self.crtCore.getLength(sourceReader)
        pVals[1] = str(secondValue)
        pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('wcsnlen', hex(callAddr), hex(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0


    # def wcsnlen(self, uc, eip, esp, exportDict, callAddr, em):
    #     pTypes = ['const wchar_t *', 'size_t']
    #     pNames = ['str', 'maxCount']
    #     pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
    #     stringAddress, secondValue = pVals
    #     sourceReader = self.crtCore.makeReader(uc, em, stringAddress, wide=True, maxUnits=secondValue)
    #     retVal = self.crtCore.getLength(sourceReader)
    #     pVals[1] = str(secondValue)
    #     pVals[0] = hex(stringAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
    #     regWriteEax(uc, em, retVal)
    #     loggedCalls = ('wcsnlen', hex(callAddr), hex(retVal), 'size_t', pVals, pTypes, pNames, False)
    #     return loggedCalls, 0

    @add_alias('__strdup')
    @add_alias('__mbsdup')
    @add_alias('_mbsdup')
    def _strdup(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['strSource']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        sourceAddress = pVals[0]
        sourceReader = self.crtCore.makeReader(uc, em, sourceAddress)
        retVal = 0
        if sourceAddress:
            data = self.crtCore.readStringBytes(sourceReader)
            data.append(0)
            processMaps = em.process.maps if em.process is not None else peInfo.maps
            retVal = em.crt.malloc(uc, len(data), processMaps, emuSimVals, label='_strdup')
            if retVal:
                try:
                    writer = self.crtCore.makeWriter(uc, em, retVal)
                    writer.writeBytes(data)
                except Exception:
                    em.crt.free(retVal)
                    raise
        pVals[0] = hex(sourceAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_strdup', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsdup')
    def _wcsdup(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['strSource']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        sourceAddress = pVals[0]
        sourceReader = self.crtCore.makeReader(uc, em, sourceAddress, wide=True)
        retVal = 0
        if sourceAddress:
            data = self.crtCore.readStringBytes(sourceReader)
            data.extend(b'\0\0')
            processMaps = em.process.maps if em.process is not None else peInfo.maps
            retVal = em.crt.malloc(uc, len(data), processMaps, emuSimVals, label='_wcsdup')
            if retVal:
                try:
                    writer = self.crtCore.makeWriter(uc, em, retVal, wide=True)
                    writer.writeBytes(data)
                except Exception:
                    em.crt.free(retVal)
                    raise
        pVals[0] = hex(sourceAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') if sourceReader.unitsRead else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_wcsdup', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsncpy(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['wchar_t *', 'const wchar_t *', 'size_t']
        pNames = ['strDest', 'strSource', 'count']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        destinationAddress, sourceAddress, count = pVals
        sourceReader = self.crtCore.makeReader(uc, em, sourceAddress, wide=True, maxUnits=count)
        writer = self.crtCore.makeWriter(uc, em, destinationAddress, wide=True)
        if count:
            emuHelpers.checkVirtualBuffer(uc, em, destinationAddress, count * 2, access=2)
            self.crtCore.copyString(sourceReader, writer)
            writer.writeZeroUnits(count - writer.unitsWritten)
        pVals[0] = hex(destinationAddress) + (' -> written ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '') if writer.unitsWritten else '')
        pVals[1] = hex(sourceAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        pVals[2] = str(count)
        regWriteEax(uc, em, destinationAddress)
        loggedCalls = ('wcsncpy', hex(callAddr), hex(destinationAddress), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsncmp(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        firstAddress, secondAddress, count = pVals
        firstReader = self.crtCore.makeReader(uc, em, firstAddress, wide=True, maxUnits=count)
        secondReader = self.crtCore.makeReader(uc, em, secondAddress, wide=True, maxUnits=count)
        retVal = self.crtCore.compareStrings(firstReader, secondReader)
        pVals[0] = hex(firstAddress) + (' -> ' + repr(firstReader.previewValue()) + (' [preview]' if firstReader.unitsRead - int(firstReader.terminated) > firstReader.previewUnits else '') + (' [scanned prefix]' if not firstReader.terminated else '') if firstReader.unitsRead else '')
        pVals[1] = hex(secondAddress) + (' -> ' + repr(secondReader.previewValue()) + (' [preview]' if secondReader.unitsRead - int(secondReader.terminated) > secondReader.previewUnits else '') + (' [scanned prefix]' if not secondReader.terminated else '') if secondReader.unitsRead else '')
        pVals[2] = str(count)
        resultText = str(retVal) + ' -> ' + ('less than' if retVal < 0 else 'greater than' if retVal > 0 else 'equal')
        regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('wcsncmp', hex(callAddr), resultText, 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsncat(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['wchar_t *', 'const wchar_t *', 'size_t']
        pNames = ['strDest', 'strSource', 'count']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        destinationAddress, sourceAddress, count = pVals
        destinationReader = self.crtCore.makeReader(uc, em, destinationAddress, wide=True)
        sourceReader = self.crtCore.makeReader(uc, em, sourceAddress, wide=True, maxUnits=count)
        destinationLength = self.crtCore.getLength(destinationReader)
        writer = self.crtCore.makeWriter(uc, em, destinationAddress + destinationLength * 2, wide=True)
        self.crtCore.copyString(sourceReader, writer)
        writer.writeZeroUnits(1)
        pVals[0] = hex(destinationAddress) + ' -> before ' + repr(destinationReader.previewValue()) + (' [preview]' if destinationLength > destinationReader.previewUnits else '') + '; appended at ' + hex(writer.address) + ' -> ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '')
        pVals[1] = hex(sourceAddress) + (' -> ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + (' [scanned prefix]' if not sourceReader.terminated else '') if sourceReader.unitsRead else '')
        pVals[2] = str(count)
        regWriteEax(uc, em, destinationAddress)
        loggedCalls = ('wcsncat', hex(callAddr), hex(destinationAddress), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strrev')
    def _strrev(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['char *']
        pNames = ['str']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress = pVals[0]
        sourceReader = self.crtCore.makeReader(uc, em, stringAddress)
        data = self.crtCore.readStringBytes(sourceReader)
        data.reverse()
        writer = self.crtCore.makeWriter(uc, em, stringAddress)
        writer.writeBytes(data)
        pVals[0] = hex(stringAddress) + ' -> before ' + repr(sourceReader.previewValue()) + (' [preview]' if sourceReader.unitsRead - int(sourceReader.terminated) > sourceReader.previewUnits else '') + '; after ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '')
        regWriteEax(uc, em, stringAddress)
        loggedCalls = ('_strrev', hex(callAddr), hex(stringAddress), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__memccpy')
    @add_alias('memccpy')
    def _memccpy(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['void *', 'const void *', 'int', 'size_t']
        pNames = ['dest', 'src', 'c', 'count']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        destination, source, character, count = pVals
        reader = self.crtCore.makeBufferReader(uc, em, source, count)
        writer = self.crtCore.makeWriter(uc, em, destination)
        retVal = self.crtCore.copyUntilByte(reader, writer, character)
        pVals[0] = hex(destination) + (' -> written ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '') if writer.unitsWritten else ' [no bytes written]')
        pVals[1] = hex(source) + (' -> ' + repr(bytes(reader.preview[:writer.unitsWritten])) + (' [preview]' if writer.unitsWritten > reader.previewUnits else '') if writer.unitsWritten else '')
        pVals[2] = hex(character) + ' -> byte ' + hex(character & 0xFF) + ' (' + (repr(chr(character & 0xFF)) if chr(character & 0xFF).isprintable() else emuHelpers.getLookUpVal(character & 0xFF, self.characterNames)) + ')'
        pVals[3] = str(count) + ' bytes; copied ' + str(writer.unitsWritten)
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_memccpy', hex(callAddr), hex(retVal) + (' [after copied stop byte]' if retVal else ' [stop byte not copied]'), 'void *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def memmove(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['void *', 'const void *', 'size_t']
        pNames = ['dest', 'src', 'count']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        destination, source, count = pVals

        # Snapshot the entire source before writing: the ranges may overlap.
        if count:
            uc.mem_write(destination, bytes(uc.mem_read(source, count)))

        regWriteEax(uc, em, destination)
        pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[])
        logged_calls = ('memmove', hex(callAddr), hex(destination), 'void *',
                        pVals, pTypes, pNames, False)
        return logged_calls, 0
 
    @add_alias('_itoa')
    @add_alias('__ltoa')
    @add_alias('__itoa')
    def _ltoa(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: __cdecl
        try:
            pTypes = ['long', 'char*', 'int']
            pNames = ['value', 'str', 'radix']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            value = pVals[0] & 0xFFFFFFFF
            pStr  = pVals[1]
            radix = LONG(pVals[2]).value

            pVals[1] = hex(pStr)
            if not pStr:
                raise ValueError("invalid output buffer")

            if radix == 10:
                value = LONG(value).value

            data = bytes(to_base(value, radix, upper=False)+"\0", encoding="ascii")

            checkVirtualBuffer(uc, em, pStr, len(data), access=2)
            uc.mem_write(pStr, data)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

            retVal = pStr
            retValStr = f'{hex(pStr)} -> {read_string(uc, pStr, raw=True)!r}'
            regWriteEax(uc,em,retVal)

            logged_calls = ("_ltoa", hex(callAddr), (retValStr), 'char*', pVals, pTypes, pNames, False)
            return logged_calls, 0
        except Exception as e:
            print(traceback.format_exc())
            errorCode = 22 if isinstance(e, ValueError) else 14
            em.crt.errno = errorCode
            retVal = 0
            regWriteEax(uc,em,retVal)
            logged_calls = ('_ltoa', hex(callAddr), f'{hex(retVal)} [CRT error {errorCode}]', 'char*', pVals if 'pVals' in locals() else [], pTypes if 'pTypes' in locals() else [], pNames if 'pNames' in locals() else [], False)
            if errorCode == 22:
                self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=errorCode)
            return logged_calls, 0


    @add_alias('_itow')
    @add_alias('__ltow')
    @add_alias('__itow')
    def _ltow(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: __cdecl
        try:
            pTypes = ['long', 'wchar_t*', 'int']
            pNames = ['value', 'str', 'radix']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            value = pVals[0] & 0xFFFFFFFF
            pStr  = pVals[1]
            radix = LONG(pVals[2]).value

            pVals[1] = hex(pStr)
            if not pStr:
                raise ValueError("invalid output buffer")

            if radix == 10:
                value = LONG(value).value

            data = bytes(to_base(value, radix, upper=False)+"\0", encoding="utf-16-le")

            checkVirtualBuffer(uc, em, pStr, len(data), access=2)
            uc.mem_write(pStr, data)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

            retVal = pStr
            retValStr = f'{hex(pStr)} -> {read_unicode(uc, pStr, raw=True)!r}'
            regWriteEax(uc,em,retVal)

            logged_calls = ("_ltow", hex(callAddr), (retValStr), 'wchar_t*', pVals, pTypes, pNames, False)
            return logged_calls, 0
        except Exception as e:
            print(traceback.format_exc())
            errorCode = 22 if isinstance(e, ValueError) else 14
            em.crt.errno = errorCode
            retVal = 0
            regWriteEax(uc,em,retVal)
            logged_calls = ('_ltow', hex(callAddr), f'{hex(retVal)} [CRT error {errorCode}]', 'wchar_t*', pVals if 'pVals' in locals() else [], pTypes if 'pTypes' in locals() else [], pNames if 'pNames' in locals() else [], False)
            if errorCode == 22:
                self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=errorCode)
            return logged_calls, 0


    @add_alias('__ultoa')

    def _ultoa(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: __cdecl
        try:
            pTypes = ['unsigned long', 'char*', 'int']
            pNames = ['value', 'str', 'radix']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            value = pVals[0] & 0xFFFFFFFF
            pStr  = pVals[1]
            radix = LONG(pVals[2]).value

            pVals[1] = hex(pStr)
            if not pStr:
                raise ValueError("invalid output buffer")

            data = bytes(to_base(value, radix, upper=False)+"\0", encoding="ascii")

            checkVirtualBuffer(uc, em, pStr, len(data), access=2)
            uc.mem_write(pStr, data)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

            retVal = pStr
            retValStr = f'{hex(pStr)} -> {read_string(uc, pStr, raw=True)!r}'
            regWriteEax(uc,em,retVal)

            logged_calls = ("_ultoa", hex(callAddr), (retValStr), 'char*', pVals, pTypes, pNames, False)
            return logged_calls, 0
        except Exception as e:
            print(traceback.format_exc())
            errorCode = 22 if isinstance(e, ValueError) else 14
            em.crt.errno = errorCode
            retVal = 0
            regWriteEax(uc,em,retVal)
            logged_calls = ('_ultoa', hex(callAddr), f'{hex(retVal)} [CRT error {errorCode}]', 'char*', pVals if 'pVals' in locals() else [], pTypes if 'pTypes' in locals() else [], pNames if 'pNames' in locals() else [], False)
            if errorCode == 22:
                self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=errorCode)
            return logged_calls, 0


    @add_alias('__ultow')
    def _ultow(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: __cdecl
        try:
            pTypes = ['unsigned long', 'wchar_t*', 'int']
            pNames = ['value', 'str', 'radix']
            pVals = makeArgVals(uc, em, esp, len(pTypes))

            value = pVals[0] & 0xFFFFFFFF
            pStr  = pVals[1]
            radix = LONG(pVals[2]).value

            pVals[1] = hex(pStr)
            if not pStr:
                raise ValueError("invalid output buffer")

            data = bytes(to_base(value, radix, upper=False)+"\0", encoding="utf-16-le")

            checkVirtualBuffer(uc, em, pStr, len(data), access=2)
            uc.mem_write(pStr, data)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

            retVal = pStr
            retValStr = f'{hex(pStr)} -> {read_unicode(uc, pStr, raw=True)!r}'
            regWriteEax(uc,em,retVal)

            logged_calls = ("_ultow", hex(callAddr), (retValStr), 'wchar_t*', pVals, pTypes, pNames, False)
            return logged_calls, 0
        except Exception as e:
            print(traceback.format_exc())
            errorCode = 22 if isinstance(e, ValueError) else 14
            em.crt.errno = errorCode
            retVal = 0
            regWriteEax(uc,em,retVal)
            logged_calls = ('_ultow', hex(callAddr), f'{hex(retVal)} [CRT error {errorCode}]', 'wchar_t*', pVals if 'pVals' in locals() else [], pTypes if 'pTypes' in locals() else [], pNames if 'pNames' in locals() else [], False)
            if errorCode == 22:
                self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=errorCode)
            return logged_calls, 0


    @add_alias('__i64toa')
    def _i64toa(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: __cdecl
        try:
            pTypes = ['long long', 'char*', 'int']
            pNames = ['value', 'str', 'radix']
            pVals = makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), x64_bit_args={0})

            value = pVals[0]
            pStr  = pVals[1]
            radix = LONG(pVals[2]).value

            pVals[1] = hex(pStr)
            if not pStr:
                raise ValueError("invalid output buffer")

            if radix == 10:
                value = LONGLONG(value).value

            data = bytes(to_base(value, radix, upper=False)+"\0", encoding="ascii")

            checkVirtualBuffer(uc, em, pStr, len(data), access=2)
            uc.mem_write(pStr, data)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

            retVal = pStr
            retValStr = f'{hex(pStr)} -> {read_string(uc, pStr, raw=True)!r}'
            regWriteEax(uc,em,retVal)

            logged_calls = ("_i64toa", hex(callAddr), (retValStr), 'char*', pVals, pTypes, pNames, False)
            return logged_calls, 0
        except Exception as e:
            print(traceback.format_exc())
            errorCode = 22 if isinstance(e, ValueError) else 14
            em.crt.errno = errorCode
            retVal = 0
            regWriteEax(uc,em,retVal)
            logged_calls = ('_i64toa', hex(callAddr), f'{hex(retVal)} [CRT error {errorCode}]', 'char*', pVals if 'pVals' in locals() else [], pTypes if 'pTypes' in locals() else [], pNames if 'pNames' in locals() else [], False)
            if errorCode == 22:
                self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=errorCode)
            return logged_calls, 0


    @add_alias('__i64tow')
    def _i64tow(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: __cdecl
        try:
            pTypes = ['long long', 'wchar_t*', 'int']
            pNames = ['value', 'str', 'radix']
            pVals = makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), x64_bit_args={0})

            value = pVals[0]
            pStr  = pVals[1]
            radix = LONG(pVals[2]).value

            pVals[1] = hex(pStr)
            if not pStr:
                raise ValueError("invalid output buffer")

            if radix == 10:
                value = LONGLONG(value).value

            data = bytes(to_base(value, radix, upper=False)+"\0", encoding="utf-16-le")

            checkVirtualBuffer(uc, em, pStr, len(data), access=2)
            uc.mem_write(pStr, data)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

            retVal = pStr
            retValStr = f'{hex(pStr)} -> {read_unicode(uc, pStr, raw=True)!r}'
            regWriteEax(uc,em,retVal)

            logged_calls = ("_i64tow", hex(callAddr), (retValStr), 'wchar_t*', pVals, pTypes, pNames, False)
            return logged_calls, 0
        except Exception as e:
            print(traceback.format_exc())
            errorCode = 22 if isinstance(e, ValueError) else 14
            em.crt.errno = errorCode
            retVal = 0
            regWriteEax(uc,em,retVal)
            logged_calls = ('_i64tow', hex(callAddr), f'{hex(retVal)} [CRT error {errorCode}]', 'wchar_t*', pVals if 'pVals' in locals() else [], pTypes if 'pTypes' in locals() else [], pNames if 'pNames' in locals() else [], False)
            if errorCode == 22:
                self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=errorCode)
            return logged_calls, 0


    @add_alias('__ui64toa')
    def _ui64toa(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: __cdecl
        try:
            pTypes = ['unsigned long long', 'char*', 'int']
            pNames = ['value', 'str', 'radix']
            pVals = makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), x64_bit_args={0})

            value = pVals[0]
            pStr  = pVals[1]
            radix = LONG(pVals[2]).value

            pVals[1] = hex(pStr)
            if not pStr:
                raise ValueError("invalid output buffer")

            data = bytes(to_base(value, radix, upper=False)+"\0", encoding="ascii")

            checkVirtualBuffer(uc, em, pStr, len(data), access=2)
            uc.mem_write(pStr, data)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

            retVal = pStr
            retValStr = f'{hex(pStr)} -> {read_string(uc, pStr, raw=True)!r}'
            regWriteEax(uc,em,retVal)

            logged_calls = ("_ui64toa", hex(callAddr), (retValStr), 'char*', pVals, pTypes, pNames, False)
            return logged_calls, 0
        except Exception as e:
            print(traceback.format_exc())
            errorCode = 22 if isinstance(e, ValueError) else 14
            em.crt.errno = errorCode
            retVal = 0
            regWriteEax(uc,em,retVal)
            logged_calls = ('_ui64toa', hex(callAddr), f'{hex(retVal)} [CRT error {errorCode}]', 'char*', pVals if 'pVals' in locals() else [], pTypes if 'pTypes' in locals() else [], pNames if 'pNames' in locals() else [], False)
            if errorCode == 22:
                self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=errorCode)
            return logged_calls, 0


    @add_alias('__ui64tow')            
    def _ui64tow(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        # NOTE: __cdecl
        try:
            pTypes = ['unsigned long long', 'wchar_t*', 'int']
            pNames = ['value', 'str', 'radix']
            pVals = makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), x64_bit_args={0})

            value = pVals[0]
            pStr  = pVals[1]
            radix = LONG(pVals[2]).value

            pVals[1] = hex(pStr)
            if not pStr:
                raise ValueError("invalid output buffer")

            data = bytes(to_base(value, radix, upper=False)+"\0", encoding="utf-16-le")

            checkVirtualBuffer(uc, em, pStr, len(data), access=2)
            uc.mem_write(pStr, data)

            pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[1])

            retVal = pStr
            retValStr = f'{hex(pStr)} -> {read_unicode(uc, pStr, raw=True)!r}'
            regWriteEax(uc,em,retVal)

            logged_calls = ("_ui64tow", hex(callAddr), (retValStr), 'wchar_t*', pVals, pTypes, pNames, False)
            return logged_calls, 0
        except Exception as e:
            print(traceback.format_exc())
            errorCode = 22 if isinstance(e, ValueError) else 14
            em.crt.errno = errorCode
            retVal = 0
            regWriteEax(uc,em,retVal)
            logged_calls = ('_ui64tow', hex(callAddr), f'{hex(retVal)} [CRT error {errorCode}]', 'wchar_t*', pVals if 'pVals' in locals() else [], pTypes if 'pTypes' in locals() else [], pNames if 'pNames' in locals() else [], False)
            if errorCode == 22:
                self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=errorCode)
            return logged_calls, 0


    @add_alias('__wcsrev')
    @add_alias('wcsrev')
    def _wcsrev(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['wchar_t *']
        pNames = ['str']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress = pVals[0]
        reader = self.crtCore.makeReader(uc, em, stringAddress, wide=True)
        writer = self.crtCore.makeWriter(uc, em, stringAddress, wide=True)
        retVal = self.crtCore.reverseString(reader, writer)
        pVals[0] = hex(stringAddress) + ' -> before ' + repr(reader.previewValue()) + '; after ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_wcsrev', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strset')
    @add_alias('strset')
    def _strset(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['char *', 'int']
        pNames = ['str', 'c']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, character = pVals
        reader = self.crtCore.makeReader(uc, em, stringAddress)
        writer = self.crtCore.makeWriter(uc, em, stringAddress)
        retVal = self.crtCore.fillString(reader, writer, character)
        pVals[0] = hex(stringAddress) + ' -> before ' + repr(reader.previewValue()) + '; written ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '')
        pVals[1] = hex(character) + ' -> byte ' + hex(character & 0xFF) + ' (' + (repr(chr(character & 0xFF)) if chr(character & 0xFF).isprintable() else emuHelpers.getLookUpVal(character & 0xFF, self.characterNames)) + ')'
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_strset', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strnset')
    @add_alias('strnset')
    def _strnset(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['char *', 'int', 'size_t']
        pNames = ['str', 'c', 'count']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, character, count = pVals
        reader = self.crtCore.makeReader(uc, em, stringAddress, maxUnits=count)
        writer = self.crtCore.makeWriter(uc, em, stringAddress)
        retVal = self.crtCore.fillString(reader, writer, character)
        pVals[0] = hex(stringAddress) + (' -> before ' + repr(reader.previewValue()) + '; written ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '') + (' [counted prefix]' if not reader.terminated else '') if reader.unitsRead else ' [zero count]')
        pVals[1] = hex(character) + ' -> byte ' + hex(character & 0xFF) + ' (' + (repr(chr(character & 0xFF)) if chr(character & 0xFF).isprintable() else emuHelpers.getLookUpVal(character & 0xFF, self.characterNames)) + ')'
        pVals[2] = str(count) + ' bytes; changed ' + str(writer.unitsWritten)
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_strnset', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsset')
    @add_alias('wcsset')
    def _wcsset(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['wchar_t *', 'wchar_t']
        pNames = ['str', 'c']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, character = pVals
        reader = self.crtCore.makeReader(uc, em, stringAddress, wide=True)
        writer = self.crtCore.makeWriter(uc, em, stringAddress, wide=True)
        retVal = self.crtCore.fillString(reader, writer, character)
        pVals[0] = hex(stringAddress) + ' -> before ' + repr(reader.previewValue()) + '; written ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '')
        pVals[1] = hex(character) + ' -> WCHAR ' + hex(character & 0xFFFF) + ' (' + (repr(chr(character & 0xFFFF)) if chr(character & 0xFFFF).isprintable() else emuHelpers.getLookUpVal(character & 0xFFFF, self.characterNames)) + ')'
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_wcsset', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsnset')
    @add_alias('wcsnset')
    def _wcsnset(self, uc, eip, esp, exportDict, callAddr, em):
        pTypes = ['wchar_t *', 'wchar_t', 'size_t']
        pNames = ['str', 'c', 'count']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, character, count = pVals
        reader = self.crtCore.makeReader(uc, em, stringAddress, wide=True, maxUnits=count)
        writer = self.crtCore.makeWriter(uc, em, stringAddress, wide=True)
        retVal = self.crtCore.fillString(reader, writer, character)
        pVals[0] = hex(stringAddress) + (' -> before ' + repr(reader.previewValue()) + '; written ' + repr(writer.previewValue()) + (' [preview]' if writer.unitsWritten > writer.previewUnits else '') + (' [counted prefix]' if not reader.terminated else '') if reader.unitsRead else ' [zero count]')
        pVals[1] = hex(character) + ' -> WCHAR ' + hex(character & 0xFFFF) + ' (' + (repr(chr(character & 0xFFFF)) if chr(character & 0xFFFF).isprintable() else emuHelpers.getLookUpVal(character & 0xFFFF, self.characterNames)) + ')'
        pVals[2] = str(count) + ' WCHARs; changed ' + str(writer.unitsWritten)
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_wcsnset', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0
    @add_alias('__calloc_base')
    @add_alias('_calloc_base')
    def calloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t', 'size_t']
        pNames = ['number', 'size']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            retVal = em.crt.calloc(uc, pVals[0], pVals[1], peInfo.maps, emuSimVals)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('calloc: ENOMEM (12):', error)
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('calloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__realloc_base')
    @add_alias('_realloc_base')
    def realloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t']
        pNames = ['memblock', 'size']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            retVal = em.crt.realloc(uc, pVals[0], pVals[1], peInfo.maps, emuSimVals)
        except CrtParameterError as error:
            errorCode = 22
            print('realloc: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('realloc: ENOMEM (12):', error)
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('realloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__recalloc')
    def _recalloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t']
        pNames = ['memblock', 'number', 'size']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            newSize = em.crt.allocationProduct(pVals[1], pVals[2])
            retVal = em.crt.realloc(uc, pVals[0], newSize, peInfo.maps, emuSimVals, zero=True)
        except CrtParameterError as error:
            errorCode = 22
            print('_recalloc: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_recalloc: ENOMEM (12):', error)
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_recalloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__expand')
    def _expand(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t']
        pNames = ['memblock', 'size']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            if not pVals[0]:
                raise CrtParameterError('_expand requires a nonnull block')
            retVal = em.crt.realloc(uc, pVals[0], pVals[1], peInfo.maps, emuSimVals, inPlace=True)
        except CrtParameterError as error:
            errorCode = 22
            print('_expand: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_expand: ENOMEM (12):', error)
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_expand', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__msize')
    def _msize(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *']
        pNames = ['memblock']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            retVal = em.crt.allocationSize(pVals[0])
        except CrtParameterError as error:
            errorCode = 22
            print('_msize: EINVAL (22):', error)
            retVal = (1 << em.arch) - 1
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_msize: ENOMEM (12):', error)
            retVal = (1 << em.arch) - 1
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_msize', hex(callAddr), resultText, 'size_t', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__aligned_malloc')
    def _aligned_malloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t', 'size_t']
        pNames = ['size', 'alignment']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            retVal = em.crt.alignedMalloc(uc, pVals[0], pVals[1], 0, peInfo.maps, emuSimVals)
        except CrtParameterError as error:
            errorCode = 22
            print('_aligned_malloc: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_aligned_malloc: ENOMEM (12):', error)
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_aligned_malloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__aligned_offset_malloc')
    def _aligned_offset_malloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t', 'size_t', 'size_t']
        pNames = ['size', 'alignment', 'offset']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            retVal = em.crt.alignedMalloc(uc, pVals[0], pVals[1], pVals[2], peInfo.maps, emuSimVals)
        except CrtParameterError as error:
            errorCode = 22
            print('_aligned_offset_malloc: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_aligned_offset_malloc: ENOMEM (12):', error)
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_aligned_offset_malloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__aligned_free')
    def _aligned_free(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *']
        pNames = ['memblock']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            em.crt.alignedFree(pVals[0])
        except CrtParameterError as error:
            errorCode = 22
            print('_aligned_free: EINVAL (22):', error)
        pVals[0] = hex(pVals[0])
        resultText = '' + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_aligned_free', hex(callAddr), resultText, 'void', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__aligned_realloc')
    def _aligned_realloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t']
        pNames = ['memblock', 'size', 'alignment']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            retVal = em.crt.alignedRealloc(uc, pVals[0], pVals[1], pVals[2], 0, peInfo.maps, emuSimVals)
        except CrtParameterError as error:
            errorCode = 22
            print('_aligned_realloc: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_aligned_realloc: ENOMEM (12):', error)
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_aligned_realloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__aligned_offset_realloc')
    def _aligned_offset_realloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t', 'size_t']
        pNames = ['memblock', 'size', 'alignment', 'offset']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            retVal = em.crt.alignedRealloc(uc, pVals[0], pVals[1], pVals[2], pVals[3], peInfo.maps, emuSimVals)
        except CrtParameterError as error:
            errorCode = 22
            print('_aligned_offset_realloc: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_aligned_offset_realloc: ENOMEM (12):', error)
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_aligned_offset_realloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__aligned_recalloc')
    def _aligned_recalloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t', 'size_t']
        pNames = ['memblock', 'number', 'size', 'alignment']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            newSize = em.crt.allocationProduct(pVals[1], pVals[2])
            retVal = em.crt.alignedRealloc(uc, pVals[0], newSize, pVals[3], 0, peInfo.maps, emuSimVals, zero=True)
        except CrtParameterError as error:
            errorCode = 22
            print('_aligned_recalloc: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_aligned_recalloc: ENOMEM (12):', error)
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_aligned_recalloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__aligned_offset_recalloc')
    def _aligned_offset_recalloc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t', 'size_t', 'size_t']
        pNames = ['memblock', 'number', 'size', 'alignment', 'offset']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            newSize = em.crt.allocationProduct(pVals[1], pVals[2])
            retVal = em.crt.alignedRealloc(uc, pVals[0], newSize, pVals[3], pVals[4], peInfo.maps, emuSimVals, zero=True)
        except CrtParameterError as error:
            errorCode = 22
            print('_aligned_offset_recalloc: EINVAL (22):', error)
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_aligned_offset_recalloc: ENOMEM (12):', error)
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_aligned_offset_recalloc', hex(callAddr), resultText, 'void *', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__aligned_msize')
    def _aligned_msize(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t']
        pNames = ['memblock', 'alignment', 'offset']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.threadState(uc, em)
        retVal = 0
        errorCode = 0
        try:
            retVal = em.crt.alignedSize(pVals[0], pVals[1], pVals[2])
        except CrtParameterError as error:
            errorCode = 22
            print('_aligned_msize: EINVAL (22):', error)
            retVal = (1 << em.arch) - 1
        except MemoryError as error:
            errorCode = 12
            em.crt.errno = errorCode
            print('_aligned_msize: ENOMEM (12):', error)
            retVal = (1 << em.arch) - 1
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        resultText = hex(retVal) + (' [EINVAL (22)]' if errorCode == 22 else ' [ENOMEM (12)]' if errorCode == 12 else '')
        loggedCalls = ('_aligned_msize', hex(callAddr), resultText, 'size_t', pVals, pTypes, pNames, False)
        if errorCode == 22:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__errno')
    def _errno(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        pVals = []
        retVal = self.crtCore.errorPointer(uc, em, 'errno')
        value = em.crt.currentThreadState(uc).readError('errno')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_errno', hex(callAddr), hex(retVal) + ' -> ' + str(value), 'int *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__doserrno')
    def crtDoserrno(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        pVals = []
        retVal = self.crtCore.errorPointer(uc, em, 'doserrno')
        value = em.crt.currentThreadState(uc).readError('doserrno')
        regWriteEax(uc, em, retVal)
        loggedCalls = ('__doserrno', hex(callAddr), hex(retVal) + ' -> ' + str(value), 'unsigned long *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_errno')
    def _get_errno(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int *']
        pNames = ['pValue']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        state = self.crtCore.threadState(uc, em)
        retVal = 0
        if pVals[0]:
            emuHelpers.checkVirtualBuffer(uc, em, pVals[0], 4, access=2)
            value = state.readError('errno')
            uc.mem_write(pVals[0], (value & 0xFFFFFFFF).to_bytes(4, 'little'))
            pVals[0] = hex(pVals[0]) + ' -> ' + str(value)
        else:
            retVal = 22
            pVals[0] = 'NULL'
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_get_errno', hex(callAddr), 'EINVAL (22)' if retVal else '0', 'errno_t', pVals, pTypes, pNames, False)
        if retVal:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__set_errno')
    def _set_errno(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['errorValue']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        state = self.crtCore.threadState(uc, em)
        rawValue = pVals[0] & 0xFFFFFFFF
        state.writeError('errno', rawValue)
        pVals[0] = rawValue - 0x100000000 if rawValue & 0x80000000 else rawValue
        regWriteEax(uc, em, 0)
        loggedCalls = ('_set_errno', hex(callAddr), '0', 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_doserrno')
    def _get_doserrno(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned long *']
        pNames = ['pValue']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        state = self.crtCore.threadState(uc, em)
        retVal = 0
        if pVals[0]:
            emuHelpers.checkVirtualBuffer(uc, em, pVals[0], 4, access=2)
            value = state.readError('doserrno')
            uc.mem_write(pVals[0], (value & 0xFFFFFFFF).to_bytes(4, 'little'))
            pVals[0] = hex(pVals[0]) + ' -> ' + str(value)
        else:
            retVal = 22
            pVals[0] = 'NULL'
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_get_doserrno', hex(callAddr), 'EINVAL (22)' if retVal else '0', 'errno_t', pVals, pTypes, pNames, False)
        if retVal:
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        return loggedCalls, 0

    @add_alias('__set_doserrno')
    def _set_doserrno(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned long']
        pNames = ['errorValue']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        state = self.crtCore.threadState(uc, em)
        rawValue = pVals[0] & 0xFFFFFFFF
        state.writeError('doserrno', rawValue)
        pVals[0] = rawValue
        regWriteEax(uc, em, 0)
        loggedCalls = ('_set_doserrno', hex(callAddr), '0', 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_invalid_parameter_handler')
    def _get_invalid_parameter_handler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        pVals = []
        crtData, ptrSize = crt.getCrtStateForHook(uc, em)
        retVal = int(crtData.get('invalidParameterHandler', 0) or 0)
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_get_invalid_parameter_handler', hex(callAddr), hex(retVal), '_invalid_parameter_handler', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_thread_local_invalid_parameter_handler')
    def _get_thread_local_invalid_parameter_handler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        pVals = []
        state = self.crtCore.threadState(uc, em)
        retVal = state.invalidParameterHandler
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_get_thread_local_invalid_parameter_handler', hex(callAddr), hex(retVal), '_invalid_parameter_handler', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__set_thread_local_invalid_parameter_handler')
    def _set_thread_local_invalid_parameter_handler(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['_invalid_parameter_handler']
        pNames = ['pNew']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        state = self.crtCore.threadState(uc, em)
        retVal = state.invalidParameterHandler
        state.invalidParameterHandler = pVals[0]
        pVals[0] = hex(pVals[0])
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_set_thread_local_invalid_parameter_handler', hex(callAddr), hex(retVal), '_invalid_parameter_handler', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__invalid_parameter')
    def _invalid_parameter(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'const wchar_t *', 'unsigned int', 'uintptr_t']
        pNames = ['expression', 'functionName', 'fileName', 'lineNumber', 'reserved']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        parameters = list(pVals)
        pVals[3] &= 0xFFFFFFFF
        pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[3, 4])
        loggedCalls = ('_invalid_parameter', hex(callAddr), 'CALLBACK_PENDING', 'void', pVals, pTypes, pNames, False)
        self.crtCore.beginInvalidParameter(uc, em, terminate=False, parameters=parameters)
        return loggedCalls, 0

    @add_alias('__invalid_parameter_noinfo')
    def _invalid_parameter_noinfo(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        parameters = None
        loggedCalls = ('_invalid_parameter_noinfo', hex(callAddr), 'CALLBACK_PENDING', 'void', pVals, pTypes, pNames, False)
        self.crtCore.beginInvalidParameter(uc, em, terminate=False, parameters=parameters)
        return loggedCalls, 0

    @add_alias('__invalid_parameter_noinfo_noreturn')
    def _invalid_parameter_noinfo_noreturn(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        parameters = None
        loggedCalls = ('_invalid_parameter_noinfo_noreturn', hex(callAddr), 'FAST_FAIL_INVALID_ARG (5)', 'void', pVals, pTypes, pNames, False)
        self.crtCore.beginInvalidParameter(uc, em, terminate=True, parameters=parameters)
        return loggedCalls, 0

    @add_alias('__invoke_watson')
    def _invoke_watson(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'const wchar_t *', 'unsigned int', 'uintptr_t']
        pNames = ['expression', 'functionName', 'fileName', 'lineNumber', 'reserved']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        parameters = list(pVals)
        pVals[3] &= 0xFFFFFFFF
        pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[3, 4])
        loggedCalls = ('_invoke_watson', hex(callAddr), 'FAST_FAIL_INVALID_ARG (5)', 'void', pVals, pTypes, pNames, False)
        self.crtCore.failInvalidParameter(uc, em)
        return loggedCalls, 0

    @add_alias("__getmainargs")
    def crtGetMainArgs(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["int *","char ***","char ***","int","_startupinfo *"]
        pNames = ["argc","argv","env","doWildCard","startInfo"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = -1
        try:
            argcOut, argvOut, envOut, wildcard, startInfo = pVals
            if not argcOut or not argvOut or not envOut:
                raise CrtParameterError('CRT main argument output is null')
            for address, size in ((argcOut, 4), (argvOut, em.arch // 8), (envOut, em.arch // 8)):
                emuHelpers.checkVirtualBuffer(uc, em, address, size, access=2)
            if startInfo:
                emuHelpers.checkVirtualBuffer(uc, em, startInfo, 4, access=1)
            startup = em.crt.getStartupState(uc)
            crtData, width = startup.ensureGlobals()
            startup.configure(False, 2 if wildcard else 1)
            if startInfo:
                crtData['newMode'] = int.from_bytes(uc.mem_read(startInfo, 4), 'little')
            uc.mem_write(argcOut, crtData['argc'].to_bytes(4, 'little'))
            uc.mem_write(argvOut, crtData['argvVa'].to_bytes(width, 'little'))
            uc.mem_write(envOut, crtData['initialEnvVa'].to_bytes(width, 'little'))
            retVal = 0
        except CrtParameterError as error:
            print('[CRT MAIN ARGS]', error)
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=22)
        except (UcError, HandleOperationError) as error:
            print('[CRT MAIN ARGS]', error)
            em.crt.errno = 14
        except MemoryError as error:
            print('[CRT MAIN ARGS]', error)
            em.crt.errno = 12
        pVals = [hex(value) for value in pVals]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('__getmainargs', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("__wgetmainargs")
    def crtGetWideMainArgs(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["int *","wchar_t ***","wchar_t ***","int","_startupinfo *"]
        pNames = ["argc","argv","env","doWildCard","startInfo"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = -1
        try:
            argcOut, argvOut, envOut, wildcard, startInfo = pVals
            if not argcOut or not argvOut or not envOut:
                raise CrtParameterError('CRT main argument output is null')
            for address, size in ((argcOut, 4), (argvOut, em.arch // 8), (envOut, em.arch // 8)):
                emuHelpers.checkVirtualBuffer(uc, em, address, size, access=2)
            if startInfo:
                emuHelpers.checkVirtualBuffer(uc, em, startInfo, 4, access=1)
            startup = em.crt.getStartupState(uc)
            crtData, width = startup.ensureGlobals()
            startup.configure(True, 2 if wildcard else 1)
            if startInfo:
                crtData['newMode'] = int.from_bytes(uc.mem_read(startInfo, 4), 'little')
            uc.mem_write(argcOut, crtData['argc'].to_bytes(4, 'little'))
            uc.mem_write(argvOut, crtData['wargvVa'].to_bytes(width, 'little'))
            uc.mem_write(envOut, crtData['initialWenvVa'].to_bytes(width, 'little'))
            retVal = 0
        except CrtParameterError as error:
            print('[CRT MAIN ARGS]', error)
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=22)
        except (UcError, HandleOperationError) as error:
            print('[CRT MAIN ARGS]', error)
            em.crt.errno = 14
        except MemoryError as error:
            print('[CRT MAIN ARGS]', error)
            em.crt.errno = 12
        pVals = [hex(value) for value in pVals]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('__wgetmainargs', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__configure_wide_argv')
    def _configure_wide_argv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["_crt_argv_mode"]
        pNames = ["mode"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = 0
        try:
            startup = em.crt.getStartupState(uc)
            startup.ensureGlobals()
            retVal = startup.configure(True, pVals[0] & 0xFFFFFFFF)
        except CrtParameterError as error:
            print('[CRT ARGV]', error)
            retVal = 22
            self.crtCore.beginInvalidParameter(uc, em, result=22, errnoValue=22)
        except MemoryError as error:
            print('[CRT ARGV]', error)
            retVal = 12
            em.crt.errno = 12
        pVals[0] = str(pVals[0]) + ' ' + {0: 'no_arguments', 1: 'unexpanded_arguments', 2: 'expanded_arguments'}.get(int(pVals[0]), 'invalid')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_configure_wide_argv', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_wide_winmain_command_line')
    def _get_wide_winmain_command_line(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = em.crt.getStartupState(uc).winmainAddress(True)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_get_wide_winmain_command_line', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__seh_filter_exe')
    @add_alias('__XcptFilter')
    @add_alias("_XcptFilter")
    def _seh_filter_exe(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["unsigned long","EXCEPTION_POINTERS *"]
        pNames = ["exceptionNum","exceptionPtr"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = self.crtCore.filterException(uc, em, pVals[0], pVals[1], dll=False)
        pVals = [hex(value) for value in pVals]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_seh_filter_exe', hex(callAddr), 'HANDLER_PENDING' if em.api_control_transferred else {0: 'EXCEPTION_CONTINUE_SEARCH', -1: 'EXCEPTION_CONTINUE_EXECUTION', 1: 'EXCEPTION_EXECUTE_HANDLER'}[retVal], 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__seh_filter_dll')
    def _seh_filter_dll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["unsigned long","EXCEPTION_POINTERS *"]
        pNames = ["exceptionNum","exceptionPtr"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = self.crtCore.filterException(uc, em, pVals[0], pVals[1], dll=True)
        pVals = [hex(value) for value in pVals]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_seh_filter_dll', hex(callAddr), 'HANDLER_PENDING' if em.api_control_transferred else {0: 'EXCEPTION_CONTINUE_SEARCH', -1: 'EXCEPTION_CONTINUE_EXECUTION', 1: 'EXCEPTION_EXECUTE_HANDLER'}[retVal], 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__beginthreadex')
    def _beginthreadex(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["void *","unsigned int","_beginthreadex_proc_type","void *","unsigned int","unsigned int *"]
        pNames = ["security","stackSize","startAddress","argument","flags","threadId"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = 0
        try:
            retVal = self.crtCore.createCrtThread(uc, em, pVals[0], pVals[1], pVals[2], pVals[3], pVals[4] & 0xFFFFFFFF, pVals[5])
        except CrtParameterError as error:
            print('[CRT THREAD]', error)
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        except (HandleOperationError, UcError, MemoryError) as error:
            code = error.winError if isinstance(error, HandleOperationError) else 8 if isinstance(error, MemoryError) else 998
            print('[CRT THREAD]', error)
            state = self.crtCore.threadState(uc, em)
            state.writeError('doserrno', code)
            state.writeError('errno', {5: 13, 8: 12, 14: 12, 87: 22, 998: 14}.get(code, 11))
            emuSimVals.setLastErrorCode(code)
        pVals = [hex(value) for value in pVals]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_beginthreadex', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'uintptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__beginthread')
    def _beginthread(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["_beginthread_proc_type","unsigned int","void *"]
        pNames = ["startAddress","stackSize","argument"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = (1 << em.arch) - 1
        try:
            retVal = self.crtCore.createCrtThread(uc, em, 0, pVals[1], pVals[0], pVals[2], 0, 0, legacy=True)
        except CrtParameterError as error:
            print('[CRT THREAD]', error)
            self.crtCore.beginInvalidParameter(uc, em, result=retVal, errnoValue=22)
        except (HandleOperationError, UcError, MemoryError) as error:
            code = error.winError if isinstance(error, HandleOperationError) else 8 if isinstance(error, MemoryError) else 998
            print('[CRT THREAD]', error)
            state = self.crtCore.threadState(uc, em)
            state.writeError('doserrno', code)
            state.writeError('errno', {5: 13, 8: 12, 14: 12, 87: 22, 998: 14}.get(code, 11))
            emuSimVals.setLastErrorCode(code)
        pVals = [hex(value) for value in pVals]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_beginthread', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'uintptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__endthread')
    def _endthread(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.endCrtThread(uc, em, 0)
        pVals = [hex(value) for value in pVals]
        loggedCalls = ('_endthread', hex(callAddr), 'THREAD_TERMINATED', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__endthreadex')
    def _endthreadex(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["unsigned int"]
        pNames = ["exitCode"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.endCrtThread(uc, em, pVals[0])
        pVals = [hex(value) for value in pVals]
        loggedCalls = ('_endthreadex', hex(callAddr), 'THREAD_TERMINATED', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__register_thread_local_exe_atexit_callback')
    def _register_thread_local_exe_atexit_callback(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["_tls_callback_type"]
        pNames = ["callback"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        crtData, width = crt.getCrtStateForHook(uc, em)
        crtData['threadLocalExitCallback'] = pVals[0]
        crtData['threadLocalExitRunning'] = False
        pVals[0] = hex(pVals[0])
        retVal = 0
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_register_thread_local_exe_atexit_callback', hex(callAddr), 'REGISTERED', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__c_exit')
    def _c_exit(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        crtData, width = crt.getCrtStateForHook(uc, em)
        crtData['terminationStarted'] = True
        retVal = 0
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_c_exit', hex(callAddr), 'QUICK_CLEANUP_RETURNED', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__set_abort_behavior')
    def _set_abort_behavior(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["unsigned int","unsigned int"]
        pNames = ["flags","mask"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        crtData, width = crt.getCrtStateForHook(uc, em)
        retVal = crtData.get('abortBehavior', 3)
        flags, mask = (value & 0xFFFFFFFF for value in pVals)
        crtData['abortBehavior'] = ((retVal & ~mask) | (flags & mask)) & 0xFFFFFFFF
        pVals = [hex(flags), hex(mask)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_set_abort_behavior', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'unsigned int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def signal(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["int","signal_handler"]
        pNames = ["signal","handler"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = -1
        try:
            retVal = self.crtCore.signalHandler(uc, em, pVals[0] & 0xFFFFFFFF, pVals[1])
        except CrtParameterError as error:
            print('[CRT SIGNAL]', error)
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=22)
        pVals = [str(pVals[0]), {0: 'SIG_DFL', 1: 'SIG_IGN', 2: 'SIG_GET'}.get(pVals[1], hex(pVals[1]))]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('signal', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'signal_handler', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("raise")
    def crtRaise(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ["int"]
        pNames = ["signal"]
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = -1
        try:
            retVal = self.crtCore.deliverSignal(uc, em, pVals[0] & 0xFFFFFFFF)
        except CrtParameterError as error:
            print('[CRT RAISE]', error)
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=22)
        pVals[0] = str(pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('raise', hex(callAddr), 'CONTROL_TRANSFERRED' if em.api_control_transferred else str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def abort(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.deliverSignal(uc, em, 22, abort=True)
        loggedCalls = ('abort', hex(callAddr), 'ABORT_HANDLER_OR_TERMINATION', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("__pxcptinfoptrs")
    def crtExceptionPointers(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = self.crtCore.threadValuePointer(uc, em, 'exceptionPointers')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('__pxcptinfoptrs', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'void **', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("__fpecode")
    def crtFpeCode(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = self.crtCore.threadValuePointer(uc, em, 'fpeCode')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('__fpecode', hex(callAddr), hex(retVal & ((1 << em.arch) - 1)), 'int *', pVals, pTypes, pNames, False)
        return loggedCalls, 0
    @add_alias("__stdio_common_vsprintf")
    def crtStdioCommonVsprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'char *', 'size_t', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'format', 'locale', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), {0})
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[1], pVals[2], pVals[3], pVals[5], wide=False, options=pVals[0], locale=pVals[4], secure=False, maxCount=None)
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vsprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("__stdio_common_vsprintf_s")
    def crtStdioCommonVsprintfS(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'char *', 'size_t', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'format', 'locale', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), {0})
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[1], pVals[2], pVals[3], pVals[5], wide=False, options=pVals[0], locale=pVals[4], secure=True, maxCount=None)
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vsprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("__stdio_common_vsnprintf_s")
    def crtStdioCommonVsnprintfS(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'char *', 'size_t', 'size_t', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'maxCount', 'format', 'locale', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), {0})
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[1], pVals[2], pVals[4], pVals[6], wide=False, options=pVals[0], locale=pVals[5], secure=True, maxCount=pVals[3])
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[4] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vsnprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("__stdio_common_vswprintf")
    def crtStdioCommonVswprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'wchar_t *', 'size_t', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'format', 'locale', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), {0})
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[1], pVals[2], pVals[3], pVals[5], wide=True, options=pVals[0], locale=pVals[4], secure=False, maxCount=None)
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vswprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("__stdio_common_vswprintf_s")
    def crtStdioCommonVswprintfS(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'wchar_t *', 'size_t', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'format', 'locale', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), {0})
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[1], pVals[2], pVals[3], pVals[5], wide=True, options=pVals[0], locale=pVals[4], secure=True, maxCount=None)
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vswprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias("__stdio_common_vsnwprintf_s")
    def crtStdioCommonVsnwprintfS(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'wchar_t *', 'size_t', 'size_t', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'maxCount', 'format', 'locale', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), {0})
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[1], pVals[2], pVals[4], pVals[6], wide=True, options=pVals[0], locale=pVals[5], secure=True, maxCount=pVals[3])
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[4] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vsnwprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def sprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const char *']
        pNames = ['buffer', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], (1 << em.arch) - 1, pVals[1], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=False, options=1, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[1] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('sprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def sprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *']
        pNames = ['buffer', 'bufferCount', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=False, options=0, secure=True, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('sprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def snprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *']
        pNames = ['buffer', 'bufferCount', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=False, options=2, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('snprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__snprintf')
    def _snprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *']
        pNames = ['buffer', 'bufferCount', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=False, options=1, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_snprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__snprintf_s')
    def _snprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'size_t', 'const char *']
        pNames = ['buffer', 'bufferCount', 'maxCount', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[3], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=False, options=0, secure=True, maxCount=pVals[2])
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_snprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def vsprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const char *', 'va_list']
        pNames = ['buffer', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], (1 << em.arch) - 1, pVals[1], pVals[-1], wide=False, options=1, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[1] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('vsprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def vsnprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[-1], wide=False, options=2, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('vsnprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def vsprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[-1], wide=False, options=0, secure=True, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('vsprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__vsnprintf')
    def _vsnprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[-1], wide=False, options=1, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vsnprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__vsnprintf_s')
    def _vsnprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'size_t', 'const char *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'maxCount', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[3], pVals[-1], wide=False, options=0, secure=True, maxCount=pVals[2])
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vsnprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__vscprintf')
    def _vscprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'va_list']
        pNames = ['format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, 0, 0, pVals[0], pVals[-1], wide=False, options=2, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[0] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vscprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__scprintf')
    def _scprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, 0, 0, pVals[0], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=False, options=2, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[0] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_scprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__swprintf')
    @add_alias('__swprintf_c')
    @add_alias("_swprintf")
    @add_alias("_swprintf_c")
    def swprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *']
        pNames = ['buffer', 'bufferCount', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        legacy = self.crtCore.legacyWideFormat(uc, em, export_dict, callAddr)
        if legacy:
            pTypes.pop(1)
            pNames.pop(1)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        formatIndex = 1 if legacy else 2
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], ((1 << em.arch) - 1 if legacy else pVals[1]), pVals[formatIndex], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=True, options=(5 if legacy else 4), secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[formatIndex] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('swprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def swprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *']
        pNames = ['buffer', 'bufferCount', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=True, options=4, secure=True, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('swprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__snwprintf')
    def _snwprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *']
        pNames = ['buffer', 'bufferCount', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=True, options=5, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_snwprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__snwprintf_s')
    def _snwprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'size_t', 'const wchar_t *']
        pNames = ['buffer', 'bufferCount', 'maxCount', 'format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[3], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=True, options=4, secure=True, maxCount=pVals[2])
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_snwprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__vswprintf')
    @add_alias('__vswprintf_c')
    @add_alias("_vswprintf")
    @add_alias("_vswprintf_c")
    def vswprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        legacy = self.crtCore.legacyWideFormat(uc, em, export_dict, callAddr)
        if legacy:
            pTypes.pop(1)
            pNames.pop(1)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        formatIndex = 1 if legacy else 2
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], ((1 << em.arch) - 1 if legacy else pVals[1]), pVals[formatIndex], pVals[-1], wide=True, options=(5 if legacy else 4), secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[formatIndex] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('vswprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def vswprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[-1], wide=True, options=4, secure=True, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('vswprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__vsnwprintf')
    def _vsnwprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[-1], wide=True, options=5, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vsnwprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__vsnwprintf_s')
    def _vsnwprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'size_t', 'const wchar_t *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'maxCount', 'format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[3], pVals[-1], wide=True, options=4, secure=True, maxCount=pVals[2])
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vsnwprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__vscwprintf')
    def _vscwprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'va_list']
        pNames = ['format', 'argList']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, 0, 0, pVals[0], pVals[-1], wide=True, options=6, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[0] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vscwprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__scwprintf')
    def _scwprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['format']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, 0, 0, pVals[0], CrtFormatArguments(uc, em, esp, len(pTypes)), wide=True, options=6, secure=False, maxCount=None)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[0] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_scwprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_printf_count_output')
    def _get_printf_count_output(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        crtData, width = crt.getCrtStateForHook(uc, em)
        retVal = int(bool(crtData.get('printfCountOutput', False)))
        pVals = [hex(value) for value in pVals]
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_get_printf_count_output', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__set_printf_count_output')
    def _set_printf_count_output(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['enable']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        crtData, width = crt.getCrtStateForHook(uc, em)
        retVal = int(bool(crtData.get('printfCountOutput', False)))
        crtData['printfCountOutput'] = bool(pVals[0] & 0xFFFFFFFF)
        pVals = [hex(value) for value in pVals]
        regWriteEax(uc, em, retVal)
        loggedCalls = ('_set_printf_count_output', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0
    @add_alias('__open')
    def _open(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'int']
        pNames = ['filename', 'oflag']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        permission = 0x180
        if pVals[1] & 0x100:
            permission = CrtFormatArguments(uc, em, esp, len(pTypes)).read(4)
            pTypes.append('int')
            pNames.append('pmode')
            pVals.append(permission)
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'open', [pVals[0], pVals[1], permission, False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_open', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__sopen_s')
    def _sopen_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int *', 'const char *', 'int', 'int', 'int']
        pNames = ['descriptor', 'filename', 'oflag', 'shflag', 'pmode']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'sopen', pVals + [False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_sopen_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stat64')
    def _stat64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'struct _stat64 *']
        pNames = ['filename', 'buffer']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [False, False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_stat64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__access')
    def _access(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'int']
        pNames = ['filename', 'mode']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'access', pVals + [False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_access', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__unlink')
    @add_alias('_unlink')
    def remove(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['filename']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'remove', pVals + [False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('remove', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def rename(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['oldname', 'newname']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'rename', pVals + [False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('rename', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wopen')
    def _wopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'int']
        pNames = ['filename', 'oflag']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        permission = 0x180
        if pVals[1] & 0x100:
            permission = CrtFormatArguments(uc, em, esp, len(pTypes)).read(4)
            pTypes.append('int')
            pNames.append('pmode')
            pVals.append(permission)
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'open', [pVals[0], pVals[1], permission, True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wopen', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wsopen_s')
    def _wsopen_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int *', 'const wchar_t *', 'int', 'int', 'int']
        pNames = ['descriptor', 'filename', 'oflag', 'shflag', 'pmode']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'sopen', pVals + [True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wsopen_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wstat64')
    def _wstat64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'struct _stat64 *']
        pNames = ['filename', 'buffer']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [True, False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wstat64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__waccess')
    def _waccess(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'int']
        pNames = ['filename', 'mode']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'access', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_waccess', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wremove')
    @add_alias('__wunlink')
    @add_alias('_wunlink')
    def _wremove(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['filename']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'remove', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wremove', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wrename')
    def _wrename(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['oldname', 'newname']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'rename', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wrename', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__read')
    def _read(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'void *', 'unsigned int']
        pNames = ['fd', 'buffer', 'count']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'read', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_read', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__write')
    def _write(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'const void *', 'unsigned int']
        pNames = ['fd', 'buffer', 'count']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'write', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_write', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__close')
    def _close(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'close', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_close', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__open_osfhandle')
    def _open_osfhandle(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'int']
        pNames = ['osHandle', 'flags']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'fromHandle', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_open_osfhandle', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_osfhandle')
    def _get_osfhandle(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'toHandle', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_get_osfhandle', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__setmode')
    def _setmode(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'int']
        pNames = ['fd', 'mode']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'setMode', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_setmode', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__lseek')
    def _lseek(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'long', 'int']
        pNames = ['fd', 'offset', 'origin']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'seek', pVals + [False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_lseek', hex(callAddr), str(retVal), 'long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__lseeki64')
    def _lseeki64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', '__int64', 'int']
        pNames = ['fd', 'offset', 'origin']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, esp, len(pTypes), {1})
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'seek', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_lseeki64', hex(callAddr), str(retVal), '__int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fstat64')
    def _fstat64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'struct _stat64 *']
        pNames = ['fd', 'buffer']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [False, True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fstat64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__filelengthi64')
    def _filelengthi64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'length', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_filelengthi64', hex(callAddr), str(retVal), '__int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__dup')
    def _dup(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'duplicate', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_dup', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__dup2')
    def _dup2(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'int']
        pNames = ['source', 'target']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'duplicateTo', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_dup2', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__pipe')
    def _pipe(self, uc, eip, esp, export_dict, callAddr, em):
        try:
            pTypes = ['int *', 'unsigned int', 'int']
            pNames = ['descriptors', 'pipeSize', 'textMode']
            if em.arch == 64:
                esp = uc.reg_read(UC_X86_REG_RSP)
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
            retVal, display = self.crtCore.descriptorOperation(uc, em, 'pipe', pVals, secure=False)
            pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
            if not em.api_control_transferred:
                regWriteEax(uc, em, retVal & 0xFFFFFFFF)
            loggedCalls = ('_pipe', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
            return loggedCalls, 0
        except Exception as e:
            print (e,traceback.format_exc())


    @add_alias('__utime64')
    def _utime64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const struct __utimbuf64 *']
        pNames = ['filename', 'times']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'utime', pVals + [False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_utime64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__futime64')
    def _futime64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'const struct __utimbuf64 *']
        pNames = ['fd', 'times']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'utime', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_futime64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__set_invalid_parameter_handler')
    def _set_invalid_parameter_handler(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['_invalid_parameter_handler']
        pNames = ['pNew']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = 0
        try:
            crtData, ptrSize = crt.getCrtStateForHook(uc, em)
            retVal = int(crtData.get('invalidParameterHandler', 0) or 0)
            crtData['invalidParameterHandler'] = pVals[0]
        except Exception as error:
            print('_set_invalid_parameter_handler:', error, traceback.format_exc())
        pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0])
        regWriteEax(uc, em, retVal)
        logged_calls = ('_set_invalid_parameter_handler', hex(callAddr), hex(retVal), '_invalid_parameter_handler', pVals, pTypes, pNames, False)
        return (logged_calls, 0)

    @add_alias('__stdio_common_vfprintf')
    def _stdio_common_vfprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'FILE *', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'stream', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal = writeCrtStdio(uc, em, pVals, False, self.crtCore)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vfprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stdio_common_vfwprintf')
    def _stdio_common_vfwprintf(self, uc, eip, esp, export_dict, callAddr, em):
        try:
            pTypes = ['unsigned __int64', 'FILE *', 'const wchar_t *', '_locale_t', 'va_list']
            pNames = ['options', 'stream', 'format', 'locale', 'argList']
            stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
            pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
            retVal = writeCrtStdio(uc, em, pVals, True, self.crtCore)
            if not em.api_control_transferred:
                regWriteEax(uc, em, retVal & 0xFFFFFFFF)
            loggedCalls = ('__stdio_common_vfwprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
            return loggedCalls, 0
        except Exception as e:
            print (e,traceback.format_exc())
            exit()

    @add_alias('__acrt_iob_func')
    def _acrt_iob_func(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['unsigned int']
        pNames = ['index']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        index = pVals[0] & 4294967295
        try:
            retVal = crtCore.getCrtStandardStream(uc, em, index)
        except crtCore.CrtStdioError as error:
            em.crt.errno = error.code
            retVal = 0
        except (UcError, HandleOperationError):
            em.crt.errno = 14
            retVal = 0
        except (MemoryError, RuntimeError):
            em.crt.errno = 12
            retVal = 0
        pVals[0] = str(index)
        regWriteEax(uc, em, retVal)
        loggedCalls = ('__acrt_iob_func', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return (loggedCalls, 0)



    @add_alias('__onexit')
    def _onexit(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_onexit_t']
            pNames = ['Function']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            callback = int(pVals[0])
            ptrSize = 8 if em.arch == 64 else 4
            info = peInfo.peDict.get('main')
            crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
            if 'atexitCallbacks' not in crtData:
                crtData['atexitCallbacks'] = []
            if callback != 0:
                crtData['atexitCallbacks'].append(callback)
                retVal = callback
            else:
                retVal = 0
            crtData['atexitCallbackCount'] = len(crtData['atexitCallbacks'])
            pVals[0] = hex(callback)
            if emuHelpers.crtAtexitDebug:
                try:
                    owner = peInfo.maps.containsAddr(callback)
                    ownerName = owner['name'] if owner else 'none'
                except Exception:
                    ownerName = 'none'
                print('[CRT ONEXIT] _onexit callback:', hex(callback), 'owner:', ownerName, 'count:', crtData['atexitCallbackCount'], 'ret:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('_onexit', hex(callAddr), hex(retVal), '_onexit_t', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ONEXIT] _onexit exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_onexit', hex(callAddr), hex(0), '_onexit_t', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__execute_onexit_table')
    def _execute_onexit_table(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_onexit_table_t *']
            pNames = ['Table']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            table = int(pVals[0])
            onexitTables, crtData, ptrSize = crt.getCrtOnExitTables(uc, em)
            callbacks = []
            if table in onexitTables:
                callbacks = list(onexitTables[table].get('callbacks', []) or [])
            else:
                try:
                    first = emuHelpers.readPointer(uc, table, ptrSize)
                    last = emuHelpers.readPointer(uc, table + ptrSize, ptrSize)
                    cur = int(first)
                    while cur < int(last):
                        target = emuHelpers.readPointer(uc, cur, ptrSize)
                        if int(target) != 0:
                            callbacks.append(int(target))
                        cur += ptrSize
                except Exception as tableReadError:
                    print('[CRT ONEXIT] _execute_onexit_table table read failed', hex(table), tableReadError)
            callbacks = [int(x) for x in callbacks if int(x) != 0]
            execCallbacks = list(reversed(callbacks))
            pVals[0] = hex(table)
            if emuHelpers.crtOnExitDebug:
                print('[CRT ONEXIT] _execute_onexit_table table:', hex(table), 'callbacks:', len(callbacks), 'exec:', [hex(x) for x in execCallbacks])
            if not execCallbacks:
                retVal = 0
                regWriteEax(uc, em, retVal)
                logged_calls = ('_execute_onexit_table', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
                return (logged_calls, 0)
            if table in onexitTables:
                tableInfo = onexitTables[table]
                tableInfo['callbacks'] = []
                tableInfo['last'] = int(tableInfo.get('first', 0) or 0)
                try:
                    first = int(tableInfo.get('first', 0) or 0)
                    end = int(tableInfo.get('end', 0) or 0)
                    if first:
                        uc.mem_write(table + 0 * ptrSize, int(first).to_bytes(ptrSize, 'little'))
                        uc.mem_write(table + 1 * ptrSize, int(first).to_bytes(ptrSize, 'little'))
                        uc.mem_write(table + 2 * ptrSize, int(end).to_bytes(ptrSize, 'little'))
                except Exception:
                    pass
            sp = emuHelpers.getStackPointer(uc, em)
            origRet = emuHelpers.readPointer(uc, sp, ptrSize)
            em.inittermState = {'kind': '_execute_onexit_table', 'callbacks': execCallbacks, 'index': 0, 'returnAddress': int(origRet), 'shadowActive': False}
            if not hasattr(em, 'inittermContinueVa') or int(getattr(em, 'inittermContinueVa', 0) or 0) == 0:
                em.inittermContinueVa = crtCore.initInittermContinueThunk(uc, em)
            if emuHelpers.crtOnExitDebug:
                print('[CRT ONEXIT] dispatching first onexit callback:', hex(int(execCallbacks[0])), 'return:', hex(int(origRet)), 'continue:', hex(int(em.inittermContinueVa)))
            crtCore.dispatchInittermCallback(uc, em, execCallbacks[0])
            em.api_control_transferred = True
            logged_calls = ('_execute_onexit_table', hex(callAddr), hex(0), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ONEXIT] _execute_onexit_table exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_execute_onexit_table', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__initialize_onexit_table')
    def _initialize_onexit_table(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_onexit_table_t *']
            pNames = ['Table']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            table = int(pVals[0])
            onexitTables, crtData, ptrSize = crt.getCrtOnExitTables(uc, em)
            if table != 0:
                onexitTables[table] = {'callbacks': [], 'first': 0, 'last': 0, 'end': 0}
                i = 0
                while i < 3:
                    uc.mem_write(table + i * ptrSize, int(0).to_bytes(ptrSize, 'little'))
                    i += 1
                retVal = 0
            else:
                retVal = 22
            pVals[0] = hex(table)
            if emuHelpers.crtOnExitDebug:
                print('[CRT ONEXIT] _initialize_onexit_table table:', hex(table), 'ret:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('_initialize_onexit_table', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ONEXIT] _initialize_onexit_table exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_initialize_onexit_table', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__register_onexit_function')
    def _register_onexit_function(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_onexit_table_t *', '_onexit_t']
            pNames = ['Table', 'Function']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            table = int(pVals[0])
            function = int(pVals[1])
            if table == 0 or function == 0:
                retVal = 22
                regWriteEax(uc, em, retVal)
                pVals[0] = hex(table)
                pVals[1] = hex(function)
                logged_calls = ('_register_onexit_function', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
                return (logged_calls, 0)
            tableInfo, ptrSize = crt.ensureCrtOnExitTableBacking(uc, em, table)
            callbacks = tableInfo['callbacks']
            if len(callbacks) >= int(tableInfo['capacity']):
                retVal = 12
                regWriteEax(uc, em, retVal)
                pVals[0] = hex(table)
                pVals[1] = hex(function)
                logged_calls = ('_register_onexit_function', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
                return (logged_calls, 0)
            callbacks.append(function)
            first = int(tableInfo['first'])
            last = first + len(callbacks) * ptrSize
            end = int(tableInfo['end'])
            slot = first + (len(callbacks) - 1) * ptrSize
            tableInfo['last'] = int(last)
            uc.mem_write(slot, int(function).to_bytes(ptrSize, 'little'))
            uc.mem_write(table + 0 * ptrSize, int(first).to_bytes(ptrSize, 'little'))
            uc.mem_write(table + 1 * ptrSize, int(last).to_bytes(ptrSize, 'little'))
            uc.mem_write(table + 2 * ptrSize, int(end).to_bytes(ptrSize, 'little'))
            if emuHelpers.crtOnExitDebug:
                try:
                    owner = peInfo.maps.containsAddr(function)
                    ownerName = owner['name'] if owner else 'none'
                except Exception:
                    ownerName = 'none'
                print('[CRT ONEXIT] _register_onexit_function table:', hex(table), 'function:', hex(function), 'owner:', ownerName, 'count:', len(callbacks))
            retVal = 0
            regWriteEax(uc, em, retVal)
            pVals[0] = hex(table)
            pVals[1] = hex(function)
            logged_calls = ('_register_onexit_function', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ONEXIT] _register_onexit_function exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_register_onexit_function', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__initterm_e')
    def _initterm_e(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_PIFV *', '_PIFV *']
            pNames = ['First', 'Last']
            ptrSize = 8 if em.arch == 64 else 4
            if em.arch == 64:
                first = int(uc.reg_read(UC_X86_REG_RCX))
                last = int(uc.reg_read(UC_X86_REG_RDX))
                pVals = [first, last]
            else:
                sp = uc.reg_read(UC_X86_REG_ESP)
                first = emuHelpers.readPointer(uc, sp + 4, 4)
                last = emuHelpers.readPointer(uc, sp + 8, 4)
                pVals = [first, last]
            print('\n[INITTERM_E] entered')
            print('[INITTERM_E] callAddr:', hex(int(callAddr)))
            print('[INITTERM_E] arch:', em.arch)
            print('[INITTERM_E] First:', hex(int(first)))
            print('[INITTERM_E] Last :', hex(int(last)))
            callbacks = []
            slotRows = []
            if first and last and (last >= first):
                count = int((last - first) // ptrSize)
                print('[INITTERM_E] slot count:', count)
                i = 0
                while i < count:
                    slot = first + i * ptrSize
                    try:
                        target = emuHelpers.readPointer(uc, slot, ptrSize)
                        owner = None
                        try:
                            owner = peInfo.maps.containsAddr(int(target))
                        except Exception:
                            owner = None
                        ownerName = owner['name'] if owner else 'none'
                        slotRows.append((i, slot, target, ownerName))
                        if target != 0:
                            print('[INITTERM_E] slot', i, 'slotVa', hex(int(slot)), 'target', hex(int(target)), 'owner', ownerName)
                        if target != 0:
                            callbacks.append(target)
                    except Exception as slotError:
                        print('[INITTERM_E] slot read failed', i, hex(int(slot)), slotError)
                    i += 1
            else:
                print('[INITTERM_E] invalid or empty range')
            pVals[0] = hex(first)
            pVals[1] = hex(last)
            retVal = 0
            retValStr = hex(retVal)
            try:
                hookAPIs.outFile.write('\n\t[INITTERM_E] First=' + hex(int(first)) + ' Last=' + hex(int(last)) + ' nonzeroCallbacks=' + str(len(callbacks)))
                for i, slot, target, ownerName in slotRows:
                    hookAPIs.outFile.write('\n\t[INITTERM_E] slot ' + str(i) + ' slotVa=' + hex(int(slot)) + ' target=' + hex(int(target)) + ' owner=' + str(ownerName))
            except Exception:
                pass
            if not callbacks:
                print('[INITTERM_E] no nonzero callbacks; returning 0 normally')
                regWriteEax(uc, em, retVal)
                logged_calls = ('_initterm_e', hex(callAddr), retValStr, 'int', pVals, pTypes, pNames, False)
                return (logged_calls, 0)
            sp = emuHelpers.getStackPointer(uc, em)
            origRet = emuHelpers.readPointer(uc, sp, ptrSize)
            print('[INITTERM_E] original return:', hex(int(origRet)))
            em.inittermState = {'kind': '_initterm_e', 'callbacks': callbacks, 'index': 0, 'returnAddress': origRet, 'shadowActive': False}
            if not hasattr(em, 'inittermContinueVa') or int(getattr(em, 'inittermContinueVa', 0) or 0) == 0:
                em.inittermContinueVa = crtCore.initInittermContinueThunk(uc, em)
            print('[INITTERM_E] continue thunk:', hex(int(em.inittermContinueVa)))
            print('[INITTERM_E] dispatching first callback:', hex(int(callbacks[0])))
            crtCore.dispatchInittermCallback(uc, em, callbacks[0])
            if em.arch == 64:
                nextIp = uc.reg_read(UC_X86_REG_RIP)
                nextSp = uc.reg_read(UC_X86_REG_RSP)
            else:
                nextIp = uc.reg_read(UC_X86_REG_EIP)
                nextSp = uc.reg_read(UC_X86_REG_ESP)
            print('[INITTERM_E] after dispatch IP:', hex(int(nextIp)), 'SP:', hex(int(nextSp)))
            em.api_control_transferred = True
            logged_calls = ['_initterm_e', hex(callAddr), retValStr, 'int', pVals, pTypes, pNames, False]
            em.inittermState['logRecord'] = logged_calls
            return (logged_calls, 0)
        except Exception as e:
            print('[INITTERM_E] exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_initterm_e', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__initterm')
    def _initterm(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_PVFV *', '_PVFV *']
            pNames = ['First', 'Last']
            ptrSize = 8 if em.arch == 64 else 4
            if em.arch == 64:
                first = int(uc.reg_read(UC_X86_REG_RCX))
                last = int(uc.reg_read(UC_X86_REG_RDX))
                pVals = [first, last]
            else:
                sp = uc.reg_read(UC_X86_REG_ESP)
                first = emuHelpers.readPointer(uc, sp + 4, 4)
                last = emuHelpers.readPointer(uc, sp + 8, 4)
                pVals = [first, last]
            print('\n[INITTERM] entered')
            print('[INITTERM] callAddr:', hex(int(callAddr)))
            print('[INITTERM] arch:', em.arch)
            print('[INITTERM] First:', hex(int(first)))
            print('[INITTERM] Last :', hex(int(last)))
            callbacks = []
            slotRows = []
            if first and last and (last >= first):
                count = int((last - first) // ptrSize)
                print('[INITTERM] slot count:', count)
                i = 0
                while i < count:
                    slot = first + i * ptrSize
                    try:
                        target = emuHelpers.readPointer(uc, slot, ptrSize)
                        owner = None
                        try:
                            owner = peInfo.maps.containsAddr(int(target))
                        except Exception:
                            owner = None
                        ownerName = owner['name'] if owner else 'none'
                        slotRows.append((i, slot, target, ownerName))
                        if target != 0:
                            print('[INITTERM] slot', i, 'slotVa', hex(int(slot)), 'target', hex(int(target)), 'owner', ownerName)
                        if target != 0:
                            callbacks.append(target)
                    except Exception as slotError:
                        print('[INITTERM] slot read failed', i, hex(int(slot)), slotError)
                    i += 1
            else:
                print('[INITTERM] invalid or empty range')
            pVals[0] = hex(first)
            pVals[1] = hex(last)
            try:
                hookAPIs.outFile.write('\n\t[INITTERM] First=' + hex(int(first)) + ' Last=' + hex(int(last)) + ' nonzeroCallbacks=' + str(len(callbacks)))
                for i, slot, target, ownerName in slotRows:
                    hookAPIs.outFile.write('\n\t[INITTERM] slot ' + str(i) + ' slotVa=' + hex(int(slot)) + ' target=' + hex(int(target)) + ' owner=' + str(ownerName))
            except Exception:
                pass
            if not callbacks:
                print('[INITTERM] no nonzero callbacks; returning normally')
                logged_calls = ('_initterm', hex(callAddr), 'NONE', 'VOID', pVals, pTypes, pNames, False)
                return (logged_calls, 0)
            sp = emuHelpers.getStackPointer(uc, em)
            origRet = emuHelpers.readPointer(uc, sp, ptrSize)
            print('[INITTERM] original return:', hex(int(origRet)))
            em.inittermState = {'kind': '_initterm', 'callbacks': callbacks, 'index': 0, 'returnAddress': origRet, 'shadowActive': False}
            if not hasattr(em, 'inittermContinueVa') or int(getattr(em, 'inittermContinueVa', 0) or 0) == 0:
                em.inittermContinueVa = crtCore.initInittermContinueThunk(uc, em)
            print('[INITTERM] continue thunk:', hex(int(em.inittermContinueVa)))
            print('[INITTERM] dispatching first callback:', hex(int(callbacks[0])))
            crtCore.dispatchInittermCallback(uc, em, callbacks[0])
            if em.arch == 64:
                nextIp = uc.reg_read(UC_X86_REG_RIP)
                nextSp = uc.reg_read(UC_X86_REG_RSP)
            else:
                nextIp = uc.reg_read(UC_X86_REG_EIP)
                nextSp = uc.reg_read(UC_X86_REG_ESP)
            print('[INITTERM] after dispatch IP:', hex(int(nextIp)), 'SP:', hex(int(nextSp)))
            em.api_control_transferred = True
            logged_calls = ('_initterm', hex(callAddr), 'NONE', 'VOID', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[INITTERM] exception:', e)
            print(traceback.format_exc())
            logged_calls = ('_initterm', hex(callAddr), 'NONE', 'VOID', [], [], [], False)
            return (logged_calls, 0)

    @add_alias('__controlfp')
    def _controlfp(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['unsigned int', 'unsigned int']
            pNames = ['new', 'Mask']
            stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
            pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
            newValue = int(pVals[0])
            mask = int(pVals[1])
            newState = self.crtCore.floatingPointOperation(uc, em, 'control', [newValue, mask, True])
            pVals[0] = hex(newValue)
            pVals[1] = hex(mask)
            retVal = newState
            if not em.api_control_transferred:
                regWriteEax(uc, em, retVal)
            logged_calls = ('_controlfp', hex(callAddr), hex(retVal), 'unsigned int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CONTROLFP] _controlfp exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_controlfp', hex(callAddr), hex(0), 'unsigned int', [], [], [], False)
            return (logged_calls, 0)

    # @add_alias('__controlfp')
    # def _controlfp(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
    #     try:
    #         pTypes = ['unsigned int', 'unsigned int']
    #         pNames = ['new', 'Mask']
    #         pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
    #         newValue = int(pVals[0])
    #         mask = int(pVals[1])
    #         ptrSize = 8 if em.arch == 64 else 4
    #         info = peInfo.peDict.get('main')
    #         crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
    #         oldState = int(crtData.get('controlfp', 0))
    #         newState = oldState & (~mask & 4294967295) | newValue & mask
    #         newState = newState & 4294967295
    #         crtData['controlfp'] = newState
    #         crtData['controlfpLastNewValue'] = newValue
    #         crtData['controlfpLastMask'] = mask
    #         pVals[0] = hex(newValue)
    #         pVals[1] = hex(mask)
    #         retVal = newState
    #         regWriteEax(uc, em, retVal)
    #         logged_calls = ('_controlfp', hex(callAddr), hex(retVal), 'unsigned int', pVals, pTypes, pNames, False)
    #         return (logged_calls, 0)
    #     except Exception as e:
    #         print('[CRT CONTROLFP] _controlfp_s exception:', e)
    #         print(traceback.format_exc())
    #         regWriteEax(uc, em, 0)
    #         logged_calls = ('_controlfp_s', hex(callAddr), hex(0), 'errno_t', [], [], [], False)
    #         return (logged_calls, 0)

    @add_alias('__controlfp_s')
    def _controlfp_s(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['unsigned int *', 'unsigned int', 'unsigned int']
            pNames = ['CurrentState', 'NewValue', 'Mask']
            stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
            pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
            currentState = int(pVals[0])
            newValue = int(pVals[1])
            mask = int(pVals[2])
            oldState = em.crt.getFloatingPointState(uc).currentControl()
            retVal = self.crtCore.floatingPointOperation(uc, em, 'control', [newValue, mask, True, True, currentState], secure=True)
            newState = em.crt.getFloatingPointState(uc).currentControl()
            pVals[0] = hex(currentState)
            pVals[1] = hex(newValue)
            pVals[2] = hex(mask)
            print('[CRT CONTROLFP] _controlfp_s currentState:', hex(currentState), 'newValue:', hex(newValue), 'mask:', hex(mask), 'old:', hex(oldState), 'new:', hex(newState))
            if not em.api_control_transferred:
                regWriteEax(uc, em, retVal)
            logged_calls = ('_controlfp_s', hex(callAddr), hex(retVal), 'errno_t', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CONTROLFP] _controlfp_s exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 14)
            logged_calls = ('_controlfp_s', hex(callAddr), hex(14), 'errno_t', [], [], [], False)
            return (logged_calls, 0)

    # @add_alias('__controlfp_s')
    # def _controlfp_s(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
    #     try:
    #         pTypes = ['unsigned int *', 'unsigned int', 'unsigned int']
    #         pNames = ['CurrentState', 'NewValue', 'Mask']
    #         pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
    #         currentState = int(pVals[0])
    #         newValue = int(pVals[1])
    #         mask = int(pVals[2])
    #         ptrSize = 8 if em.arch == 64 else 4
    #         info = peInfo.peDict.get('main')
    #         crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
    #         oldState = int(crtData.get('controlfp', 0))
    #         newState = oldState & (~mask & 4294967295) | newValue & mask
    #         newState = newState & 4294967295
    #         crtData['controlfp'] = newState
    #         crtData['controlfpLastNewValue'] = newValue
    #         crtData['controlfpLastMask'] = mask
    #         if currentState != 0:
    #             try:
    #                 uc.mem_write(currentState, int(newState).to_bytes(4, 'little'))
    #             except Exception as writeError:
    #                 print('[CRT CONTROLFP] failed writing CurrentState', hex(currentState), writeError)
    #         pVals[0] = hex(currentState)
    #         pVals[1] = hex(newValue)
    #         pVals[2] = hex(mask)
    #         print('[CRT CONTROLFP] _controlfp_s currentState:', hex(currentState), 'newValue:', hex(newValue), 'mask:', hex(mask), 'old:', hex(oldState), 'new:', hex(newState))
    #         retVal = 0
    #         regWriteEax(uc, em, retVal)
    #         logged_calls = ('_controlfp_s', hex(callAddr), hex(retVal), 'errno_t', pVals, pTypes, pNames, False)
    #         return (logged_calls, 0)
    #     except Exception as e:
    #         print('[CRT CONTROLFP] _controlfp_s exception:', e)
    #         print(traceback.format_exc())
    #         regWriteEax(uc, em, 0)
    #         logged_calls = ('_controlfp_s', hex(callAddr), hex(0), 'errno_t', [], [], [], False)
    #         return (logged_calls, 0)


    @add_alias('__get_narrow_winmain_command_line')
    def _get_narrow_winmain_command_line(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            retVal = crt.getNarrowWinmainCommandLineVa(uc, em)
            try:
                if emuHelpers.crtCommandLineDebug:
                    print('[CRT CMD] _get_narrow_winmain_command_line ret:', hex(retVal))
            except Exception:
                pass
            regWriteEax(uc, em, retVal)
            logged_calls = ('_get_narrow_winmain_command_line', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CMD] _get_narrow_winmain_command_line exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_get_narrow_winmain_command_line', hex(callAddr), hex(0), 'char *', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__set_app_type')
    def _set_app_type(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_crt_app_type']
            pNames = ['Type']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            appType = int(pVals[0])
            crtData, ptrSize = crt.getCrtStateForHook(uc, em)
            crtData['appType'] = appType
            pVals[0] = hex(appType)
            if emuHelpers.crtStartupStateDebug:
                print('[CRT STATE] _set_app_type appType:', hex(appType))
            regWriteEax(uc, em, 0)
            logged_calls = ('_set_app_type', hex(callAddr), 'NONE', 'void', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT STATE] _set_app_type exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_set_app_type', hex(callAddr), 'NONE', 'void', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__set_fmode')
    def _set_fmode(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['int']
            pNames = ['Mode']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            mode = int(pVals[0])
            crtData, ptrSize = crt.getCrtStateForHook(uc, em)
            crt.ensureCrtDwordVa(uc, crtData, 'fmode', 0)
            crt.writeCrtDwordState(uc, crtData, 'fmode', mode)
            pVals[0] = hex(mode)
            if emuHelpers.crtStartupStateDebug:
                print('[CRT STATE] _set_fmode mode:', hex(mode), 'fmodeVa:', hex(int(crtData.get('fmodeVa', 0) or 0)))
            retVal = 0
            regWriteEax(uc, em, retVal)
            logged_calls = ('_set_fmode', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT STATE] _set_fmode exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_set_fmode', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__set_new_mode')
    def _set_new_mode(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['int']
            pNames = ['NewMode']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            newMode = int(pVals[0])
            crtData, ptrSize = crt.getCrtStateForHook(uc, em)
            prevMode = int(crtData.get('newMode', 0) or 0)
            crtData['newMode'] = newMode
            pVals[0] = hex(newMode)
            if emuHelpers.crtStartupStateDebug:
                print('[CRT STATE] _set_new_mode newMode:', hex(newMode), 'prev:', hex(prevMode))
            regWriteEax(uc, em, prevMode)
            logged_calls = ('_set_new_mode', hex(callAddr), hex(prevMode), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT STATE] _set_new_mode exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_set_new_mode', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__configthreadlocale')
    def _configthreadlocale(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['flag']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'configThread', pVals, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_configthreadlocale', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0



    @add_alias('__configure_narrow_argv')
    def _configure_narrow_argv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['_crt_argv_mode']
        pNames = ['mode']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        retVal = 0
        try:
            startup = em.crt.getStartupState(uc)
            startup.ensureGlobals()
            retVal = startup.configure(False, pVals[0] & 4294967295)
        except CrtParameterError as error:
            print('[CRT ARGV]', error)
            retVal = 22
            self.crtCore.beginInvalidParameter(uc, em, result=22, errnoValue=22)
        except MemoryError as error:
            print('[CRT ARGV]', error)
            retVal = 12
            em.crt.errno = 12
        pVals[0] = str(pVals[0]) + ' ' + {0: 'no_arguments', 1: 'unexpanded_arguments', 2: 'expanded_arguments'}.get(int(pVals[0]), 'invalid')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & (1 << em.arch) - 1)
        loggedCalls = ('_configure_narrow_argv', hex(callAddr), hex(retVal & (1 << em.arch) - 1), 'errno_t', pVals, pTypes, pNames, False)
        return (loggedCalls, 0)


    @add_alias('__crt_atexit')
    def _crt_atexit(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_PVFV']
            pNames = ['Function']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            callback = int(pVals[0])
            ptrSize = 8 if em.arch == 64 else 4
            info = peInfo.peDict.get('main')
            crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
            if 'atexitCallbacks' not in crtData:
                crtData['atexitCallbacks'] = []
            if callback != 0:
                crtData['atexitCallbacks'].append(callback)
            crtData['atexitCallbackCount'] = len(crtData['atexitCallbacks'])
            pVals[0] = hex(callback)
            crtAtexitDebug = True
            if crtAtexitDebug:
                try:
                    owner = peInfo.maps.containsAddr(callback)
                    ownerName = owner['name'] if owner else 'none'
                except Exception:
                    ownerName = 'none'
                print('[CRT ATEXIT] callback:', hex(callback), 'owner:', ownerName, 'count:', crtData['atexitCallbackCount'])
            retVal = 0
            regWriteEax(uc, em, retVal)
            logged_calls = ('_crt_atexit', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ATEXIT] exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_crt_atexit', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p__commode')
    def _p__commode(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            ptrSize = 8 if em.arch == 64 else 4
            info = peInfo.peDict.get('main')
            crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
            commodeVa = int(crtData['commodeVa'])
            try:
                uc.mem_write(commodeVa, peInfo.packDword(int(crtData.get('commode', 0))))
            except Exception:
                pass
            regWriteEax(uc, em, commodeVa)
            logged_calls = ('__p__commode', hex(callAddr), hex(commodeVa), 'int *', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print(e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p__commode', hex(callAddr), hex(0), 'int *', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p___argv')
    def _p___argv(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvGlobals(uc, em)
            retVal = int(crtData['argvGlobalVa'])
            print('[CRT ARGV] __p___argv argvGlobalVa:', hex(retVal), 'argvVa:', hex(int(crtData.get('argvVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p___argv', hex(callAddr), hex(retVal), 'char ***', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ARGV] __p___argv exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p___argv', hex(callAddr), hex(0), 'char ***', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p___argc')
    def _p___argc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvGlobals(uc, em)
            retVal = int(crtData['argcVa'])
            print('[CRT ARGV] __p___argc argcVa:', hex(retVal), 'argc:', int(crtData.get('argc', 1)))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p___argc', hex(callAddr), hex(retVal), 'int *', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ARGV] __p___argc exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p___argc', hex(callAddr), hex(0), 'int *', [], [], [], False)
            return (logged_calls, 0)

    @add_alias('__p___wargv')
    def _p___wargv(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvEnvGlobals(uc, em)
            retVal = int(crtData['wargvGlobalVa'])
            if emuHelpers.crtArgvEnvDebug:
                print('[CRT ARGV] __p___wargv wargvGlobalVa:', hex(retVal), 'wargvVa:', hex(int(crtData.get('wargvVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p___wargv', hex(callAddr), hex(retVal), 'wchar_t ***', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ARGV] __p___wargv exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p___wargv', hex(callAddr), hex(0), 'wchar_t ***', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p___wargc')
    def _p___wargc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvEnvGlobals(uc, em)
            retVal = int(crtData['wargcVa'])
            if emuHelpers.crtArgvEnvDebug:
                print('[CRT ARGV] __p___wargc wargcVa:', hex(retVal), 'argc:', int(crtData.get('argc', 1)))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p___wargc', hex(callAddr), hex(retVal), 'int *', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ARGV] __p___wargc exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p___wargc', hex(callAddr), hex(0), 'int *', [], [], [], False)
            return (logged_calls, 0)

    @add_alias('__get_initial_narrow_environment')
    def _get_initial_narrow_environment(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvGlobals(uc, em)
            retVal = int(crtData.get('initialEnvVa', 0))
            print('[CRT ENV] _get_initial_narrow_environment initialEnvVa:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('_get_initial_narrow_environment', hex(callAddr), hex(retVal), 'char **', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ENV] _get_initial_narrow_environment exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_get_initial_narrow_environment', hex(callAddr), hex(0), 'char **', [], [], [], False)
            return (logged_calls, 0)

    @add_alias('__get_initial_wide_environment')
    def _get_initial_wide_environment(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvEnvGlobals(uc, em)
            retVal = int(crtData['initialWenvVa'])
            if emuHelpers.crtArgvEnvDebug:
                print('[CRT ENV] _get_initial_wide_environment initialWenvVa:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('_get_initial_wide_environment', hex(callAddr), hex(retVal), 'wchar_t **', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ENV] _get_initial_wide_environment exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_get_initial_wide_environment', hex(callAddr), hex(0), 'wchar_t **', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__initialize_narrow_environment')
    def _initialize_narrow_environment(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvGlobals(uc, em)
            crtData['narrowEnvironmentInitialized'] = True
            retVal = 0
            regWriteEax(uc, em, retVal)
            print('[CRT ENV] _initialize_narrow_environment envVa:', hex(int(crtData.get('envVa', 0))), 'ret:', hex(retVal))
            logged_calls = ('_initialize_narrow_environment', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ENV] _initialize_narrow_environment exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_initialize_narrow_environment', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__initialize_wide_environment')
    def _initialize_wide_environment(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvEnvGlobals(uc, em)
            crtData['wideEnvironmentInitialized'] = True
            retVal = 0
            regWriteEax(uc, em, retVal)
            if emuHelpers.crtArgvEnvDebug:
                print('[CRT ENV] _initialize_wide_environment wenvVa:', hex(int(crtData.get('wenvVa', 0))), 'ret:', hex(retVal))
            logged_calls = ('_initialize_wide_environment', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ENV] _initialize_wide_environment exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('_initialize_wide_environment', hex(callAddr), hex(0), 'int', [], [], [], False)
            return (logged_calls, 0)

    @add_alias('__p__environ')
    def _p__environ(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvEnvGlobals(uc, em)
            retVal = int(crtData['environGlobalVa'])
            if emuHelpers.crtArgvEnvDebug:
                print('[CRT ENV] __p__environ environGlobalVa:', hex(retVal), 'envVa:', hex(int(crtData.get('envVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p__environ', hex(callAddr), hex(retVal), 'char ***', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ENV] __p__environ exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p__environ', hex(callAddr), hex(0), 'char ***', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p__wenviron')
    def _p__wenviron(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvEnvGlobals(uc, em)
            retVal = int(crtData['wenvironGlobalVa'])
            if emuHelpers.crtArgvEnvDebug:
                print('[CRT ENV] __p__wenviron wenvironGlobalVa:', hex(retVal), 'wenvVa:', hex(int(crtData.get('wenvVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p__wenviron', hex(callAddr), hex(retVal), 'wchar_t ***', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ENV] __p__wenviron exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p__wenviron', hex(callAddr), hex(0), 'wchar_t ***', [], [], [], False)
            return (logged_calls, 0)

    @add_alias('__p___initenv')
    def _p___initenv(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvEnvGlobals(uc, em)
            retVal = int(crtData['initenvGlobalVa'])
            if emuHelpers.crtArgvEnvDebug:
                print('[CRT ENV] __p___initenv initenvGlobalVa:', hex(retVal), 'envVa:', hex(int(crtData.get('envVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p___initenv', hex(callAddr), hex(retVal), 'char ***', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ENV] __p___initenv exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p___initenv', hex(callAddr), hex(0), 'char ***', [], [], [], False)
            return (logged_calls, 0)

    @add_alias('__p___winitenv')
    def _p___winitenv(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtArgvEnvGlobals(uc, em)
            retVal = int(crtData['winitenvGlobalVa'])
            if emuHelpers.crtArgvEnvDebug:
                print('[CRT ENV] __p___winitenv winitenvGlobalVa:', hex(retVal), 'wenvVa:', hex(int(crtData.get('wenvVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p___winitenv', hex(callAddr), hex(retVal), 'wchar_t ***', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ENV] __p___winitenv exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p___winitenv', hex(callAddr), hex(0), 'wchar_t ***', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p__acmdln')
    def _p__acmdln(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtCommandLineGlobals(uc, em)
            retVal = int(crtData['acmdlnGlobalVa'])
            if emuHelpers.crtCommandLineDebug:
                print('[CRT CMD] __p__acmdln acmdlnGlobalVa:', hex(retVal), 'acmdlnVa:', hex(int(crtData.get('acmdlnVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p__acmdln', hex(callAddr), hex(retVal), 'char **', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CMD] __p__acmdln exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p__acmdln', hex(callAddr), hex(0), 'char **', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p__wcmdln')
    def _p__wcmdln(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtCommandLineGlobals(uc, em)
            retVal = int(crtData['wcmdlnGlobalVa'])
            if emuHelpers.crtCommandLineDebug:
                print('[CRT CMD] __p__wcmdln wcmdlnGlobalVa:', hex(retVal), 'wcmdlnVa:', hex(int(crtData.get('wcmdlnVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p__wcmdln', hex(callAddr), hex(retVal), 'wchar_t **', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CMD] __p__wcmdln exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p__wcmdln', hex(callAddr), hex(0), 'wchar_t **', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p__pgmptr')
    def _p__pgmptr(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtCommandLineGlobals(uc, em)
            retVal = int(crtData['pgmptrGlobalVa'])
            if emuHelpers.crtCommandLineDebug:
                print('[CRT CMD] __p__pgmptr pgmptrGlobalVa:', hex(retVal), 'pgmptrVa:', hex(int(crtData.get('pgmptrVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p__pgmptr', hex(callAddr), hex(retVal), 'char **', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CMD] __p__pgmptr exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p__pgmptr', hex(callAddr), hex(0), 'char **', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p__wpgmptr')
    def _p__wpgmptr(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtCommandLineGlobals(uc, em)
            retVal = int(crtData['wpgmptrGlobalVa'])
            if emuHelpers.crtCommandLineDebug:
                print('[CRT CMD] __p__wpgmptr wpgmptrGlobalVa:', hex(retVal), 'wpgmptrVa:', hex(int(crtData.get('wpgmptrVa', 0))))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p__wpgmptr', hex(callAddr), hex(retVal), 'wchar_t **', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CMD] __p__wpgmptr exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p__wpgmptr', hex(callAddr), hex(0), 'wchar_t **', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__p__fmode')
    def _p__fmode(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = []
            crtData, ptrSize = crt.ensureCrtCommandLineGlobals(uc, em)
            retVal = int(crtData['fmodeVa'])
            if emuHelpers.crtCommandLineDebug:
                value = crt.readCrtDwordState(uc, crtData, 'fmode', 0)
                print('[CRT STATE] __p__fmode fmodeVa:', hex(retVal), 'value:', hex(value))
            regWriteEax(uc, em, retVal)
            logged_calls = ('__p__fmode', hex(callAddr), hex(retVal), 'int *', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT STATE] __p__fmode exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__p__fmode', hex(callAddr), hex(0), 'int *', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__get_pgmptr')
    def _get_pgmptr(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['char **']
            pNames = ['pValue']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pValue = int(pVals[0])
            crtData, ptrSize = crt.ensureCrtCommandLineGlobals(uc, em)
            if pValue == 0:
                retVal = 22
            else:
                uc.mem_write(pValue, int(crtData['pgmptrVa']).to_bytes(ptrSize, 'little'))
                retVal = 0
            pVals[0] = hex(pValue)
            if emuHelpers.crtCommandLineDebug:
                print('[CRT CMD] _get_pgmptr pValue:', hex(pValue), 'pgmptrVa:', hex(int(crtData.get('pgmptrVa', 0))), 'ret:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('_get_pgmptr', hex(callAddr), hex(retVal), 'errno_t', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CMD] _get_pgmptr exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 22)
            logged_calls = ('_get_pgmptr', hex(callAddr), hex(22), 'errno_t', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__get_wpgmptr')
    def _get_wpgmptr(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['wchar_t **']
            pNames = ['pValue']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pValue = int(pVals[0])
            crtData, ptrSize = crt.ensureCrtCommandLineGlobals(uc, em)
            if pValue == 0:
                retVal = 22
            else:
                uc.mem_write(pValue, int(crtData['wpgmptrVa']).to_bytes(ptrSize, 'little'))
                retVal = 0
            pVals[0] = hex(pValue)
            if emuHelpers.crtCommandLineDebug:
                print('[CRT CMD] _get_wpgmptr pValue:', hex(pValue), 'wpgmptrVa:', hex(int(crtData.get('wpgmptrVa', 0))), 'ret:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('_get_wpgmptr', hex(callAddr), hex(retVal), 'errno_t', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT CMD] _get_wpgmptr exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 22)
            logged_calls = ('_get_wpgmptr', hex(callAddr), hex(22), 'errno_t', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__get_fmode')
    def _get_fmode(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['int *']
            pNames = ['pMode']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pMode = int(pVals[0])
            crtData, ptrSize = crt.ensureCrtCommandLineGlobals(uc, em)
            if pMode == 0:
                retVal = 22
            else:
                value = crt.readCrtDwordState(uc, crtData, 'fmode', 0)
                uc.mem_write(pMode, int(value).to_bytes(4, 'little'))
                retVal = 0
            pVals[0] = hex(pMode)
            if emuHelpers.crtCommandLineDebug:
                print('[CRT STATE] _get_fmode pMode:', hex(pMode), 'value:', hex(int(crtData.get('fmode', 0))), 'ret:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('_get_fmode', hex(callAddr), hex(retVal), 'errno_t', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT STATE] _get_fmode exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 22)
            logged_calls = ('_get_fmode', hex(callAddr), hex(22), 'errno_t', [], [], [], False)
            return (logged_calls, 0)


    def strcpy(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['char*', 'char*']
            pNames = ['destination', 'source']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pDestination = pVals[0]
            pSource = pVals[1]
            pVals[0] = f'{hex(pDestination)} -> {emuHelpers.read_string(uc, pDestination, raw=True)!r}'
            pVals[1] = f'{hex(pSource)} -> {emuHelpers.read_string(uc, pSource, raw=True)!r}'
            data = b''
            i = 0
            while (char := uc.mem_read(pSource + i, 1)) != b'\x00':
                data += char
                i += 1
            data += b'\x00'
            uc.mem_write(pDestination, data)
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retVal = pDestination
            retValStr = f'{hex(pDestination)} -> {emuHelpers.read_string(uc, pDestination, raw=True)!r}'
            regWriteEax(uc, em, retVal)
            logged_calls = ('strcpy', hex(callAddr), retValStr, 'char*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def strncpy(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['char*', 'char', 'size_t']
            pNames = ['destination', 'source', 'num']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pDestination = pVals[0]
            pSource = pVals[1]
            pNum = pVals[2]
            pVals[0] = f'{hex(pDestination)} -> {emuHelpers.read_string(uc, pDestination, raw=True)!r}'
            pVals[1] = f'{hex(pSource)} -> {emuHelpers.read_string(uc, pSource, raw=True)!r}'
            data = b''
            for i in range(pNum):
                char = uc.mem_read(pSource + i, 1)
                if char == b'\x00':
                    data += b'\x00' * (pNum - i)
                    break
                data += char
            uc.mem_write(pDestination, data)
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retVal = pDestination
            retValStr = f'{hex(pDestination)} -> {emuHelpers.read_string(uc, pDestination, raw=True)!r}'
            regWriteEax(uc, em, retVal)
            logged_calls = ('strncpy', hex(callAddr), retValStr, 'char*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def strtok(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['char*', 'const char*']
            pNames = ['str', 'delim']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pStr = pVals[0]
            pDelim = pVals[1]
            if pStr != 0:
                pVals[0] = f'{hex(pStr)} -> {emuHelpers.read_string(uc, pStr, raw=True)!r}'
            else:
                pVals[0] = 'NULL'
            pVals[1] = f'{hex(pDelim)} -> {emuHelpers.read_string(uc, pDelim, raw=True)!r}'
            if pStr != 0:
                current = pStr
            else:
                current = self.strtok_next
            if current is None or current == 0:
                regWriteEax(uc, em, 0)
                logged_calls = ('strtok', hex(callAddr), 'NULL', 'char*', pVals, pTypes, pNames, False)
                return (logged_calls, 0)
            delim_bytes = bytearray()
            offset = 0
            while True:
                ch = uc.mem_read(pDelim + offset, 1)[0]
                if ch == 0:
                    break
                delim_bytes.append(ch)
                offset += 1
            delim_set = set(delim_bytes)
            while True:
                ch = uc.mem_read(current, 1)[0]
                if ch == 0:
                    self.strtok_next = None
                    regWriteEax(uc, em, 0)
                    logged_calls = ('strtok', hex(callAddr), 'NULL', 'char*', pVals, pTypes, pNames, False)
                    return (logged_calls, 0)
                if ch in delim_set:
                    current += 1
                    continue
                break
            token_start = current
            while True:
                ch = uc.mem_read(current, 1)[0]
                if ch == 0:
                    self.strtok_next = None
                    break
                if ch in delim_set:
                    uc.mem_write(current, b'\x00')
                    self.strtok_next = current + 1
                    break
                current += 1
            retVal = token_start
            retValStr = f'{hex(retVal)} -> {emuHelpers.read_string(uc, retVal, raw=True)!r}'
            regWriteEax(uc, em, retVal)
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            logged_calls = ('strtok', hex(callAddr), retValStr, 'char*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()

    @add_alias('__o_memset')
    @add_alias('_o_memset')
    def memset(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void*', 'int', 'size_t']
        pNames = ['dest', 'value', 'count']
        pVals = makeArgVals(uc, em, esp, len(pTypes))
        destination, value, count = pVals

        if count:
            uc.mem_write(destination, bytes([value & 0xFF]) * count)

        regWriteEax(uc, em, destination)
        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        logged_calls = (
            'memset', hex(callAddr), hex(destination), 'void*',
            pVals, pTypes, pNames, False
        )
        return logged_calls, 0

    @add_alias('__free_dbg')
    def _free_dbg(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void*', 'int']
        pNames = ['userData', 'blockType']
        pVals = makeArgVals(uc, em, esp, len(pTypes))

        _, cleanBytes = self.free(uc, eip, esp, export_dict, callAddr, em)

        pTypes, pVals = findStringsParms(uc, pTypes, pVals, skip=[])
        logged_calls = (
            '_free_dbg', hex(callAddr), '', 'void',
            pVals, pTypes, pNames, False
        )
        return logged_calls, cleanBytes
    def memcpy(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['void*', 'const void*', 'size_t']
            pNames = ['destination', 'source', 'num']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pDestination = pVals[0]
            pSource = pVals[1]
            pNum = pVals[2]
            MAX_SIZE = 20
            try:
                data = uc.mem_read(pSource, pNum)
            except UcError:
                data = b'\x00' * pNum
                pVals[1] = f'{peInfo.red}{hex(pSource)} is unmapped or unreadable, replacing data with nulls!{peInfo.res}'
            else:
                pVals[1] = f"{hex(pSource)} -> {data[:MAX_SIZE].hex()}{(f'...' if len(data) > MAX_SIZE else '')}"
            try:
                uc.mem_write(pDestination, bytes(data))
            except UcError:
                retValStr = f'{peInfo.red}{hex(pSource)} could not be written to!{peInfo.res}'
            else:
                retValStr = f"{hex(pDestination)} -> {data[:MAX_SIZE].hex()}{(f'...' if len(data) > MAX_SIZE else '')}"
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[1])
            retVal = pDestination
            regWriteEax(uc, em, retVal)
            logged_calls = ('memcpy', hex(callAddr), retValStr, 'char*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print(traceback.format_exc())


    def wcscpy(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['wchar_t*', 'wchar_t*']
            pNames = ['destination', 'source']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pDestination = pVals[0]
            pSource = pVals[1]
            pVals[0] = f'{hex(pDestination)} -> {emuHelpers.read_unicode(uc, pDestination, raw=True)!r}'
            pVals[1] = f'{hex(pSource)} -> {emuHelpers.read_unicode(uc, pSource, raw=True)!r}'

            def unicode_iter(uc: Uc, address: int):
                from itertools import count
                for char in (uc.mem_read(address + offset, 2) for offset in count(0, 2)):
                    yield char
                    if char == b'\x00\x00':
                        break
            data = b''
            for char in unicode_iter(uc, pSource):
                data += char
            uc.mem_write(pDestination, data)
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retVal = pDestination
            retValStr = f'{hex(pDestination)} -> {emuHelpers.read_unicode(uc, pDestination, raw=True)!r}'
            regWriteEax(uc, em, retVal)
            logged_calls = ('wcscpy', hex(callAddr), retValStr, 'wchar_t*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def strcat(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['char*', 'char*']
            pNames = ['destination', 'source']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pDestination = pVals[0]
            pSource = pVals[1]
            pVals[0] = f'{hex(pDestination)} -> {emuHelpers.read_string(uc, pDestination, raw=True)!r}'
            pVals[1] = f'{hex(pSource)} -> {emuHelpers.read_string(uc, pSource, raw=True)!r}'
            dst_offset = 0
            while uc.mem_read(pDestination + dst_offset, 1) != b'\x00':
                dst_offset += 1

            def ascii_iter(uc: Uc, address: int):
                from itertools import count
                for char in (uc.mem_read(address + offset, 1) for offset in count(0)):
                    yield char
                    if char == b'\x00':
                        break
            data = bytearray()
            for char in ascii_iter(uc, pSource):
                data += char
            uc.mem_write(pDestination + dst_offset, bytes(data))
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retVal = pDestination
            retValStr = f'{hex(pDestination)} -> {emuHelpers.read_string(uc, pDestination, raw=True)!r}'
            regWriteEax(uc, em, retVal)
            logged_calls = ('strcat', hex(callAddr), retValStr, 'char*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def strncat(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['char*', 'char*', 'size_t']
            pNames = ['destination', 'source', 'num']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pDestination = pVals[0]
            pSource = pVals[1]
            pNum = pVals[2]
            pVals[0] = f'{hex(pDestination)} -> {emuHelpers.read_string(uc, pDestination, raw=True)!r}'
            pVals[1] = f'{hex(pSource)} -> {emuHelpers.read_string(uc, pSource, raw=True)!r}'
            dst_offset = 0
            while uc.mem_read(pDestination + dst_offset, 1) != b'\x00':
                dst_offset += 1
            src_bytes = bytearray()
            for offset in range(pNum):
                char = uc.mem_read(pSource + offset, 1)
                if char == b'\x00':
                    break
                src_bytes.extend(char)
            uc.mem_write(pDestination + dst_offset, bytes(src_bytes) + b'\x00')
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retVal = pDestination
            retValStr = f'{hex(pDestination)} -> {emuHelpers.read_string(uc, pDestination, raw=True)!r}'
            regWriteEax(uc, em, retVal)
            logged_calls = ('strncat', hex(callAddr), retValStr, 'char*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def wcscmp(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['string1', 'string2']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        firstAddress, secondAddress = pVals
        offset = 0
        while True:
            first = unpack('<H', uc.mem_read(firstAddress + offset, 2))[0]
            second = unpack('<H', uc.mem_read(secondAddress + offset, 2))[0]
            if first != second:
                retVal = -1 if first < second else 1
                break
            if first == 0:
                retVal = 0
                break
            offset += 2
        pVals = [hex(firstAddress), hex(secondAddress)]
        regWriteEax(uc, em, retVal & 4294967295)
        loggedCalls = ('wcscmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return (loggedCalls, 0)


    def wcsstr(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['str', 'strSearch']
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        stringAddress, searchAddress = pVals
        searchUnits = []
        while True:
            value = unpack('<H', uc.mem_read(searchAddress + len(searchUnits) * 2, 2))[0]
            if value == 0:
                break
            searchUnits.append(value)
        retVal = stringAddress
        if searchUnits:
            prefixLengths = [0] * len(searchUnits)
            matched = 0
            for index in range(1, len(searchUnits)):
                while matched and searchUnits[index] != searchUnits[matched]:
                    matched = prefixLengths[matched - 1]
                if searchUnits[index] == searchUnits[matched]:
                    matched += 1
                prefixLengths[index] = matched
            matched = 0
            offset = 0
            retVal = 0
            while True:
                value = unpack('<H', uc.mem_read(stringAddress + offset, 2))[0]
                if value == 0:
                    break
                while matched and value != searchUnits[matched]:
                    matched = prefixLengths[matched - 1]
                if value == searchUnits[matched]:
                    matched += 1
                    if matched == len(searchUnits):
                        retVal = stringAddress + offset - (len(searchUnits) - 1) * 2
                        break
                offset += 2
        pVals = [hex(stringAddress), hex(searchAddress)]
        regWriteEax(uc, em, retVal)
        loggedCalls = ('wcsstr', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return (loggedCalls, 0)


    def strcmp(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['const char*', 'const char*']
            pNames = ['str1', 'str2']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pStr1 = pVals[0]
            pStr2 = pVals[1]
            retVal = 0
            i = 0
            while True:
                c1 = uc.mem_read(pStr1 + i, 1)[0]
                c2 = uc.mem_read(pStr2 + i, 1)[0]
                if c1 < c2:
                    retVal = -1
                    break
                elif c1 > c2:
                    retVal = 1
                    break
                elif c1 == 0:
                    retVal = 0
                    break
                i += 1
            pVals[0] = f'{hex(pStr1)} -> {emuHelpers.read_string(uc, pStr1, raw=True)!r}'
            pVals[1] = f'{hex(pStr2)} -> {emuHelpers.read_string(uc, pStr2, raw=True)!r}'
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)
            logged_calls = ('strcmp', hex(callAddr), retValStr, 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def strncmp(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['const char*', 'const char*', 'size_t']
            pNames = ['str1', 'str2', 'n']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pStr1 = pVals[0]
            pStr2 = pVals[1]
            n = pVals[2]
            retVal = 0
            i = 0
            while True and i < n:
                c1 = uc.mem_read(pStr1 + i, 1)[0]
                c2 = uc.mem_read(pStr2 + i, 1)[0]
                if c1 < c2:
                    retVal = -1
                    break
                elif c1 > c2:
                    retVal = 1
                    break
                elif c1 == 0:
                    retVal = 0
                    break
                i += 1
            pVals[0] = f'{hex(pStr1)} -> {emuHelpers.read_string(uc, pStr1, raw=True)!r}'
            pVals[1] = f'{hex(pStr2)} -> {emuHelpers.read_string(uc, pStr2, raw=True)!r}'
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)
            logged_calls = ('strncmp', hex(callAddr), retValStr, 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def wcscat(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['wchar_t*', 'wchar_t*']
            pNames = ['destination', 'source']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pDestination = pVals[0]
            pSource = pVals[1]
            pVals[0] = f'{hex(pDestination)} -> {emuHelpers.read_unicode(uc, pDestination, raw=True)!r}'
            pVals[1] = f'{hex(pSource)} -> {emuHelpers.read_unicode(uc, pSource, raw=True)!r}'

            def unicode_iter(uc: Uc, address: int):
                from itertools import count
                for char in (uc.mem_read(address + offset, 2) for offset in count(0, 2)):
                    yield char
                    if char == b'\x00\x00':
                        break
            for dst_index, _ in enumerate(unicode_iter(uc, pDestination)):
                ...
            dst_offset = dst_index * 2
            from itertools import chain
            uc.mem_write(pDestination + dst_offset, bytes(chain.from_iterable(unicode_iter(uc, pSource))))
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retVal = pDestination
            retValStr = f'{hex(pDestination)} -> {emuHelpers.read_unicode(uc, pDestination, raw=True)!r}'
            regWriteEax(uc, em, retVal)
            logged_calls = ('wcscat', hex(callAddr), retValStr, 'wchar_t*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def strrchr(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['char*', 'int']
            pNames = ['str', 'character']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pStr = pVals[0]
            character = pVals[1]
            pVals[0] = f'{hex(pStr)} -> {emuHelpers.read_string(uc, pStr, raw=True)!r}'
            target_bytes = bytes(c_char(character))
            if character <= 255:
                target_char = chr(character & 255)
                pVals[1] = f'{target_char!r}' if target_char.isprintable() else hex(character)
            else:
                pVals[1] = hex(character)

            def ascii_iter(uc: Uc, address: int):
                from itertools import count
                for char in (uc.mem_read(address + offset, 1) for offset in count(0)):
                    yield char
                    if char == b'\x00':
                        break
            lastOccurance = None
            for offset, char in enumerate(ascii_iter(uc, pStr)):
                if char == target_bytes:
                    lastOccurance = offset
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0, 1])
            retVal = 0 if lastOccurance is None else pStr + lastOccurance
            retValStr = f'{hex(pStr)} -> {emuHelpers.read_string(uc, retVal, raw=True)!r}' if retVal != 0 else 'NULL (0x0)'
            regWriteEax(uc, em, retVal)
            logged_calls = ('strrchr', hex(callAddr), retValStr, 'char*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def wcslen(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['wchar_t*']
            pNames = ['str']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pSrc = pVals[0]
            sourceStr = emuHelpers.read_unicode(uc, pSrc, raw=True)
            pVals[0] = f'{hex(pSrc)} -> {sourceStr!r}'
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0])
            retVal = len(sourceStr)
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)
            logged_calls = ('wcslen', hex(callAddr), retValStr, 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def strlen(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['char*']
            pNames = ['str']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pSrc = pVals[0]
            sourceStr = emuHelpers.read_string(uc, pSrc, raw=True)
            pVals[0] = f'{hex(pSrc)} -> {sourceStr!r}'
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0])
            retVal = len(sourceStr)
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)
            logged_calls = ('strlen', hex(callAddr), retValStr, 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def rand(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = []
            pNames = []
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[])
            em.crt.randstate = c_int64(em.crt.randstate * 214013 + 2531011).value
            retVal = em.crt.randstate >> 16 & 32767
            retValStr = hex(retVal)
            regWriteEax(uc, em, retVal)
            logged_calls = ('rand', hex(callAddr), retValStr, 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    def srand(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['unsigned int']
            pNames = ['seed']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            seed = pVals[0]
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[])
            em.crt.randstate = seed
            retValStr = ''
            logged_calls = ('srand', hex(callAddr), retValStr, 'void', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            import pdb
            print(traceback.format_exc())
            pdb.post_mortem()


    @add_alias('__malloc_base')
    @add_alias('_malloc_base')
    def malloc(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['size_t']
            pNames = ['size']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            size = pVals[0]
            self.crtCore.threadState(uc, em)
            try:
                retVal = em.crt.malloc(uc, size, peInfo.maps, emuSimVals)
            except MemoryError as error:
                em.crt.errno = 12
                retVal = 0
                print('malloc: ENOMEM (12):', error)
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[])
            regWriteEax(uc, em, retVal)
            logged_calls = ('malloc', hex(callAddr), hex(retVal), 'void*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print(e, traceback.format_exc())


    @add_alias('??2@YAPAXI@Z')
    def crt_operator_new(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['size_t']
            pNames = ['size']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            size = pVals[0]
            retVal = em.crt.malloc(uc, size, peInfo.maps, emuSimVals, label='??2@YAPAXI@Z')
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[])
            regWriteEax(uc, em, retVal)
            logged_calls = ('??2@YAPAXI@Z', hex(callAddr), hex(retVal), 'void*', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print(e, traceback.format_exc())


    @add_alias('__free_base')
    @add_alias('_free_base')
    def free(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['void*']
            pNames = ['memblock']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            self.crtCore.threadState(uc, em)
            memblock = pVals[0]
            EFAULT = 14
            try:
                em.crt.free(memblock)
            except ValueError as e:
                em.crt.errno = EFAULT
                print('free error:', *e.args)
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[])
            logged_calls = ('free', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print(e, traceback.format_exc())


    @add_alias('??3@YAXPAX@Z')
    def crt_operator_delete(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['void*']
            pNames = ['memblock']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            memblock = pVals[0]
            EFAULT = 14
            try:
                em.crt.free(memblock)
            except ValueError as e:
                em.crt.errno = EFAULT
                print('free error:', *e.args)
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[])
            logged_calls = ('??3@YAXPAX@Z', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print(e, traceback.format_exc())


    @add_alias('__atexit')
    @add_alias('_atexit')
    def atexit(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_PVFV']
            pNames = ['Function']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            callback = int(pVals[0])
            ptrSize = 8 if em.arch == 64 else 4
            info = peInfo.peDict.get('main')
            crtData = peInfo.getOrCreateCrtRuntimeData(info, uc, ptrSize)
            if 'atexitCallbacks' not in crtData:
                crtData['atexitCallbacks'] = []
            if callback != 0:
                crtData['atexitCallbacks'].append(callback)
                retVal = 0
            else:
                retVal = 22
            crtData['atexitCallbackCount'] = len(crtData['atexitCallbacks'])
            pVals[0] = hex(callback)
            if emuHelpers.crtAtexitDebug:
                try:
                    owner = peInfo.maps.containsAddr(callback)
                    ownerName = owner['name'] if owner else 'none'
                except Exception:
                    ownerName = 'none'
                print('[CRT ATEXIT] atexit callback:', hex(callback), 'owner:', ownerName, 'count:', crtData['atexitCallbackCount'], 'ret:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('atexit', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT ATEXIT] atexit exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 1)
            logged_calls = ('atexit', hex(callAddr), hex(1), 'int', [], [], [], False)
            return (logged_calls, 0)


    def exit(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['status']
        if em.arch == 64:
            esp = uc.reg_read(UC_X86_REG_RSP)
        pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
        self.crtCore.cleanupRuntime(uc, em, pVals[0], terminate=True)
        pVals = [hex(value & 4294967295) for value in pVals]
        loggedCalls = ('exit', hex(callAddr), 'CLEANUP_PENDING' if em.api_control_transferred else 'CLEANUP_RETURNED', 'void', pVals, pTypes, pNames, False)
        return (loggedCalls, 0)


    @add_alias('__exit')
    @add_alias('__Exit')
    @add_alias('_Exit')
    def _exit(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['int']
            pNames = ['status']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            status = int(pVals[0])
            try:
                em.exitStatus = status
            except Exception:
                pass
            pVals[0] = hex(status)
            if emuHelpers.crtExitDebug:
                print('[CRT EXIT] _exit status:', hex(status), 'callbacks not run')
            logged_calls = ('_exit', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT EXIT] _exit exception:', e)
            print(traceback.format_exc())
            logged_calls = ('_exit', hex(callAddr), '', 'void', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__cexit')
    def _cexit(self, uc, eip, esp, export_dict, callAddr, em):
        try:
            pTypes = []
            pNames = []
            if em.arch == 64:
                esp = uc.reg_read(UC_X86_REG_RSP)
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            self.crtCore.cleanupRuntime(uc, em, 0, terminate=False)
            pVals = [hex(value & 4294967295) for value in pVals]
            loggedCalls = ('_cexit', hex(callAddr), 'CLEANUP_PENDING' if em.api_control_transferred else 'CLEANUP_RETURNED', 'void', pVals, pTypes, pNames, False)
            return (loggedCalls, 0)
        except Exception as e:
            print (e, traceback.format_exc())

    @add_alias('__crt_at_quick_exit')
    def _crt_at_quick_exit(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_PVFV']
            pNames = ['Function']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            callback = int(pVals[0])
            callbacks, crtData, ptrSize = crt.getCrtQuickExitCallbacks(uc, em)
            if callback != 0:
                crtData['quickExitCallbacks'].append(callback)
                retVal = 0
            else:
                retVal = 22
            crtData['quickExitCallbackCount'] = len(crtData['quickExitCallbacks'])
            pVals[0] = hex(callback)
            if emuHelpers.crtQuickExitDebug:
                try:
                    owner = peInfo.maps.containsAddr(callback)
                    ownerName = owner['name'] if owner else 'none'
                except Exception:
                    ownerName = 'none'
                print('[CRT QUICK EXIT] _crt_at_quick_exit callback:', hex(callback), 'owner:', ownerName, 'count:', crtData['quickExitCallbackCount'], 'ret:', hex(retVal))
            regWriteEax(uc, em, retVal)
            logged_calls = ('_crt_at_quick_exit', hex(callAddr), hex(retVal), 'int', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT QUICK EXIT] _crt_at_quick_exit exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 1)
            logged_calls = ('_crt_at_quick_exit', hex(callAddr), hex(1), 'int', [], [], [], False)
            return (logged_calls, 0)


    def quick_exit(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['int']
            pNames = ['status']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            status = int(pVals[0])
            callbacks, crtData, ptrSize = crt.getCrtQuickExitCallbacks(uc, em)
            execCallbacks = list(reversed(callbacks))
            pVals[0] = hex(status)
            if emuHelpers.crtQuickExitDebug:
                print('[CRT QUICK EXIT] quick_exit status:', hex(status), 'callbacks:', len(callbacks), 'exec:', [hex(x) for x in execCallbacks])
            if execCallbacks:
                crtData['quickExitCallbacks'] = []
                sp = emuHelpers.getStackPointer(uc, em)
                origRet = emuHelpers.readPointer(uc, sp, ptrSize)
                em.inittermState = {'kind': 'quick_exit', 'callbacks': execCallbacks, 'index': 0, 'returnAddress': int(origRet), 'shadowActive': False, 'exitStatus': int(status)}
                if not hasattr(em, 'inittermContinueVa') or int(getattr(em, 'inittermContinueVa', 0)) == 0:
                    em.inittermContinueVa = crtCore.initInittermContinueThunk(uc, em)
                if emuHelpers.crtQuickExitDebug:
                    print('[CRT QUICK EXIT] dispatching first callback:', hex(int(execCallbacks[0])), 'continue:', hex(int(em.inittermContinueVa)))
                crtCore.dispatchInittermCallback(uc, em, execCallbacks[0])
                em.api_control_transferred = True
                logged_calls = ('quick_exit', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
                return (logged_calls, 0)
            try:
                em.exitStatus = status
            except Exception:
                pass
            hookAPIs.stopProcess = True
            emuHelpers.regWriteIP(uc, em, emuHelpers.EXTRA_ADDR)
            print('\n***** ([CRT EXIT] emu_stop()')
            hookAPIs.outFile.write('\n***** ([CRT EXIT] emu_stop()')
            uc.emu_stop()
            logged_calls = ('quick_exit', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT QUICK EXIT] quick_exit exception:', e)
            print(traceback.format_exc())
            logged_calls = ('quick_exit', hex(callAddr), '', 'void', [], [], [], False)
            return (logged_calls, 0)


    @add_alias('__dllonexit')
    def _dllonexit(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        try:
            pTypes = ['_onexit_t', '_PVFV **', '_PVFV **']
            pNames = ['Function', 'pbegin', 'pend']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            function = int(pVals[0])
            pbegin = int(pVals[1])
            pend = int(pVals[2])
            retVal = 0
            if function != 0 and pbegin != 0 and (pend != 0):
                dllOnExitTables, crtData, ptrSize = crt.getCrtDllOnExitTables(uc, em)
                tableKey = (pbegin, pend)
                existingCallbacks = []
                try:
                    begin = emuHelpers.readPointer(uc, pbegin, ptrSize)
                except Exception:
                    begin = 0
                try:
                    end = emuHelpers.readPointer(uc, pend, ptrSize)
                except Exception:
                    end = 0
                if tableKey in dllOnExitTables:
                    existingCallbacks = list(dllOnExitTables[tableKey].get('callbacks', []) or [])
                elif begin != 0 and end != 0 and (end >= begin):
                    cur = int(begin)
                    while cur < int(end):
                        try:
                            target = emuHelpers.readPointer(uc, cur, ptrSize)
                            if int(target) != 0:
                                existingCallbacks.append(int(target))
                        except Exception:
                            pass
                        cur += ptrSize
                needed = len(existingCallbacks) + 1
                needNewBacking = False
                if tableKey not in dllOnExitTables:
                    needNewBacking = True
                else:
                    tableInfo = dllOnExitTables[tableKey]
                    if needed > int(tableInfo.get('capacity', 0) or 0):
                        needNewBacking = True
                if needNewBacking:
                    capacity = max(64, needed * 2)
                    arraySize = int(capacity) * int(ptrSize)
                    arrayVa = peInfo.storeRuntimeBlob(uc, crtData, b'\x00' * arraySize, ptrSize)
                    i = 0
                    for cb in existingCallbacks:
                        uc.mem_write(int(arrayVa) + i * ptrSize, int(cb).to_bytes(ptrSize, 'little'))
                        i += 1
                    dllOnExitTables[tableKey] = {'callbacks': existingCallbacks, 'first': int(arrayVa), 'last': int(arrayVa) + len(existingCallbacks) * ptrSize, 'end': int(arrayVa) + int(arraySize), 'capacity': int(capacity), 'pbegin': int(pbegin), 'pend': int(pend)}
                tableInfo = dllOnExitTables[tableKey]
                callbacks = tableInfo['callbacks']
                slot = int(tableInfo['first']) + len(callbacks) * ptrSize
                callbacks.append(function)
                last = int(tableInfo['first']) + len(callbacks) * ptrSize
                uc.mem_write(slot, int(function).to_bytes(ptrSize, 'little'))
                uc.mem_write(pbegin, int(tableInfo['first']).to_bytes(ptrSize, 'little'))
                uc.mem_write(pend, int(last).to_bytes(ptrSize, 'little'))
                tableInfo['last'] = int(last)
                retVal = function
                if emuHelpers.crtDllOnExitDebug:
                    try:
                        owner = peInfo.maps.containsAddr(function)
                        ownerName = owner['name'] if owner else 'none'
                    except Exception:
                        ownerName = 'none'
                    print('[CRT DLLONEXIT] function:', hex(function), 'owner:', ownerName, 'pbegin:', hex(pbegin), 'pend:', hex(pend), 'first:', hex(int(tableInfo['first'])), 'last:', hex(last), 'count:', len(callbacks), 'ret:', hex(retVal))
            elif emuHelpers.crtDllOnExitDebug:
                print('[CRT DLLONEXIT] invalid args function:', hex(function), 'pbegin:', hex(pbegin), 'pend:', hex(pend))
            pVals[0] = hex(function)
            pVals[1] = hex(pbegin)
            pVals[2] = hex(pend)
            regWriteEax(uc, em, retVal)
            logged_calls = ('__dllonexit', hex(callAddr), hex(retVal), '_onexit_t', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print('[CRT DLLONEXIT] exception:', e)
            print(traceback.format_exc())
            regWriteEax(uc, em, 0)
            logged_calls = ('__dllonexit', hex(callAddr), hex(0), '_onexit_t', [], [], [], False)
            return (logged_calls, 0)

    @add_alias('__local_unwind2')
    def _local_unwind2(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_EBX, UC_X86_REG_ESI, UC_X86_REG_EDI
        from ..sharemu import readStackPointerForRet

        pTypes = ['PEXCEPTION_REGISTRATION', 'int']
        pNames = ['xr', 'stop']
        pVals = []
        dispatch = None
        try:
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            frame, stopLevel = pVals
            returnAddress, stackPointer, pointerSize = readStackPointerForRet(uc, em)
            dispatch = exceptions.ExceptionDispatch()
            dispatch.frame = frame
            dispatch.scope_ptr = int.from_bytes(uc.mem_read(frame + 8, 4), 'little')
            dispatch.real_esp = stackPointer + pointerSize
            dispatch.real_ret = returnAddress
            dispatch.localUnwindStop = stopLevel & 0xFFFFFFFF
            dispatch.localUnwindRegisters = {register: uc.reg_read(register) for register in (UC_X86_REG_EBP, UC_X86_REG_EBX, UC_X86_REG_ESI, UC_X86_REG_EDI)}
            dispatch.localUnwindVisited = set()
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0])
            pVals[0] = makeStructVals(uc, readExceptionRegistration(uc, frame, em.arch), frame)
            exceptions.exceptionStack.append(dispatch)
            em.api_control_transferred = True
            dispatch.continueLocalUnwind(uc, em)
        except Exception as error:
            print('[CRT LOCAL UNWIND] _local_unwind2:', error)
            print(traceback.format_exc())
            if dispatch is not None and exceptions.exceptionStack and exceptions.exceptionStack[-1] is dispatch:
                exceptions.exceptionStack.pop()
            em.api_control_transferred = False
        loggedCalls = ('_local_unwind2', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__local_unwind2Old')
    def _local_unwind2Old(self, uc: Uc, eip: int, esp: int, export_dict: dict, callAddr: int, em: EMU):
        from ..sharemu import readStackPointerForRet
        try:
            pTypes = ['PEXCEPTION_REGISTRATION', 'int']
            pNames = ['xr', 'stop']
            pVals = emuHelpers.makeArgVals(uc, em, esp, len(pTypes))
            xr = pVals[0]
            stop = pVals[1]
            TRYLEVEL_OFFSET = 12
            TryLevel = int.from_bytes(uc.mem_read(xr + TRYLEVEL_OFFSET, 4), byteorder='little')
            dispatch = exceptions.ExceptionDispatch()
            exceptions.exceptionStack.append(dispatch)
            dispatch.real_esp = esp + 4
            dispatch.real_ret, _, _ = readStackPointerForRet(uc, em)
            unwind_queue = exceptions.collectFinallys(uc, em, xr, TryLevel, stop, lambda _, __, frame, entry, level: uc.mem_write(frame + TRYLEVEL_OFFSET, bytes(DWORD(level))))
            dispatch.queue = unwind_queue
            exceptions.unwindExecuteNext(uc, em)
            em.api_control_transferred = True
            pTypes, pVals = emuHelpers.findStringsParms(uc, pTypes, pVals, skip=[0])
            pVals[0] = makeStructVals(uc, readExceptionRegistration(uc, xr, em.arch), xr)
            logged_calls = ('_local_unwind2', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
            return (logged_calls, 0)
        except Exception as e:
            print(e, traceback.format_exc())

    def fopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['filename', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'open', pVals + [False], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('fopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfopen')
    def _wfopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['filename', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'open', pVals + [True], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fopen_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE **', 'const char *', 'const char *']
        pNames = ['stream', 'filename', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'openSecure', pVals + [False], failure=0, secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fopen_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfopen_s')
    def _wfopen_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE **', 'const wchar_t *', 'const wchar_t *']
        pNames = ['stream', 'filename', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'openSecure', pVals + [True], failure=0, secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wfopen_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def freopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'FILE *']
        pNames = ['filename', 'mode', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'reopen', pVals + [False], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('freopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfreopen')
    def _wfreopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'FILE *']
        pNames = ['filename', 'mode', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'reopen', pVals + [True], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfreopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fdopen')
    @add_alias('fdopen')
    def _fdopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'const char *']
        pNames = ['fd', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'fromDescriptor', pVals + [False], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_fdopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfdopen')
    def _wfdopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'const wchar_t *']
        pNames = ['fd', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'fromDescriptor', pVals + [True], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfdopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fileno')
    @add_alias('fileno')
    def _fileno(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'descriptorNumber', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fileno', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_fread_nolock')
    @add_alias('__fread_nolock')
    def fread(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t', 'FILE *']
        pNames = ['buffer', 'size', 'count', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'read', pVals, failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('fread', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('_fread_nolock_s')
    @add_alias('__fread_nolock_s')
    def fread_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t', 'size_t', 'FILE *']
        pNames = ['buffer', 'bufferSize', 'size', 'count', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'readSecure', pVals, failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('fread_s', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0


    @add_alias('_fwrite_nolock')
    @add_alias('__fwrite_nolock')
    def fwrite(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const void *', 'size_t', 'size_t', 'FILE *']
        pNames = ['buffer', 'size', 'count', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'write', pVals, failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('fwrite', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('_fgetc_nolock')
    @add_alias('__fgetc_nolock')
    @add_alias('getc')
    def fgetc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'readCharacter', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fgetc', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('_fputc_nolock')
    @add_alias('__fputc_nolock')
    @add_alias('putc')
    def fputc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'FILE *']
        pNames = ['character', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'writeCharacter', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fputc', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fgets(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'int', 'FILE *']
        pNames = ['buffer', 'count', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'readLine', pVals + [False], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('fgets', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def fgetws(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'int', 'FILE *']
        pNames = ['buffer', 'count', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'readLine', pVals + [True], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('fgetws', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def fputws(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'FILE *']
        pNames = ['string', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'writeWideString', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fputws', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def ungetc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'FILE *']
        pNames = ['character', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'pushCharacter', pVals + [False], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('ungetc', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def ungetwc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t', 'FILE *']
        pNames = ['character', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'pushCharacter', pVals + [True], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFF)
        loggedCalls = ('ungetwc', hex(callAddr), str(retVal), 'wint_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_fseek_nolock')
    @add_alias('__fseek_nolock')
    def fseek(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'long', 'int']
        pNames = ['stream', 'offset', 'origin']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'seek', pVals + [False], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fseek', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_ftell_nolock')
    @add_alias('__ftell_nolock')
    def ftell(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'tell', pVals + [False], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('ftell', hex(callAddr), str(retVal), 'long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_fseeki64_nolock')
    @add_alias('__fseeki64_nolock')
    @add_alias('__fseeki64')
    def _fseeki64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', '__int64', 'int']
        pNames = ['stream', 'offset', 'origin']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {1})
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'seek', pVals + [True], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fseeki64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_ftelli64_nolock')
    @add_alias('__ftelli64_nolock')
    @add_alias('__ftelli64')
    def _ftelli64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'tell', pVals + [True], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
            emuHelpers.regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_ftelli64', hex(callAddr), str(retVal), '__int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0


    def rewind(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'rewind', pVals, failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('rewind', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0


    @add_alias('_fclose_nolock')
    @add_alias('__fclose_nolock')
    def fclose(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'close', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fclose', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_fflush_nolock')
    @add_alias('__fflush_nolock')
    def fflush(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'flush', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fflush', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0
    def setvbuf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'char *', 'int', 'size_t']
        pNames = ['stream', 'buffer', 'mode', 'size']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long', 'wint_t') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'setBuffer', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('setvbuf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def feof(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'status', pVals + [False], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('feof', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def ferror(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'status', pVals + [True], failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('ferror', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def clearerr(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'clear', pVals, failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('clearerr', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0
    def clock(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'clock', pVals, failure=-1, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('clock', hex(callAddr), str(retVal), 'clock_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__time32')
    def _time32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['__time32_t *']
        pNames = ['timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'time', pVals + [32], failure=-1, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_time32', hex(callAddr), str(retVal), '__time32_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__ftime32')
    def _ftime32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct __timeb32 *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'ftime', pVals + [32], failure=-1, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_ftime32', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__gmtime32')
    def _gmtime32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const __time32_t *']
        pNames = ['timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'convert', [0] + pVals + [32, False, False], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_gmtime32', hex(callAddr), hex(retVal), 'struct tm *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__localtime32')
    def _localtime32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const __time32_t *']
        pNames = ['timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'convert', [0] + pVals + [32, True, False], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_localtime32', hex(callAddr), hex(retVal), 'struct tm *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__ftime32_s')
    def _ftime32_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct __timeb32 *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'ftime', pVals + [32], failure=-1, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_ftime32_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__gmtime32_s')
    def _gmtime32_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct tm *', 'const __time32_t *']
        pNames = ['result', 'timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'convert', pVals + [32, False, True], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_gmtime32_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__localtime32_s')
    def _localtime32_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct tm *', 'const __time32_t *']
        pNames = ['result', 'timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'convert', pVals + [32, True, True], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_localtime32_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mkgmtime32')
    def _mkgmtime32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct tm *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'makeTime', pVals + [32, False], failure=-1, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_mkgmtime32', hex(callAddr), str(retVal), '__time32_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mktime32')
    def _mktime32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct tm *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'makeTime', pVals + [32, True], failure=-1, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_mktime32', hex(callAddr), str(retVal), '__time32_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__time64')
    def _time64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['__time64_t *']
        pNames = ['timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0xFFFFFFFF)
        retVal, display = self.crtCore.timeOperation(uc, em, 'time', pVals + [64], failure=-1, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_time64', hex(callAddr), str(retVal), '__time64_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__ftime64')
    def _ftime64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct __timeb64 *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'ftime', pVals + [64], failure=-1, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_ftime64', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0


    @add_alias('__gmtime64')
    def _gmtime64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const __time64_t *']
        pNames = ['timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'convert', [0] + pVals + [64, False, False], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_gmtime64', hex(callAddr), hex(retVal), 'struct tm *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__localtime64')
    def _localtime64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const __time64_t *']
        pNames = ['timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'convert', [0] + pVals + [64, True, False], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_localtime64', hex(callAddr), hex(retVal), 'struct tm *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__ftime64_s')
    def _ftime64_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct __timeb64 *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'ftime', pVals + [64], failure=-1, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_ftime64_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__gmtime64_s')
    def _gmtime64_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct tm *', 'const __time64_t *']
        pNames = ['result', 'timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'convert', pVals + [64, False, True], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_gmtime64_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__localtime64_s')
    def _localtime64_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct tm *', 'const __time64_t *']
        pNames = ['result', 'timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'convert', pVals + [64, True, True], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_localtime64_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mkgmtime64')
    def _mkgmtime64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct tm *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0xFFFFFFFF)
        retVal, display = self.crtCore.timeOperation(uc, em, 'makeTime', pVals + [64, False], failure=-1, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mkgmtime64', hex(callAddr), str(retVal), '__time64_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mktime64')
    def _mktime64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['struct tm *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0xFFFFFFFF)
        retVal, display = self.crtCore.timeOperation(uc, em, 'makeTime', pVals + [64, True], failure=-1, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mktime64', hex(callAddr), str(retVal), '__time64_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__tzset')
    @add_alias('tzset')
    def _tzset(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'tzset', pVals, failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('_tzset', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_timezone')
    def _get_timezone(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['long *']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'zoneValue', pVals + ['timezone'], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_get_timezone', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_daylight')
    def _get_daylight(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int *']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'zoneValue', pVals + ['daylight'], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_get_daylight', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_dstbias')
    def _get_dstbias(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['long *']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'zoneValue', pVals + ['dstbias'], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_get_dstbias', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_tzname')
    def _get_tzname(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t *', 'char *', 'size_t', 'int']
        pNames = ['returnSize', 'buffer', 'sizeInBytes', 'index']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind == 'int' else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.timeOperation(uc, em, 'zoneName', pVals, failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_get_tzname', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strftime(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', 'const struct tm *']
        pNames = ['buffer', 'maxCount', 'format', 'timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'format', pVals + [False], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('strftime', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsftime(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', 'const struct tm *']
        pNames = ['buffer', 'maxCount', 'format', 'timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'format', pVals + [True], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), (CrtTm, CrtTimeb32, CrtTimeb64)) else display.get(index, str(value) if pTypes[index] in ('size_t', 'int') else hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcsftime', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def getenv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['name']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'getEnvironment', pVals + [False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('getenv', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__putenv')
    def _putenv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['assignment']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'setEnvironment', pVals + [None, False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_putenv', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__putenv_s')
    def _putenv_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['name', 'value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'setEnvironment', pVals + [False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_putenv_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wgetenv')
    def _wgetenv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['name']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'getEnvironment', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wgetenv', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wputenv')
    def _wputenv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['assignment']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'setEnvironment', pVals + [None, True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wputenv', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wputenv_s')
    def _wputenv_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['name', 'value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'setEnvironment', pVals + [True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wputenv_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def qsort(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t', 'compare_fn']
        pNames = ['base', 'count', 'size', 'compare']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal = self.crtCore.compareArray(uc, em, pVals[0], pVals[1], pVals[2], pVals[3])
        pVals = [str(value) if kind == 'size_t' else hex(value) for kind, value in zip(pTypes, pVals)]
        loggedCalls = ('qsort', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        frames = self.crtCore.threadState(uc, em).runtimeFrames
        if frames and isinstance(frames[-1], CrtCompareFrame) and frames[-1].record is None:
            loggedCalls = list(loggedCalls)
            loggedCalls[2] = 'PENDING'
            frames[-1].record = loggedCalls
        return loggedCalls, 0

    def qsort_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['void *', 'size_t', 'size_t', 'compare_fn', 'void *']
        pNames = ['base', 'count', 'size', 'compare', 'context']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal = self.crtCore.compareArray(uc, em, pVals[0], pVals[1], pVals[2], pVals[3], context=pVals[-1])
        pVals = [str(value) if kind == 'size_t' else hex(value) for kind, value in zip(pTypes, pVals)]
        loggedCalls = ('qsort_s', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        frames = self.crtCore.threadState(uc, em).runtimeFrames
        if frames and isinstance(frames[-1], CrtCompareFrame) and frames[-1].record is None:
            loggedCalls = list(loggedCalls)
            loggedCalls[2] = 'PENDING'
            frames[-1].record = loggedCalls
        return loggedCalls, 0

    def bsearch(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const void *', 'const void *', 'size_t', 'size_t', 'compare_fn']
        pNames = ['key', 'base', 'count', 'size', 'compare']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal = self.crtCore.compareArray(uc, em, pVals[1], pVals[2], pVals[3], pVals[4], key=pVals[0])
        pVals = [str(value) if kind == 'size_t' else hex(value) for kind, value in zip(pTypes, pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal)
        loggedCalls = ('bsearch', hex(callAddr), hex(retVal), 'void *', pVals, pTypes, pNames, False)
        frames = self.crtCore.threadState(uc, em).runtimeFrames
        if frames and isinstance(frames[-1], CrtCompareFrame) and frames[-1].record is None:
            loggedCalls = list(loggedCalls)
            loggedCalls[2] = 'PENDING'
            frames[-1].record = loggedCalls
        return loggedCalls, 0

    def bsearch_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const void *', 'const void *', 'size_t', 'size_t', 'compare_fn', 'void *']
        pNames = ['key', 'base', 'count', 'size', 'compare', 'context']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal = self.crtCore.compareArray(uc, em, pVals[1], pVals[2], pVals[3], pVals[4], key=pVals[0], context=pVals[-1])
        pVals = [str(value) if kind == 'size_t' else hex(value) for kind, value in zip(pTypes, pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal)
        loggedCalls = ('bsearch_s', hex(callAddr), hex(retVal), 'void *', pVals, pTypes, pNames, False)
        frames = self.crtCore.threadState(uc, em).runtimeFrames
        if frames and isinstance(frames[-1], CrtCompareFrame) and frames[-1].record is None:
            loggedCalls = list(loggedCalls)
            loggedCalls[2] = 'PENDING'
            frames[-1].record = loggedCalls
        return loggedCalls, 0

    def rand_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int *']
        pNames = ['randomValue']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, pVals[0] = self.crtCore.randomSecure(uc, em, pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal)
        loggedCalls = ('rand_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__popen')
    def _popen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['command', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'openProcess', pVals + [False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_popen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wpopen')
    def _wpopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['command', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'openProcess', pVals + [True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wpopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__pclose')
    def _pclose(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'closeProcess', pVals, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_pclose', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def getenv_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t *', 'char *', 'size_t', 'const char *']
        pNames = ['required', 'buffer', 'capacity', 'name']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'copyEnvironment', pVals + [False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('getenv_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__dupenv_s')
    def _dupenv_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char **', 'size_t *', 'const char *']
        pNames = ['buffer', 'count', 'name']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'duplicateEnvironment', pVals + [False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_dupenv_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('getcwd')
    @add_alias('__getcwd')
    def _getcwd(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'int']
        pNames = ['buffer', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'currentDirectory', pVals + [False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_getcwd', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_getdcwd_nolock')
    @add_alias('__getdcwd')
    @add_alias('__getdcwd_nolock')
    def _getdcwd(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'char *', 'int']
        pNames = ['drive', 'buffer', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'currentDirectory', [pVals[1], pVals[2], False, pVals[0]], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_getdcwd', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('chdir')
    @add_alias('__chdir')
    def _chdir(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['path']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'directoryOperation', pVals + ['change', False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_chdir', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('mkdir')
    @add_alias('__mkdir')
    def _mkdir(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['path']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'directoryOperation', pVals + ['create', False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_mkdir', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('rmdir')
    @add_alias('__rmdir')
    def _rmdir(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['path']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'directoryOperation', pVals + ['remove', False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_rmdir', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fullpath')
    def _fullpath(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const char *', 'size_t']
        pNames = ['buffer', 'path', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'fullPath', pVals + [False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_fullpath', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__splitpath_s')
    def _splitpath_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'char *', 'size_t', 'char *', 'size_t', 'char *', 'size_t', 'char *', 'size_t']
        pNames = ['path', 'drive', 'driveCapacity', 'directory', 'directoryCapacity', 'filename', 'filenameCapacity', 'extension', 'extensionCapacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'splitPath', [pVals[0], [(pVals[index], pVals[index + 1]) for index in (1, 3, 5, 7)], False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_splitpath_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__makepath_s')
    def _makepath_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', 'const char *', 'const char *', 'const char *']
        pNames = ['buffer', 'capacity', 'drive', 'directory', 'filename', 'extension']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'makePath', pVals + [False, True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_makepath_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__searchenv_s')
    def _searchenv_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'char *', 'size_t']
        pNames = ['filename', 'variable', 'buffer', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'searchEnvironment', pVals + [False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_searchenv_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__splitpath')
    def _splitpath(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'char *', 'char *', 'char *', 'char *']
        pNames = ['path', 'drive', 'directory', 'filename', 'extension']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'splitPath', [pVals[0], [(pVals[index], capacity if pVals[index] else 0) for index, capacity in enumerate((3, 256, 256, 256), 1)], False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('_splitpath', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__makepath')
    def _makepath(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const char *', 'const char *', 'const char *', 'const char *']
        pNames = ['buffer', 'drive', 'directory', 'filename', 'extension']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'makePath', pVals[:1] + [None] + pVals[1:] + [False, False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('_makepath', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__searchenv')
    def _searchenv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'char *']
        pNames = ['filename', 'variable', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'searchEnvironment', pVals + [260] + [False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('_searchenv', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wgetenv_s')
    def _wgetenv_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t *', 'wchar_t *', 'size_t', 'const wchar_t *']
        pNames = ['required', 'buffer', 'capacity', 'name']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'copyEnvironment', pVals + [True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wgetenv_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wdupenv_s')
    def _wdupenv_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t **', 'size_t *', 'const wchar_t *']
        pNames = ['buffer', 'count', 'name']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.environmentOperation(uc, em, 'duplicateEnvironment', pVals + [True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wdupenv_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wgetcwd')
    def _wgetcwd(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'int']
        pNames = ['buffer', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'currentDirectory', pVals + [True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wgetcwd', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_wgetdcwd_nolock')
    @add_alias('__wgetdcwd')
    @add_alias('__wgetdcwd_nolock')
    def _wgetdcwd(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'wchar_t *', 'int']
        pNames = ['drive', 'buffer', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'currentDirectory', [pVals[1], pVals[2], True, pVals[0]], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wgetdcwd', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wchdir')
    def _wchdir(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['path']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'directoryOperation', pVals + ['change', True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wchdir', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wmkdir')
    def _wmkdir(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['path']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'directoryOperation', pVals + ['create', True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wmkdir', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wrmdir')
    def _wrmdir(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['path']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'directoryOperation', pVals + ['remove', True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wrmdir', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfullpath')
    def _wfullpath(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const wchar_t *', 'size_t']
        pNames = ['buffer', 'path', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'fullPath', pVals + [True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfullpath', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wsplitpath_s')
    def _wsplitpath_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t *', 'size_t', 'wchar_t *', 'size_t', 'wchar_t *', 'size_t', 'wchar_t *', 'size_t']
        pNames = ['path', 'drive', 'driveCapacity', 'directory', 'directoryCapacity', 'filename', 'filenameCapacity', 'extension', 'extensionCapacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'splitPath', [pVals[0], [(pVals[index], pVals[index + 1]) for index in (1, 3, 5, 7)], True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wsplitpath_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wmakepath_s')
    def _wmakepath_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', 'const wchar_t *', 'const wchar_t *', 'const wchar_t *']
        pNames = ['buffer', 'capacity', 'drive', 'directory', 'filename', 'extension']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'makePath', pVals + [True, True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wmakepath_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wsearchenv_s')
    def _wsearchenv_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'wchar_t *', 'size_t']
        pNames = ['filename', 'variable', 'buffer', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'searchEnvironment', pVals + [True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wsearchenv_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wsplitpath')
    def _wsplitpath(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t *', 'wchar_t *', 'wchar_t *', 'wchar_t *']
        pNames = ['path', 'drive', 'directory', 'filename', 'extension']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'splitPath', [pVals[0], [(pVals[index], capacity if pVals[index] else 0) for index, capacity in enumerate((3, 256, 256, 256), 1)], True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('_wsplitpath', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wmakepath')
    def _wmakepath(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const wchar_t *', 'const wchar_t *', 'const wchar_t *', 'const wchar_t *']
        pNames = ['buffer', 'drive', 'directory', 'filename', 'extension']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'makePath', pVals[:1] + [None] + pVals[1:] + [True, False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('_wmakepath', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wsearchenv')
    def _wsearchenv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'wchar_t *']
        pNames = ['filename', 'variable', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'searchEnvironment', pVals + [260] + [True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('_wsearchenv', hex(callAddr), '', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__getdrive')
    def _getdrive(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'currentDrive', [], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_getdrive', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__chdrive')
    def _chdrive(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['drive']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'changeDrive', pVals)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_chdrive', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__getdrives')
    def _getdrives(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.pathOperation(uc, em, 'driveMask', [], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_getdrives', hex(callAddr), str(retVal), 'unsigned long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('atol')
    def atoi(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['text']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [0, 10] + [32, True, False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('atoi', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__atoi64')
    def _atoi64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['text']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0)
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [0, 10] + [64, True, False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFFFFFFFFFF)
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
        loggedCalls = ('_atoi64', hex(callAddr), str(retVal), '__int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('_wtol')
    @emuHelpers.add_alias('__wtoi')
    @emuHelpers.add_alias('__wtol')
    def _wtoi(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['text']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [0, 10] + [32, True, True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wtoi', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__wtoi64')
    def _wtoi64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['text']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0)
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [0, 10] + [64, True, True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFFFFFFFFFF)
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
        loggedCalls = ('_wtoi64', hex(callAddr), str(retVal), '__int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strtol(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'char **', 'int']
        pNames = ['text', 'endptr', 'base']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [32, True, False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('strtol', hex(callAddr), str(retVal), 'long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strtoul(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'char **', 'int']
        pNames = ['text', 'endptr', 'base']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [32, False, False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('strtoul', hex(callAddr), str(retVal), 'unsigned long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('strtoll')
    @emuHelpers.add_alias('__strtoi64')
    def _strtoi64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'char **', 'int']
        pNames = ['text', 'endptr', 'base']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0)
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [64, True, False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFFFFFFFFFF)
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
        loggedCalls = ('_strtoi64', hex(callAddr), str(retVal), '__int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('strtoull')
    @emuHelpers.add_alias('__strtoui64')
    def _strtoui64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'char **', 'int']
        pNames = ['text', 'endptr', 'base']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0)
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [64, False, False])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFFFFFFFFFF)
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
        loggedCalls = ('_strtoui64', hex(callAddr), str(retVal), 'unsigned __int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcstol(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t **', 'int']
        pNames = ['text', 'endptr', 'base']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [32, True, True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('wcstol', hex(callAddr), str(retVal), 'long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcstoul(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t **', 'int']
        pNames = ['text', 'endptr', 'base']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [32, False, True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('wcstoul', hex(callAddr), str(retVal), 'unsigned long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('wcstoll')
    @emuHelpers.add_alias('__wcstoi64')
    def _wcstoi64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t **', 'int']
        pNames = ['text', 'endptr', 'base']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0)
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [64, True, True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFFFFFFFFFF)
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
        loggedCalls = ('_wcstoi64', hex(callAddr), str(retVal), '__int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('wcstoull')
    @emuHelpers.add_alias('__wcstoui64')
    def _wcstoui64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t **', 'int']
        pNames = ['text', 'endptr', 'base']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        if em.arch == 32:
            uc.reg_write(UC_X86_REG_EDX, 0)
        retVal, display = self.crtCore.numericOperation(uc, em, 'integer', pVals + [64, False, True])
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFFFFFFFFFF)
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
        loggedCalls = ('_wcstoui64', hex(callAddr), str(retVal), 'unsigned __int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('strtold')
    def strtod(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'char **']
        pNames = ['text', 'endptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floating', pVals + [64, False], floatBits=64)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        loggedCalls = ('strtod', hex(callAddr), str(unpack('<d', retVal.to_bytes(8, 'little'))[0]), 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('wcstold')
    def wcstod(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t **']
        pNames = ['text', 'endptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floating', pVals + [64, True], floatBits=64)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        loggedCalls = ('wcstod', hex(callAddr), str(unpack('<d', retVal.to_bytes(8, 'little'))[0]), 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strtof(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'char **']
        pNames = ['text', 'endptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floating', pVals + [32, False], floatBits=32)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        loggedCalls = ('strtof', hex(callAddr), str(unpack('<f', retVal.to_bytes(4, 'little'))[0]), 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcstof(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'wchar_t **']
        pNames = ['text', 'endptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floating', pVals + [32, True], floatBits=32)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        loggedCalls = ('wcstof', hex(callAddr), str(unpack('<f', retVal.to_bytes(4, 'little'))[0]), 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def atof(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['text']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floating', pVals + [0] + [64, False], floatBits=64)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        loggedCalls = ('atof', hex(callAddr), str(unpack('<d', retVal.to_bytes(8, 'little'))[0]), 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__wtof')
    def _wtof(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['text']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floating', pVals + [0] + [64, True], floatBits=64)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        loggedCalls = ('_wtof', hex(callAddr), str(unpack('<d', retVal.to_bytes(8, 'little'))[0]), 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('_ltoa_s')
    @emuHelpers.add_alias('__itoa_s')
    @emuHelpers.add_alias('__ltoa_s')
    def _itoa_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'char *', 'size_t', 'int']
        pNames = ['value', 'buffer', 'size', 'radix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'formatInteger', pVals + [32, True, False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_itoa_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('_ltow_s')
    @emuHelpers.add_alias('__itow_s')
    @emuHelpers.add_alias('__ltow_s')
    def _itow_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'wchar_t *', 'size_t', 'int']
        pNames = ['value', 'buffer', 'size', 'radix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'formatInteger', pVals + [32, True, True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_itow_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__ultoa_s')
    def _ultoa_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned long', 'char *', 'size_t', 'int']
        pNames = ['value', 'buffer', 'size', 'radix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'formatInteger', pVals + [32, False, False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_ultoa_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__ultow_s')
    def _ultow_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned long', 'wchar_t *', 'size_t', 'int']
        pNames = ['value', 'buffer', 'size', 'radix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'formatInteger', pVals + [32, False, True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_ultow_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__i64toa_s')
    def _i64toa_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['__int64', 'char *', 'size_t', 'int']
        pNames = ['value', 'buffer', 'size', 'radix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, display = self.crtCore.numericOperation(uc, em, 'formatInteger', pVals + [64, True, False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_i64toa_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__i64tow_s')
    def _i64tow_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['__int64', 'wchar_t *', 'size_t', 'int']
        pNames = ['value', 'buffer', 'size', 'radix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, display = self.crtCore.numericOperation(uc, em, 'formatInteger', pVals + [64, True, True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_i64tow_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__ui64toa_s')
    def _ui64toa_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'char *', 'size_t', 'int']
        pNames = ['value', 'buffer', 'size', 'radix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, display = self.crtCore.numericOperation(uc, em, 'formatInteger', pVals + [64, False, False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_ui64toa_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @emuHelpers.add_alias('__ui64tow_s')
    def _ui64tow_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'wchar_t *', 'size_t', 'int']
        pNames = ['value', 'buffer', 'size', 'radix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = emuHelpers.makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, display = self.crtCore.numericOperation(uc, em, 'formatInteger', pVals + [64, False, True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            emuHelpers.regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_ui64tow_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strerror(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['errnum']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, text = self.crtCore.errorString(uc, em, pVals[0])
        pVals[0] = str(LONG(pVals[0]).value)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal)
        loggedCalls = ('strerror', hex(callAddr), hex(retVal) + ' -> ' + repr(text), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strerror_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'int']
        pNames = ['buffer', 'sizeInBytes', 'errnum']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, text = self.crtCore.errorString(uc, em, pVals[2], pVals[0], pVals[1])
        pVals[0] = hex(pVals[0]) + (' -> ' + repr(text) if retVal == 0 else '')
        pVals[2] = str(LONG(pVals[2]).value)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal)
        loggedCalls = ('strerror_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def asctime(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const struct tm *']
        pNames = ['timeptr']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'calendarString', pVals, failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), CrtTm) else display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('asctime', hex(callAddr), display.get('result', hex(retVal)), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strdate')
    def _strdate(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *']
        pNames = ['buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'currentDateString', pVals + [9] + [True, False], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), CrtTm) else display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strdate', hex(callAddr), display.get('result', hex(retVal)), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strtime')
    def _strtime(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *']
        pNames = ['buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'currentDateString', pVals + [9] + [False, False], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), CrtTm) else display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strtime', hex(callAddr), display.get('result', hex(retVal)), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strdate_s')
    def _strdate_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t']
        pNames = ['buffer', 'size']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'currentDateString', pVals + [True, True], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), CrtTm) else display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strdate_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strtime_s')
    def _strtime_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t']
        pNames = ['buffer', 'size']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'currentDateString', pVals + [False, True], failure=0, secure=True)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), CrtTm) else display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strtime_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def ctime(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const time_t *']
        pNames = ['timer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.timeOperation(uc, em, 'calendarString', pVals + [em.crt.getTimeState(uc).legacyTimeBits()], failure=0, secure=False)
        pVals = [makeStructVals(uc, display[index], value) if isinstance(display.get(index), CrtTm) else display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('ctime', hex(callAddr), display.get('result', hex(retVal)), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def time(self, uc, eip, esp, export_dict, callAddr, em):
        bits = em.crt.getTimeState(uc).legacyTimeBits()
        loggedCalls, cleanBytes = getattr(self, '_time' + str(bits))(uc, eip, esp, export_dict, callAddr, em)
        return ('time',) + loggedCalls[1:], cleanBytes

    def gmtime(self, uc, eip, esp, export_dict, callAddr, em):
        bits = em.crt.getTimeState(uc).legacyTimeBits()
        loggedCalls, cleanBytes = getattr(self, '_gmtime' + str(bits))(uc, eip, esp, export_dict, callAddr, em)
        return ('gmtime',) + loggedCalls[1:], cleanBytes

    def localtime(self, uc, eip, esp, export_dict, callAddr, em):
        bits = em.crt.getTimeState(uc).legacyTimeBits()
        loggedCalls, cleanBytes = getattr(self, '_localtime' + str(bits))(uc, eip, esp, export_dict, callAddr, em)
        return ('localtime',) + loggedCalls[1:], cleanBytes

    def mktime(self, uc, eip, esp, export_dict, callAddr, em):
        bits = em.crt.getTimeState(uc).legacyTimeBits()
        loggedCalls, cleanBytes = getattr(self, '_mktime' + str(bits))(uc, eip, esp, export_dict, callAddr, em)
        return ('mktime',) + loggedCalls[1:], cleanBytes

    @add_alias('__ftime')
    def _ftime(self, uc, eip, esp, export_dict, callAddr, em):
        bits = em.crt.getTimeState(uc).legacyTimeBits()
        loggedCalls, cleanBytes = getattr(self, '_ftime' + str(bits))(uc, eip, esp, export_dict, callAddr, em)
        return ('_ftime',) + loggedCalls[1:], cleanBytes

    def difftime(self, uc, eip, esp, export_dict, callAddr, em):
        bits = em.crt.getTimeState(uc).legacyTimeBits()
        pTypes = ['__time' + str(bits) + '_t', '__time' + str(bits) + '_t']
        pNames = ['timeEnd', 'timeStart']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0, 1} if bits == 64 else set())
        valueType = LONGLONG if bits == 64 else LONG
        values = [valueType(value).value for value in pVals]
        if values[0] < 0 or values[1] < 0:
            em.crt.errno = 22
            raw = 0
        else:
            difference = values[0] - values[1]
            raw = em.crt.getNumericState(uc).floatBits(abs(difference), 1, 64, difference < 0)
        retVal = unpack('<d', raw.to_bytes(8, 'little'))[0]
        self.crtCore.writeNumericFloatReturn(uc, em, raw, 64)
        pVals = [str(value) for value in values]
        loggedCalls = ('difftime', hex(callAddr), str(retVal), 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0
    @add_alias('stricmp')
    @add_alias('_strcmpi')
    @add_alias('__strcmpi')
    @add_alias('strcmpi')
    @add_alias('__stricmp')
    def _stricmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', [pVals[0], pVals[1], None, False, False, 0], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_stricmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stricmp_l')
    def _stricmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', [pVals[0], pVals[1], None, False, False, pVals[2]], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_stricmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('strnicmp')
    @add_alias('__strnicmp')
    def _strnicmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', [pVals[0], pVals[1], pVals[2], False, False, 0], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strnicmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strnicmp_l')
    def _strnicmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', [pVals[0], pVals[1], pVals[2], False, False, pVals[3]], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strnicmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strcpy_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *']
        pNames = ['destination', 'capacity', 'source']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'copySecure', [pVals[0], pVals[1], pVals[2], None, False, False], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('strcpy_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strncpy_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', 'size_t']
        pNames = ['destination', 'capacity', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'copySecure', [pVals[0], pVals[1], pVals[2], pVals[3], False, False], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('strncpy_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strcat_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *']
        pNames = ['destination', 'capacity', 'source']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'copySecure', [pVals[0], pVals[1], pVals[2], None, False, True], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('strcat_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strncat_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', 'size_t']
        pNames = ['destination', 'capacity', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'copySecure', [pVals[0], pVals[1], pVals[2], pVals[3], False, True], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('strncat_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('strlwr')
    @add_alias('__strlwr')
    def _strlwr(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *']
        pNames = ['string']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'caseString', [pVals[0], None, False, False], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strlwr', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strlwr_s')
    def _strlwr_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t']
        pNames = ['string', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'caseString', [pVals[0], pVals[1], False, False], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strlwr_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('strupr')
    @add_alias('__strupr')
    def _strupr(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *']
        pNames = ['string']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'caseString', [pVals[0], None, False, True], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strupr', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strupr_s')
    def _strupr_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t']
        pNames = ['string', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'caseString', [pVals[0], pVals[1], False, True], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strupr_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strcoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', pVals + [False], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('strcoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strxfrm(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const char *', 'size_t']
        pNames = ['destination', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'transform', pVals + [False], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('strxfrm', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def strtok_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const char *', 'char **']
        pNames = ['string', 'delimiters', 'context']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'token', pVals + [False, True], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('strtok_s', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('wcsicmp')
    @add_alias('__wcsicmp')
    def _wcsicmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', [pVals[0], pVals[1], None, True, False, 0], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsicmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsicmp_l')
    def _wcsicmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', [pVals[0], pVals[1], None, True, False, pVals[2]], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsicmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('wcsnicmp')
    @add_alias('__wcsnicmp')
    def _wcsnicmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', [pVals[0], pVals[1], pVals[2], True, False, 0], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsnicmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsnicmp_l')
    def _wcsnicmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', [pVals[0], pVals[1], pVals[2], True, False, pVals[3]], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsnicmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcscpy_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *']
        pNames = ['destination', 'capacity', 'source']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'copySecure', [pVals[0], pVals[1], pVals[2], None, True, False], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcscpy_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsncpy_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', 'size_t']
        pNames = ['destination', 'capacity', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'copySecure', [pVals[0], pVals[1], pVals[2], pVals[3], True, False], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcsncpy_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcscat_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *']
        pNames = ['destination', 'capacity', 'source']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'copySecure', [pVals[0], pVals[1], pVals[2], None, True, True], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcscat_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsncat_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', 'size_t']
        pNames = ['destination', 'capacity', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'copySecure', [pVals[0], pVals[1], pVals[2], pVals[3], True, True], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcsncat_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('wcslwr')
    @add_alias('__wcslwr')
    def _wcslwr(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *']
        pNames = ['string']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'caseString', [pVals[0], None, True, False], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcslwr', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcslwr_s')
    def _wcslwr_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t']
        pNames = ['string', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'caseString', [pVals[0], pVals[1], True, False], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcslwr_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('wcsupr')
    @add_alias('__wcsupr')
    def _wcsupr(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *']
        pNames = ['string']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'caseString', [pVals[0], None, True, True], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsupr', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsupr_s')
    def _wcsupr_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t']
        pNames = ['string', 'capacity']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'caseString', [pVals[0], pVals[1], True, True], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsupr_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcscoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', pVals + [True], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcscoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsxfrm(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const wchar_t *', 'size_t']
        pNames = ['destination', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'transform', pVals + [True], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcsxfrm', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcstok_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const wchar_t *', 'wchar_t **']
        pNames = ['string', 'delimiters', 'context']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'token', pVals + [True, True], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcstok_s', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('memicmp')
    @add_alias('__memicmp')
    def _memicmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const void *', 'const void *', 'size_t']
        pNames = ['buffer1', 'buffer2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compare', pVals + [False, True, 0], secure=False, failure=2147483647)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_memicmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcstok(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const wchar_t *', 'wchar_t **']
        pNames = ['string', 'delimiters', 'context']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        dll = str((getattr(em, 'activeApiExport', None) or {}).get('dllName', 'ucrtbase.dll')).lower()
        legacy = dll in ('msvcrt.dll', 'crtdll.dll') or dll.startswith('msvcr')
        if legacy:
            pTypes = pTypes[:2]
            pNames = pNames[:2]
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'token', pVals + ([0] if legacy else []) + [True, False], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcstok', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__create_locale')
    def _create_locale(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'const char *']
        pNames = ['category', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'create', pVals)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_create_locale', hex(callAddr), hex(retVal), '_locale_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__get_current_locale')
    def _get_current_locale(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'capture', pVals)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_get_current_locale', hex(callAddr), hex(retVal), '_locale_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__free_locale')
    def _free_locale(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['_locale_t']
        pNames = ['locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'release', pVals)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_free_locale', hex(callAddr), 'None', 'void', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def isspace(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [8, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('isspace', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def isalpha(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [259, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('isalpha', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def isalnum(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [263, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('isalnum', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def isxdigit(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [128, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('isxdigit', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def tolower(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'caseCharacter', pVals + [False, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('tolower', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def toupper(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'caseCharacter', pVals + [True, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('toupper', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def isprint(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [343, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('isprint', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def isupper(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [1, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('isupper', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def islower(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [2, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('islower', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def iswspace(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [8, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('iswspace', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def towlower(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'caseCharacter', pVals + [False, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('towlower', hex(callAddr), str(retVal), 'wint_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def towupper(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'caseCharacter', pVals + [True, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('towupper', hex(callAddr), str(retVal), 'wint_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_iswalpha_l')
    def iswalpha(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [259, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('iswalpha', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0
    
    @add_alias('_iswdigit_l')
    def iswdigit(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [4, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('iswdigit', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def iscntrl(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [32, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('iscntrl', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def ispunct(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [16, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('ispunct', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def isgraph(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [279, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('isgraph', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_iswupper_l')
    def iswupper(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [1, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('iswupper', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_iswlower_l')
    def iswlower(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [2, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('iswlower', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_iswxdigit_l')
    def iswxdigit(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wint_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'classify', pVals + [128, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('iswxdigit', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def setlocale(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'const char *']
        pNames = ['category', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'setLocale', pVals, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('setlocale', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__pctype_func')
    def _pctype_func(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'typeTable', [False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('__pctype_func', hex(callAddr), hex(retVal), 'const unsigned short *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__pwctype_func')
    def _pwctype_func(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'typeTable', [True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('__pwctype_func', hex(callAddr), hex(retVal), 'const unsigned short *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def localeconv(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'convention', pVals, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('localeconv', hex(callAddr), hex(retVal), 'struct lconv *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__getmbcp')
    def _getmbcp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'getCodePage', pVals, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_getmbcp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__setmbcp')
    def _setmbcp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['codePage']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'setCodePage', pVals, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_setmbcp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def mbstowcs(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const char *', 'size_t']
        pNames = ['destination', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'string', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('mbstowcs', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def mbstowcs_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t *', 'wchar_t *', 'size_t', 'const char *', 'size_t']
        pNames = ['converted', 'destination', 'capacity', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'secureString', pVals + [True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('mbstowcs_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcstombs_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t *', 'char *', 'size_t', 'const wchar_t *', 'size_t']
        pNames = ['converted', 'destination', 'capacity', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'secureString', pVals + [False], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcstombs_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def mbtowc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const char *', 'size_t']
        pNames = ['destination', 'source', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'toWideCharacter', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('mbtowc', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def mbrtowc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const char *', 'size_t', 'mbstate_t *']
        pNames = ['destination', 'source', 'count', 'state']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'toWideCharacter', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('mbrtowc', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wctomb(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'wchar_t']
        pNames = ['destination', 'character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'toNarrowCharacter', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wctomb', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcrtomb(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'wchar_t', 'mbstate_t *']
        pNames = ['destination', 'character', 'state']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'toNarrowCharacter', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcrtomb', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def mbsrtowcs(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const char **', 'size_t', 'mbstate_t *']
        pNames = ['destination', 'source', 'count', 'state']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'restartString', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('mbsrtowcs', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wcsrtombs(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const wchar_t **', 'size_t', 'mbstate_t *']
        pNames = ['destination', 'source', 'count', 'state']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'restartString', pVals + [False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('wcsrtombs', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stdio_common_vsscanf')
    def _stdio_common_vsscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'const char *', 'size_t', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'format', 'locale', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[1], pVals[3], pVals[-1], wide=False, options=pVals[0], count=pVals[2], stream=False, localeAddress=pVals[-2])
        pVals = [hex(value) for value in pVals]
        pVals[3] = display.get('format', pVals[3])
        pVals[1] = display.get('source', pVals[1])
        pVals[0] += ' -> ' + (' | '.join(label for bit, label in ((1, 'SECURECRT'), (2, 'LEGACY_WIDE_SPECIFIERS'), (4, 'LEGACY_MSVCRT_COMPATIBILITY')) if int(pVals[0], 16) & bit) or 'standard')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vsscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stdio_common_vswscanf')
    def _stdio_common_vswscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'const wchar_t *', 'size_t', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'format', 'locale', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[1], pVals[3], pVals[-1], wide=True, options=pVals[0], count=pVals[2], stream=False, localeAddress=pVals[-2])
        pVals = [hex(value) for value in pVals]
        pVals[3] = display.get('format', pVals[3])
        pVals[1] = display.get('source', pVals[1])
        pVals[0] += ' -> ' + (' | '.join(label for bit, label in ((1, 'SECURECRT'), (2, 'LEGACY_WIDE_SPECIFIERS'), (4, 'LEGACY_MSVCRT_COMPATIBILITY')) if int(pVals[0], 16) & bit) or 'standard')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vswscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def sscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['buffer', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, 2), wide=False, options=6, count=None, stream=False, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[1] = display.get('format', pVals[1])
        pVals[0] = display.get('source', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('sscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def sscanf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['buffer', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, 2), wide=False, options=7, count=None, stream=False, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[1] = display.get('format', pVals[1])
        pVals[0] = display.get('source', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('sscanf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def swscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['buffer', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, 2), wide=True, options=6, count=None, stream=False, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[1] = display.get('format', pVals[1])
        pVals[0] = display.get('source', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('swscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def swscanf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['buffer', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, 2), wide=True, options=7, count=None, stream=False, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[1] = display.get('format', pVals[1])
        pVals[0] = display.get('source', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('swscanf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stdio_common_vfscanf')
    def _stdio_common_vfscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'FILE *', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'stream', 'format', 'locale', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[1], pVals[2], pVals[-1], wide=False, options=pVals[0], count=None, stream=True, localeAddress=pVals[-2])
        pVals = [hex(value) for value in pVals]
        pVals[2] = display.get('format', pVals[2])
        pVals[1] = display.get('source', pVals[1])
        pVals[0] += ' -> ' + (' | '.join(label for bit, label in ((1, 'SECURECRT'), (2, 'LEGACY_WIDE_SPECIFIERS'), (4, 'LEGACY_MSVCRT_COMPATIBILITY')) if int(pVals[0], 16) & bit) or 'standard')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vfscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__stdio_common_vfwscanf')
    def _stdio_common_vfwscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'FILE *', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['options', 'stream', 'format', 'locale', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[1], pVals[2], pVals[-1], wide=True, options=pVals[0], count=None, stream=True, localeAddress=pVals[-2])
        pVals = [hex(value) for value in pVals]
        pVals[2] = display.get('format', pVals[2])
        pVals[1] = display.get('source', pVals[1])
        pVals[0] += ' -> ' + (' | '.join(label for bit, label in ((1, 'SECURECRT'), (2, 'LEGACY_WIDE_SPECIFIERS'), (4, 'LEGACY_MSVCRT_COMPATIBILITY')) if int(pVals[0], 16) & bit) or 'standard')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vfwscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def fscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, 2), wide=False, options=6, count=None, stream=True, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[1] = display.get('format', pVals[1])
        pVals[0] = display.get('source', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def fscanf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, 2), wide=False, options=7, count=None, stream=True, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[1] = display.get('format', pVals[1])
        pVals[0] = display.get('source', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fscanf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def fwscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const wchar_t *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, 2), wide=True, options=6, count=None, stream=True, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[1] = display.get('format', pVals[1])
        pVals[0] = display.get('source', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fwscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def fwscanf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const wchar_t *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, 2), wide=True, options=7, count=None, stream=True, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[1] = display.get('format', pVals[1])
        pVals[0] = display.get('source', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fwscanf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def scanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, None, pVals[0], CrtFormatArguments(uc, em, stack, 1), wide=False, options=6, count=None, stream=True, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[0] = display.get('format', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('scanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def scanf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, None, pVals[0], CrtFormatArguments(uc, em, stack, 1), wide=False, options=7, count=None, stream=True, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[0] = display.get('format', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('scanf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def wscanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, None, pVals[0], CrtFormatArguments(uc, em, stack, 1), wide=True, options=6, count=None, stream=True, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[0] = display.get('format', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('wscanf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def wscanf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.scanOperation(uc, em, None, pVals[0], CrtFormatArguments(uc, em, stack, 1), wide=True, options=7, count=None, stream=True, localeAddress=0)
        pVals = [hex(value) for value in pVals]
        pVals[0] = display.get('format', pVals[0])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('wscanf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def printf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 0
        arguments = [options, None, pVals[0], 0, CrtFormatArguments(uc, em, stack, 1)]
        retVal = writeCrtStdio(uc, em, arguments, False, self.crtCore, secure=False)
        pVals = [hex(value) for value in pVals]
        pVals[0] = arguments[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('printf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 0
        arguments = [options, pVals[0], pVals[1], 0, CrtFormatArguments(uc, em, stack, 2)]
        retVal = writeCrtStdio(uc, em, arguments, False, self.crtCore, secure=False)
        pVals = [hex(value) for value in pVals]
        pVals[1] = arguments[2]
        pVals[0] = arguments[1]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def vprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'va_list']
        pNames = ['format', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 0
        arguments = [options, None, pVals[0], 0, pVals[-1]]
        retVal = writeCrtStdio(uc, em, arguments, False, self.crtCore, secure=False)
        pVals = [hex(value) for value in pVals]
        pVals[0] = arguments[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('vprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def vfprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *', 'va_list']
        pNames = ['stream', 'format', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 0
        arguments = [options, pVals[0], pVals[1], 0, pVals[-1]]
        retVal = writeCrtStdio(uc, em, arguments, False, self.crtCore, secure=False)
        pVals = [hex(value) for value in pVals]
        pVals[1] = arguments[2]
        pVals[0] = arguments[1]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('vfprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 4
        arguments = [options, None, pVals[0], 0, CrtFormatArguments(uc, em, stack, 1)]
        retVal = writeCrtStdio(uc, em, arguments, True, self.crtCore, secure=False)
        pVals = [hex(value) for value in pVals]
        pVals[0] = arguments[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('wprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fwprintf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const wchar_t *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 4
        arguments = [options, pVals[0], pVals[1], 0, CrtFormatArguments(uc, em, stack, 2)]
        retVal = writeCrtStdio(uc, em, arguments, True, self.crtCore, secure=False)
        pVals = [hex(value) for value in pVals]
        pVals[1] = arguments[2]
        pVals[0] = arguments[1]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fwprintf', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stdio_common_vfprintf_s')
    def _stdio_common_vfprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'FILE *', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'stream', 'format', 'locale', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal = writeCrtStdio(uc, em, pVals, False, self.crtCore, secure=True)
        pVals[0] += ' -> ' + (' | '.join(label for bit, label in ((1, 'LEGACY_NULL_TERMINATION'), (2, 'STANDARD_SNPRINTF'), (4, 'LEGACY_WIDE_SPECIFIERS'), (8, 'LEGACY_MSVCRT_COMPATIBILITY'), (16, 'THREE_DIGIT_EXPONENTS'), (32, 'STANDARD_ROUNDING')) if int(pVals[0], 16) & bit) or 'standard')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vfprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stdio_common_vfwprintf_s')
    def _stdio_common_vfwprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'FILE *', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['options', 'stream', 'format', 'locale', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal = writeCrtStdio(uc, em, pVals, True, self.crtCore, secure=True)
        pVals[0] += ' -> ' + (' | '.join(label for bit, label in ((1, 'LEGACY_NULL_TERMINATION'), (2, 'STANDARD_SNPRINTF'), (4, 'LEGACY_WIDE_SPECIFIERS'), (8, 'LEGACY_MSVCRT_COMPATIBILITY'), (16, 'THREE_DIGIT_EXPONENTS'), (32, 'STANDARD_ROUNDING')) if int(pVals[0], 16) & bit) or 'standard')
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vfwprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def printf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 0
        arguments = [options, None, pVals[0], 0, CrtFormatArguments(uc, em, stack, 1)]
        retVal = writeCrtStdio(uc, em, arguments, False, self.crtCore, secure=True)
        pVals = [hex(value) for value in pVals]
        pVals[0] = arguments[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('printf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 0
        arguments = [options, pVals[0], pVals[1], 0, CrtFormatArguments(uc, em, stack, 2)]
        retVal = writeCrtStdio(uc, em, arguments, False, self.crtCore, secure=True)
        pVals = [hex(value) for value in pVals]
        pVals[1] = arguments[2]
        pVals[0] = arguments[1]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def wprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 4
        arguments = [options, None, pVals[0], 0, CrtFormatArguments(uc, em, stack, 1)]
        retVal = writeCrtStdio(uc, em, arguments, True, self.crtCore, secure=True)
        pVals = [hex(value) for value in pVals]
        pVals[0] = arguments[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('wprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fwprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const wchar_t *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 4
        arguments = [options, pVals[0], pVals[1], 0, CrtFormatArguments(uc, em, stack, 2)]
        retVal = writeCrtStdio(uc, em, arguments, True, self.crtCore, secure=True)
        pVals = [hex(value) for value in pVals]
        pVals[1] = arguments[2]
        pVals[0] = arguments[1]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fwprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def vfprintf_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *', 'va_list']
        pNames = ['stream', 'format', 'arguments']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        options = (24 if em.crt.getNumericState(uc).legacyFloat() else 0) | 0
        arguments = [options, pVals[0], pVals[1], 0, pVals[-1]]
        retVal = writeCrtStdio(uc, em, arguments, False, self.crtCore, secure=True)
        pVals = [hex(value) for value in pVals]
        pVals[1] = arguments[2]
        pVals[0] = arguments[1]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('vfprintf_s', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def puts(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['string']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'writeString', pVals + [None, True], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('puts', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fputs(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'FILE *']
        pNames = ['string', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'writeString', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fputs', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_fgetwc_nolock')
    @add_alias('__fgetwc_nolock')
    @add_alias('getwc')
    def fgetwc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'readCharacter', pVals + [True], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFF)
        loggedCalls = ('fgetwc', hex(callAddr), str(retVal), 'wint_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('_fputwc_nolock')
    @add_alias('__fputwc_nolock')
    @add_alias('putwc')
    def fputwc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t', 'FILE *']
        pNames = ['character', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'writeCharacter', pVals + [True], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFF)
        loggedCalls = ('fputwc', hex(callAddr), str(retVal), 'wint_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fgetpos(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'fpos_t *']
        pNames = ['stream', 'position']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'getPosition', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fgetpos', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fsetpos(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const fpos_t *']
        pNames = ['stream', 'position']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'setPosition', pVals, failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fsetpos', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def freopen_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE **', 'const char *', 'const char *', 'FILE *']
        pNames = ['result', 'filename', 'mode', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'reopenSecure', pVals, failure=-1, secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('freopen_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def clearerr_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'clear', pVals, failure=-1, secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('clearerr_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def tmpfile(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'temporary', pVals, failure=0, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('tmpfile', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def tmpfile_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE **']
        pNames = ['result']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'temporary', pVals, failure=-1, secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('tmpfile_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_fgetchar')
    def getchar(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'readStandard', [False], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('getchar', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def putchar(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'writeStandard', pVals + [False], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('putchar', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_fgetwchar')
    def getwchar(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'readStandard', [True], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFF)
        loggedCalls = ('getwchar', hex(callAddr), str(retVal), 'wint_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def putwchar(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'writeStandard', pVals + [True], failure=-1, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFF)
        loggedCalls = ('putwchar', hex(callAddr), str(retVal), 'wint_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stat32')
    def _stat32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'struct _stat32 *']
        pNames = ['filename', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [False, False, 32, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_stat32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stat32i64')
    def _stat32i64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'struct _stat32i64 *']
        pNames = ['filename', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [False, False, 32, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_stat32i64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stat64i32')
    def _stat64i32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'struct _stat64i32 *']
        pNames = ['filename', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [False, False, 64, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_stat64i32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wstat32')
    def _wstat32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'struct _stat32 *']
        pNames = ['filename', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [True, False, 32, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wstat32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wstat32i64')
    def _wstat32i64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'struct _stat32i64 *']
        pNames = ['filename', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [True, False, 32, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wstat32i64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wstat64i32')
    def _wstat64i32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'struct _stat64i32 *']
        pNames = ['filename', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [True, False, 64, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wstat64i32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fstat32')
    def _fstat32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'struct _stat32 *']
        pNames = ['fd', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [False, True, 32, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fstat32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fstat32i64')
    def _fstat32i64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'struct _stat32i64 *']
        pNames = ['fd', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [False, True, 32, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fstat32i64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fstat64i32')
    def _fstat64i32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'struct _stat64i32 *']
        pNames = ['fd', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'stat', pVals + [False, True, 64, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fstat64i32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findfirst32')
    def _findfirst32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'struct _finddata32_t *']
        pNames = ['filespec', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findFirst', pVals + [False, 32, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_findfirst32', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findfirst32i64')
    def _findfirst32i64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'struct _finddata32i64_t *']
        pNames = ['filespec', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findFirst', pVals + [False, 32, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_findfirst32i64', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findfirst64i32')
    def _findfirst64i32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'struct _finddata64i32_t *']
        pNames = ['filespec', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findFirst', pVals + [False, 64, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_findfirst64i32', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findfirst64')
    def _findfirst64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'struct _finddata64_t *']
        pNames = ['filespec', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findFirst', pVals + [False, 64, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_findfirst64', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findnext32')
    def _findnext32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'struct _finddata32_t *']
        pNames = ['handle', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findNext', pVals + [False, 32, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_findnext32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findnext32i64')
    def _findnext32i64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'struct _finddata32i64_t *']
        pNames = ['handle', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findNext', pVals + [False, 32, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_findnext32i64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findnext64i32')
    def _findnext64i32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'struct _finddata64i32_t *']
        pNames = ['handle', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findNext', pVals + [False, 64, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_findnext64i32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findnext64')
    def _findnext64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'struct _finddata64_t *']
        pNames = ['handle', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findNext', pVals + [False, 64, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_findnext64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfindfirst32')
    def _wfindfirst32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'struct _wfinddata32_t *']
        pNames = ['filespec', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findFirst', pVals + [True, 32, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfindfirst32', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfindfirst32i64')
    def _wfindfirst32i64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'struct _wfinddata32i64_t *']
        pNames = ['filespec', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findFirst', pVals + [True, 32, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfindfirst32i64', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfindfirst64i32')
    def _wfindfirst64i32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'struct _wfinddata64i32_t *']
        pNames = ['filespec', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findFirst', pVals + [True, 64, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfindfirst64i32', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfindfirst64')
    def _wfindfirst64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'struct _wfinddata64_t *']
        pNames = ['filespec', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findFirst', pVals + [True, 64, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfindfirst64', hex(callAddr), str(retVal), 'intptr_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfindnext32')
    def _wfindnext32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'struct _wfinddata32_t *']
        pNames = ['handle', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findNext', pVals + [True, 32, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wfindnext32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfindnext32i64')
    def _wfindnext32i64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'struct _wfinddata32i64_t *']
        pNames = ['handle', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findNext', pVals + [True, 32, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wfindnext32i64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfindnext64i32')
    def _wfindnext64i32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'struct _wfinddata64i32_t *']
        pNames = ['handle', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findNext', pVals + [True, 64, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wfindnext64i32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wfindnext64')
    def _wfindnext64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t', 'struct _wfinddata64_t *']
        pNames = ['handle', 'fileinfo']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findNext', pVals + [True, 64, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wfindnext64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__findclose')
    def _findclose(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['intptr_t']
        pNames = ['handle']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'findClose', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_findclose', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__utime32')
    def _utime32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const struct __utimbuf32 *']
        pNames = ['filename', 'times']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'utime', pVals + [False, False, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_utime32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wutime32')
    def _wutime32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const struct __utimbuf32 *']
        pNames = ['filename', 'times']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'utime', pVals + [False, True, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wutime32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wutime64')
    def _wutime64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const struct __utimbuf64 *']
        pNames = ['filename', 'times']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'utime', pVals + [False, True, 64], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wutime64', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__futime32')
    def _futime32(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'const struct __utimbuf32 *']
        pNames = ['fd', 'times']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'utime', pVals + [True, False, 32], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_futime32', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__tell')
    @add_alias('tell')
    def _tell(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'seek', pVals + [0, 1, False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_tell', hex(callAddr), str(retVal), 'long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__telli64')
    def _telli64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'seek', pVals + [0, 1, True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_telli64', hex(callAddr), str(retVal), '__int64', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__filelength')
    @add_alias('filelength')
    def _filelength(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'length32', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_filelength', hex(callAddr), str(retVal), 'long', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__eof')
    @add_alias('eof')
    def _eof(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'endOfFile', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_eof', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__commit')
    def _commit(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['fd']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'commit', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_commit', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__chsize')
    @add_alias('chsize')
    def _chsize(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', 'long']
        pNames = ['fd', 'size']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'changeSize', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_chsize', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__chsize_s')
    def _chsize_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int', '__int64']
        pNames = ['fd', 'size']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {1})
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'changeSize', pVals + [True], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_chsize_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__creat')
    @add_alias('creat')
    def _creat(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'int']
        pNames = ['filename', 'pmode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'open', [pVals[0], 0x302, pVals[1], False], secure=False)
        display[1] = hex(pVals[1]) + ' -> ' + ('_S_IREAD | _S_IWRITE' if pVals[1] & 0x80 else '_S_IREAD')
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_creat', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__sopen')
    @add_alias('sopen')
    def _sopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'int', 'int']
        pNames = ['filename', 'oflag', 'shflag']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        permission = 0x180
        if pVals[1] & 0x100:
            permission = CrtFormatArguments(uc, em, stack, len(pTypes)).read(4)
            pTypes.append('int')
            pNames.append('pmode')
            pVals.append(permission)
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'open', [pVals[0], pVals[1], permission, False, pVals[2]], secure=False)
        display[1] = hex(pVals[1]) + ' -> ' + ('_O_RDONLY', '_O_WRONLY', '_O_RDWR', 'invalid access')[pVals[1] & 3] + (' | _O_CREAT' if pVals[1] & 0x100 else '') + (' | _O_TRUNC' if pVals[1] & 0x200 else '') + (' | _O_BINARY' if pVals[1] & 0x8000 else '')
        display[2] = hex(pVals[2]) + ' -> ' + {0x10: '_SH_DENYRW', 0x20: '_SH_DENYWR', 0x30: '_SH_DENYRD', 0x40: '_SH_DENYNO', 0x80: '_SH_SECURE'}.get(pVals[2], 'unknown sharing')
        display[1] += ''.join(' | ' + label for bit, label in ((8, '_O_APPEND'), (16, '_O_RANDOM'), (32, '_O_SEQUENTIAL'), (64, '_O_TEMPORARY'), (128, '_O_NOINHERIT'), (1024, '_O_EXCL'), (8192, '_O_SHORT_LIVED'), (16384, '_O_TEXT'), (65536, '_O_WTEXT'), (131072, '_O_U16TEXT'), (262144, '_O_U8TEXT')) if pVals[1] & bit)
        if len(pVals) > 3:
            display[3] = hex(permission) + ' -> ' + ('_S_IREAD | _S_IWRITE' if permission & 0x80 else '_S_IREAD')
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_sopen', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__chmod')
    @add_alias('chmod')
    def _chmod(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'int']
        pNames = ['filename', 'pmode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'chmod', pVals + [False], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_chmod', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__access_s')
    def _access_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'int']
        pNames = ['filename', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'access', pVals + [False], secure=True)
        display[1] = hex(pVals[1]) + ' -> ' + {0: 'EXISTS', 2: 'WRITE', 4: 'READ', 6: 'READ | WRITE'}.get(pVals[1], 'invalid mode')
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_access_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcreat')
    def _wcreat(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'int']
        pNames = ['filename', 'pmode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'open', [pVals[0], 0x302, pVals[1], True], secure=False)
        display[1] = hex(pVals[1]) + ' -> ' + ('_S_IREAD | _S_IWRITE' if pVals[1] & 0x80 else '_S_IREAD')
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wcreat', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wsopen')
    def _wsopen(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'int', 'int']
        pNames = ['filename', 'oflag', 'shflag']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        permission = 0x180
        if pVals[1] & 0x100:
            permission = CrtFormatArguments(uc, em, stack, len(pTypes)).read(4)
            pTypes.append('int')
            pNames.append('pmode')
            pVals.append(permission)
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'open', [pVals[0], pVals[1], permission, True, pVals[2]], secure=False)
        display[1] = hex(pVals[1]) + ' -> ' + ('_O_RDONLY', '_O_WRONLY', '_O_RDWR', 'invalid access')[pVals[1] & 3] + (' | _O_CREAT' if pVals[1] & 0x100 else '') + (' | _O_TRUNC' if pVals[1] & 0x200 else '') + (' | _O_BINARY' if pVals[1] & 0x8000 else '')
        display[2] = hex(pVals[2]) + ' -> ' + {0x10: '_SH_DENYRW', 0x20: '_SH_DENYWR', 0x30: '_SH_DENYRD', 0x40: '_SH_DENYNO', 0x80: '_SH_SECURE'}.get(pVals[2], 'unknown sharing')
        display[1] += ''.join(' | ' + label for bit, label in ((8, '_O_APPEND'), (16, '_O_RANDOM'), (32, '_O_SEQUENTIAL'), (64, '_O_TEMPORARY'), (128, '_O_NOINHERIT'), (1024, '_O_EXCL'), (8192, '_O_SHORT_LIVED'), (16384, '_O_TEXT'), (65536, '_O_WTEXT'), (131072, '_O_U16TEXT'), (262144, '_O_U8TEXT')) if pVals[1] & bit)
        if len(pVals) > 3:
            display[3] = hex(permission) + ' -> ' + ('_S_IREAD | _S_IWRITE' if permission & 0x80 else '_S_IREAD')
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wsopen', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wchmod')
    def _wchmod(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'int']
        pNames = ['filename', 'pmode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'chmod', pVals + [True], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wchmod', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__waccess_s')
    def _waccess_s(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'int']
        pNames = ['filename', 'mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'access', pVals + [True], secure=True)
        display[1] = hex(pVals[1]) + ' -> ' + {0: 'EXISTS', 2: 'WRITE', 4: 'READ', 6: 'READ | WRITE'}.get(pVals[1], 'invalid mode')
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_waccess_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fpreset')
    def _fpreset(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'reset', [])
        if not em.api_control_transferred:
            pass
        loggedCalls = ('_fpreset', hex(callAddr), 'None', 'void', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_clear87')
    @add_alias('__clearfp')
    @add_alias('__clear87')
    def _clearfp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'clear', [])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_clearfp', hex(callAddr), hex(retVal), 'unsigned int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('_status87')
    @add_alias('__statusfp')
    @add_alias('__status87')
    def _statusfp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'status', [])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_statusfp', hex(callAddr), hex(retVal), 'unsigned int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    def fegetround(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'rounding', [])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fegetround', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__set_SSE2_enable')
    def _set_SSE2_enable(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'sseEnable', pVals)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_set_SSE2_enable', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    def fesetround(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'setRounding', pVals)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fesetround', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    def feclearexcept(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'clearExceptions', pVals)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('feclearexcept', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    def fetestexcept(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'testExceptions', pVals)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('fetestexcept', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__control87')
    def _control87(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int', 'unsigned int']
        pNames = ['new', 'mask']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'control', pVals)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_control87', hex(callAddr), hex(retVal), 'unsigned int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__set_controlfp')
    def _set_controlfp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int', 'unsigned int']
        pNames = ['new', 'mask']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'control', pVals + [True])
        if not em.api_control_transferred:
            pass
        loggedCalls = ('_set_controlfp', hex(callAddr), 'None', 'void', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__control87_2')
    def _control87_2(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int', 'unsigned int', 'unsigned int *', 'unsigned int *']
        pNames = ['new', 'mask', 'x86_cw', 'sse2_cw']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'controlUnits', pVals)
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_control87_2', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__statusfp2')
    def _statusfp2(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int *', 'unsigned int *']
        pNames = ['x86_status', 'sse2_status']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'unsigned int') else value for kind, value in zip(pTypes, pVals)]
        retVal = self.crtCore.floatingPointOperation(uc, em, 'statusOutputs', pVals)
        if not em.api_control_transferred:
            pass
        loggedCalls = ('_statusfp2', hex(callAddr), 'None', 'void', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fpclass')
    def _fpclass(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'classify', pVals + [64])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fpclass', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__finite')
    def _finite(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'finite', pVals + [64])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_finite', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__isnan')
    def _isnan(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'isNan', pVals + [64])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_isnan', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__chgsign')
    def _chgsign(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'changeSign', pVals + [64])
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        loggedCalls = ('_chgsign', hex(callAddr), hex(retVal), 'double', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('copysign')
    @add_alias('__copysign')
    def _copysign(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double', 'double']
        pNames = ['x', 'y']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'copySign', pVals + [64])
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        loggedCalls = ('_copysign', hex(callAddr), hex(retVal), 'double', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('nextafter')
    @add_alias('__nextafter')
    def _nextafter(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double', 'double']
        pNames = ['x', 'y']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'nextAfter', pVals + [64])
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        loggedCalls = ('_nextafter', hex(callAddr), hex(retVal), 'double', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__fpclassf')
    def _fpclassf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'classify', pVals + [32])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fpclassf', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__finitef')
    def _finitef(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'finite', pVals + [32])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_finitef', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__isnanf')
    def _isnanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'isNan', pVals + [32])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_isnanf', hex(callAddr), hex(retVal), 'int', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__chgsignf')
    def _chgsignf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'changeSign', pVals + [32])
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        loggedCalls = ('_chgsignf', hex(callAddr), hex(retVal), 'float', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('copysignf')
    @add_alias('__copysignf')
    def _copysignf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float', 'float']
        pNames = ['x', 'y']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'copySign', pVals + [32])
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        loggedCalls = ('_copysignf', hex(callAddr), hex(retVal), 'float', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('nextafterf')
    @add_alias('__nextafterf')
    def _nextafterf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float', 'float']
        pNames = ['x', 'y']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal = self.crtCore.floatingPointOperation(uc, em, 'nextAfter', pVals + [32])
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        loggedCalls = ('_nextafterf', hex(callAddr), hex(retVal), 'float', [hex(value) for value in pVals], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('labs')
    def abs(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, 1)
        retVal, display = self.crtCore.numericOperation(uc, em, 'integerAbsolute', [pVals[0], 32])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        sign = 1 << 31
        value = pVals[0] & ((1 << 32) - 1)
        value = value - (sign << 1) if value & sign else value
        result = retVal - (sign << 1) if retVal & sign else retVal
        loggedCalls = ('abs', hex(callAddr), str(result), 'int', [str(value)], pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('llabs')
    @add_alias('__abs64')
    def _abs64(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['__int64']
        pNames = ['value']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, 1, {0})
        retVal, display = self.crtCore.numericOperation(uc, em, 'integerAbsolute', [pVals[0], 64])
        if not em.api_control_transferred:
            if em.arch == 32:
                uc.reg_write(UC_X86_REG_EDX, (retVal >> 32) & 0xFFFFFFFF)
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        sign = 1 << 63
        value = pVals[0] & ((1 << 64) - 1)
        value = value - (sign << 1) if value & sign else value
        result = retVal - (sign << 1) if retVal & sign else retVal
        loggedCalls = ('_abs64', hex(callAddr), str(result), '__int64', [str(value)], pTypes, pNames, False)
        return loggedCalls, 0

    def pow(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double', 'double']
        pNames = ['x', 'y']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['pow', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('pow', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def powf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float', 'float']
        pNames = ['x', 'y']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['pow', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('powf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def floor(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['floor', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('floor', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def floorf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['floor', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('floorf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def ceil(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['ceil', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('ceil', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def ceilf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['ceil', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('ceilf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def trunc(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['trunc', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('trunc', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def truncf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['trunc', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('truncf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def round(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['round', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('round', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def roundf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['round', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('roundf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def sin(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['sin', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('sin', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def sinf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['sin', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('sinf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def cos(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['cos', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('cos', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def cosf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['cos', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('cosf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def tan(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['tan', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('tan', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def tanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['tan', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('tanf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def asin(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['asin', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('asin', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def asinf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['asin', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('asinf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def acos(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['acos', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('acos', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def acosf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['acos', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('acosf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def atan(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['atan', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('atan', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def atanf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['atan', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('atanf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def atan2(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double', 'double']
        pNames = ['y', 'x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['atan2', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('atan2', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def atan2f(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float', 'float']
        pNames = ['y', 'x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['atan2', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('atan2f', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def sqrt(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['sqrt', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('sqrt', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def sqrtf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['sqrt', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('sqrtf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fabs(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['double']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 64, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['fabs', pVals, 64], floatBits=64)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 64)
        pVals = [repr(unpack('<d', value.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<d', retVal.to_bytes(8, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('fabs', hex(callAddr), result, 'double', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    def fabsf(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['float']
        pNames = ['x']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = self.crtCore.readFloatingArguments(uc, em, stack, 32, len(pTypes))
        retVal, display = self.crtCore.numericOperation(uc, em, 'floatingMath', ['fabs', pVals, 32], floatBits=32)
        if not em.api_control_transferred:
            self.crtCore.writeNumericFloatReturn(uc, em, retVal, 32)
        pVals = [repr(unpack('<f', value.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(value) + ']' for value in pVals]
        result = repr(unpack('<f', retVal.to_bytes(4, 'little'))[0]) + ' [bits=' + hex(retVal) + ']'
        loggedCalls = ('fabsf', hex(callAddr), result, 'float', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stricoll')
    def _stricoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], False, None, True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_stricoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stricoll_l')
    def _stricoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], False, None, True, pVals[2]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_stricoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsicoll')
    def _wcsicoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], True, None, True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsicoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsicoll_l')
    def _wcsicoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], True, None, True, pVals[2]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsicoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strncoll')
    def _strncoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], False, pVals[2], False, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strncoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strncoll_l')
    def _strncoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], False, pVals[2], False, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strncoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsncoll')
    def _wcsncoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], True, pVals[2], False, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsncoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsncoll_l')
    def _wcsncoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], True, pVals[2], False, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsncoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strnicoll')
    def _strnicoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], False, pVals[2], True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strnicoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strnicoll_l')
    def _strnicoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], False, pVals[2], True, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strnicoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsnicoll')
    def _wcsnicoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], True, pVals[2], True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsnicoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsnicoll_l')
    def _wcsnicoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], True, pVals[2], True, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsnicoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strcoll_l')
    def _strcoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'const char *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], False, None, False, pVals[2]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strcoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcscoll_l')
    def _wcscoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'const wchar_t *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'collate', [pVals[0], pVals[1], True, None, False, pVals[2]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcscoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__strxfrm_l')
    def _strxfrm_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const char *', 'size_t', '_locale_t']
        pNames = ['destination', 'source', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'transform', pVals[:3] + [False, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_strxfrm_l', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcsxfrm_l')
    def _wcsxfrm_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const wchar_t *', 'size_t', '_locale_t']
        pNames = ['destination', 'source', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'transform', pVals[:3] + [True, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcsxfrm_l', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbscoll')
    def _mbscoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], None, False, False, True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbscoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbscoll_l')
    def _mbscoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], None, False, False, True, pVals[2]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbscoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsicoll')
    def _mbsicoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], None, False, True, True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsicoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsicoll_l')
    def _mbsicoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], None, False, True, True, pVals[2]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsicoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsncoll')
    def _mbsncoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], False, False, True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsncoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsncoll_l')
    def _mbsncoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], False, False, True, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsncoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnicoll')
    def _mbsnicoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], False, True, True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnicoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnicoll_l')
    def _mbsnicoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], False, True, True, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnicoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnbcoll')
    def _mbsnbcoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], True, False, True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnbcoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnbcoll_l')
    def _mbsnbcoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], True, False, True, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnbcoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnbicoll')
    def _mbsnbicoll(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], True, True, True, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnbicoll', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnbicoll_l')
    def _mbsnbicoll_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], True, True, True, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnbicoll_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__ismbblead')
    def _ismbblead(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'byteType', [pVals[0], False, 0], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_ismbblead', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__ismbblead_l')
    def _ismbblead_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int', '_locale_t']
        pNames = ['character', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'byteType', [pVals[0], False, pVals[1]], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_ismbblead_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__ismbbtrail')
    def _ismbbtrail(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int']
        pNames = ['character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'byteType', [pVals[0], True, 0], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_ismbbtrail', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__ismbbtrail_l')
    def _ismbbtrail_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned int', '_locale_t']
        pNames = ['character', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'byteType', [pVals[0], True, pVals[1]], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_ismbbtrail_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__lconv_init')
    def _lconv_init(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.localeOperation(uc, em, 'initializeConvention', [], failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('__lconv_init', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnicmp')
    def _mbsnicmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], False, True, False, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnicmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnicmp_l')
    def _mbsnicmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], False, True, False, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnicmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbtowc_l')
    def _mbtowc_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const char *', 'size_t', '_locale_t']
        pNames = ['destination', 'source', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'explicitLocale', ['toWideCharacter', pVals[:3], pVals[3]], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbtowc_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsicmp')
    def _mbsicmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], None, False, True, False, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsicmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsicmp_l')
    def _mbsicmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], None, False, True, False, pVals[2]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsicmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbscmp')
    def _mbscmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string1', 'string2']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], None, False, False, False, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbscmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbscmp_l')
    def _mbscmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string1', 'string2', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], None, False, False, False, pVals[2]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbscmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsncmp')
    def _mbsncmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], False, False, False, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsncmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsncmp_l')
    def _mbsncmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], False, False, False, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsncmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnbcmp')
    def _mbsnbcmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], True, False, False, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnbcmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnbcmp_l')
    def _mbsnbcmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], True, False, False, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnbcmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnbicmp')
    def _mbsnbicmp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t']
        pNames = ['string1', 'string2', 'count']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], True, True, False, 0], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnbicmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsnbicmp_l')
    def _mbsnbicmp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', 'size_t', '_locale_t']
        pNames = ['string1', 'string2', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.stringOperation(uc, em, 'compareMultibyte', [pVals[0], pVals[1], pVals[2], True, True, False, pVals[3]], failure=2147483647, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsnbicmp_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mblen_l')
    def _mblen_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'size_t', '_locale_t']
        pNames = ['source', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'explicitLocale', ['characterLength', pVals[:2], pVals[2]], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mblen_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wctomb_l')
    def _wctomb_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'wchar_t', '_locale_t']
        pNames = ['destination', 'character', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'explicitLocale', ['toNarrowCharacter', pVals[:2], pVals[2]], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wctomb_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbstowcs_l')
    def _mbstowcs_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'const char *', 'size_t', '_locale_t']
        pNames = ['destination', 'source', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'explicitLocale', ['string', pVals[:3] + [True], pVals[3]], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbstowcs_l', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcstombs_l')
    def _wcstombs_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'const wchar_t *', 'size_t', '_locale_t']
        pNames = ['destination', 'source', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'explicitLocale', ['string', pVals[:3] + [False], pVals[3]], secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcstombs_l', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbstowcs_s_l')
    def _mbstowcs_s_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t *', 'wchar_t *', 'size_t', 'const char *', 'size_t', '_locale_t']
        pNames = ['converted', 'destination', 'capacity', 'source', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'explicitLocale', ['secureString', pVals[:5] + [True], pVals[5]], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbstowcs_s_l', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__wcstombs_s_l')
    def _wcstombs_s_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['size_t *', 'char *', 'size_t', 'const wchar_t *', 'size_t', '_locale_t']
        pNames = ['converted', 'destination', 'capacity', 'source', 'count', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'explicitLocale', ['secureString', pVals[:5] + [False], pVals[5]], secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wcstombs_s_l', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__stdio_common_vfprintf_p')
    def _stdio_common_vfprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'FILE *', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'stream', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        values = [pVals[0], pVals[1], pVals[2], pVals[3], pVals[4]]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[2] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vfprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__stdio_common_vfwprintf_p')
    def _stdio_common_vfwprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'FILE *', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['options', 'stream', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        values = [pVals[0], pVals[1], pVals[2], pVals[3], pVals[4]]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[2] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vfwprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__stdio_common_vsprintf_p')
    def _stdio_common_vsprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'char *', 'size_t', 'const char *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[1], pVals[2], pVals[3], pVals[5], wide=False, options=pVals[0], locale=pVals[4], secure=False, positional=True)
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vsprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__stdio_common_vswprintf_p')
    def _stdio_common_vswprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['unsigned __int64', 'wchar_t *', 'size_t', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['options', 'buffer', 'bufferCount', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgValsWith64BitSupport(uc, em, stack, len(pTypes), {0})
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[1], pVals[2], pVals[3], pVals[5], wide=True, options=pVals[0], locale=pVals[4], secure=False, positional=True)
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[3] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('__stdio_common_vswprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__printf_p')
    def _printf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [0, None, pVals[0], 0, CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_printf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__fprintf_p')
    def _fprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [0, pVals[0], pVals[1], 0, CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[1] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wprintf_p')
    def _wprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *']
        pNames = ['format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, None, pVals[0], 0, CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__fwprintf_p')
    def _fwprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const wchar_t *']
        pNames = ['stream', 'format']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, pVals[0], pVals[1], 0, CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[1] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fwprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vprintf_p')
    def _vprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', 'va_list']
        pNames = ['format', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [0, None, pVals[0], 0, pVals[1]]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vfprintf_p')
    def _vfprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *', 'va_list']
        pNames = ['stream', 'format', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [0, pVals[0], pVals[1], 0, pVals[2]]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[1] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vfprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vwprintf_p')
    def _vwprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', 'va_list']
        pNames = ['format', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, None, pVals[0], 0, pVals[1]]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vwprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vfwprintf_p')
    def _vfwprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const wchar_t *', 'va_list']
        pNames = ['stream', 'format', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, pVals[0], pVals[1], 0, pVals[2]]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[1] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vfwprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__sprintf_p_l')
    def _sprintf_p_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', '_locale_t']
        pNames = ['buffer', 'bufferCount', 'format', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], CrtFormatArguments(uc, em, stack, len(pTypes)), wide=False, options=0, locale=pVals[3], secure=False, positional=True)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_sprintf_p_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wprintf_p_l')
    def _wprintf_p_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', '_locale_t']
        pNames = ['format', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, None, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=True)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wprintf_p_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vsprintf_p')
    def _vsprintf_p(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[3], wide=False, options=0, locale=0, secure=False, positional=True)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vsprintf_p', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vswprintf_p_l')
    def _vswprintf_p_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[4], wide=True, options=4, locale=pVals[3], secure=False, positional=True)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vswprintf_p_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__scprintf_p_l')
    def _scprintf_p_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', '_locale_t']
        pNames = ['format', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, 0, 0, pVals[0], CrtFormatArguments(uc, em, stack, len(pTypes)), wide=False, options=2, locale=pVals[1], secure=False, positional=True)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[0] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_scprintf_p_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__scwprintf_p_l')
    def _scwprintf_p_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', '_locale_t']
        pNames = ['format', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, 0, 0, pVals[0], CrtFormatArguments(uc, em, stack, len(pTypes)), wide=True, options=6, locale=pVals[1], secure=False, positional=True)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[0] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_scwprintf_p_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vscprintf_p_l')
    def _vscprintf_p_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', '_locale_t', 'va_list']
        pNames = ['format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, 0, 0, pVals[0], pVals[2], wide=False, options=2, locale=pVals[1], secure=False, positional=True)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[0] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vscprintf_p_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vscwprintf_p_l')
    def _vscwprintf_p_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', '_locale_t', 'va_list']
        pNames = ['format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, 0, 0, pVals[0], pVals[2], wide=True, options=6, locale=pVals[1], secure=False, positional=True)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[0] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vscwprintf_p_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__printf_l')
    def _printf_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', '_locale_t']
        pNames = ['format', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [0, None, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=False)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_printf_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__fprintf_l')
    def _fprintf_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *', '_locale_t']
        pNames = ['stream', 'format', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [0, pVals[0], pVals[1], pVals[2], CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=False)
        pVals = [hex(value) for value in pVals]
        pVals[1] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fprintf_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wprintf_l')
    def _wprintf_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', '_locale_t']
        pNames = ['format', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, None, pVals[0], pVals[1], CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=False)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wprintf_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__fwprintf_l')
    def _fwprintf_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const wchar_t *', '_locale_t']
        pNames = ['stream', 'format', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, pVals[0], pVals[1], pVals[2], CrtFormatArguments(uc, em, stack, len(pTypes))]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=False)
        pVals = [hex(value) for value in pVals]
        pVals[1] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fwprintf_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vprintf_l')
    def _vprintf_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const char *', '_locale_t', 'va_list']
        pNames = ['format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [0, None, pVals[0], pVals[1], pVals[2]]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=False)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vprintf_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vfprintf_l')
    def _vfprintf_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const char *', '_locale_t', 'va_list']
        pNames = ['stream', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [0, pVals[0], pVals[1], pVals[2], pVals[3]]
        retVal = writeCrtStdio(uc, em, values, False, self.crtCore, positional=False)
        pVals = [hex(value) for value in pVals]
        pVals[1] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vfprintf_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vwprintf_l')
    def _vwprintf_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const wchar_t *', '_locale_t', 'va_list']
        pNames = ['format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, None, pVals[0], pVals[1], pVals[2]]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=False)
        pVals = [hex(value) for value in pVals]
        pVals[0] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vwprintf_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vfwprintf_l')
    def _vfwprintf_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['stream', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        values = [4, pVals[0], pVals[1], pVals[2], pVals[3]]
        retVal = writeCrtStdio(uc, em, values, True, self.crtCore, positional=False)
        pVals = [hex(value) for value in pVals]
        pVals[1] = values[2]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vfwprintf_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__lock')
    def _lock(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['lockNumber']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'lock', [pVals[0], False, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_lock', hex(callAddr), 'void', 'void', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__unlock')
    def _unlock(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['int']
        pNames = ['lockNumber']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'lock', [pVals[0], False, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_unlock', hex(callAddr), 'void', 'void', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__lock_file')
    def _lock_file(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'lock', [pVals[0], True, False], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_lock_file', hex(callAddr), 'void', 'void', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__unlock_file')
    def _unlock_file(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['FILE *']
        pNames = ['stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.streamOperation(uc, em, 'lock', [pVals[0], True, True], failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_unlock_file', hex(callAddr), 'void', 'void', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vsprintf_s_l')
    def _vsprintf_s_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['char *', 'size_t', 'const char *', '_locale_t', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[4], wide=False, options=0, locale=pVals[3], secure=True, positional=False)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vsprintf_s_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__vswprintf_s_l')
    def _vswprintf_s_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['wchar_t *', 'size_t', 'const wchar_t *', '_locale_t', 'va_list']
        pNames = ['buffer', 'bufferCount', 'format', 'locale', 'argList']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, formatText, failure = self.crtCore.formatBuffer(uc, em, pVals[0], pVals[1], pVals[2], pVals[4], wide=True, options=4, locale=pVals[3], secure=True, positional=False)
        retVal = -1 if retVal < 0 else retVal
        if failure is not None:
            print('[CRT FORMAT]', failure[1])
            self.crtCore.beginInvalidParameter(uc, em, result=-1, errnoValue=failure[0])
        pVals = [hex(value) for value in pVals]
        if formatText is not None:
            pVals[2] += " -> " + repr(formatText[:160])
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_vswprintf_s_l', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__ftol')
    @add_alias('_ftol2')
    @add_alias('__ftol2')
    @add_alias('_ftol2_sse')
    @add_alias('__ftol2_sse')
    def _ftol(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_ftol', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_ftol', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__allshl')
    def _allshl(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['unsigned __int64', 'unsigned char']
        pNames = ['EDX:EAX', 'CL']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_allshl', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_allshl', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__allshr')
    def _allshr(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['unsigned __int64', 'unsigned char']
        pNames = ['EDX:EAX', 'CL']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_allshr', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_allshr', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__aullshr')
    def _aullshr(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['unsigned __int64', 'unsigned char']
        pNames = ['EDX:EAX', 'CL']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_aullshr', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_aullshr', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__allmul')
    def _allmul(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['__int64', '__int64']
        pNames = ['first', 'second']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_allmul', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_allmul', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__alldiv')
    def _alldiv(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['__int64', '__int64']
        pNames = ['first', 'second']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_alldiv', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_alldiv', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__aulldiv')
    def _aulldiv(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['__int64', '__int64']
        pNames = ['first', 'second']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_aulldiv', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_aulldiv', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__allrem')
    def _allrem(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['__int64', '__int64']
        pNames = ['first', 'second']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_allrem', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_allrem', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__aullrem')
    def _aullrem(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['__int64', '__int64']
        pNames = ['first', 'second']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_aullrem', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_aullrem', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__alldvrm')
    def _alldvrm(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['__int64', '__int64']
        pNames = ['first', 'second']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_alldvrm', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_alldvrm', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__aulldvrm')
    def _aulldvrm(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['__int64', '__int64']
        pNames = ['first', 'second']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_aulldvrm', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_aulldvrm', hex(callAddr), display, 'EDX:EAX', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIacos')
    def _CIacos(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIacos', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIacos', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIasin')
    def _CIasin(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIasin', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIasin', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIatan')
    def _CIatan(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIatan', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIatan', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIatan2')
    def _CIatan2(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended', 'x87 extended']
        pNames = ['ST(1)', 'ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIatan2', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIatan2', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIcos')
    def _CIcos(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIcos', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIcos', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIcosh')
    def _CIcosh(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIcosh', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIcosh', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIexp')
    def _CIexp(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIexp', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIexp', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIfmod')
    def _CIfmod(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended', 'x87 extended']
        pNames = ['ST(1)', 'ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIfmod', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIfmod', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIlog')
    def _CIlog(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIlog', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIlog', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIlog10')
    def _CIlog10(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIlog10', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIlog10', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIpow')
    def _CIpow(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended', 'x87 extended']
        pNames = ['ST(1)', 'ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIpow', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIpow', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIsin')
    def _CIsin(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIsin', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIsin', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIsinh')
    def _CIsinh(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIsinh', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIsinh', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CIsqrt')
    def _CIsqrt(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CIsqrt', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CIsqrt', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CItan')
    def _CItan(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CItan', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CItan', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup

    @add_alias('__CItanh')
    def _CItanh(self, uc, eip, esp, export_dict, callAddr, em):
        # Compiler ABI: arguments and returns are handled by CrtCompilerState.
        pTypes = ['x87 extended']
        pNames = ['ST(0)']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        result, pVals, cleanup = self.crtCore.compilerOperation(uc, em, '_CItanh', stack, callAddr)
        display = 'exception dispatched' if result is None else hex(result)
        loggedCalls = ('_CItanh', hex(callAddr), display, 'x87 double', pVals, pTypes, pNames, False)
        return loggedCalls, cleanup
    @add_alias('__mbsstr')
    def _mbsstr(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string', 'search']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchText', pVals[:2] + [0], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsstr', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsstr_l')
    def _mbsstr_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string', 'search', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchText', pVals[:2] + [pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsstr_l', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbschr')
    def _mbschr(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'unsigned int']
        pNames = ['string', 'character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchCharacter', pVals[:2] + [False, 0], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbschr', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbschr_l')
    def _mbschr_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'unsigned int', '_locale_t']
        pNames = ['string', 'character', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchCharacter', pVals[:2] + [False, pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbschr_l', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsrchr')
    def _mbsrchr(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'unsigned int']
        pNames = ['string', 'character']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchCharacter', pVals[:2] + [True, 0], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsrchr', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsrchr_l')
    def _mbsrchr_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'unsigned int', '_locale_t']
        pNames = ['string', 'character', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchCharacter', pVals[:2] + [True, pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsrchr_l', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbspbrk')
    def _mbspbrk(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string', 'charset']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchSpan', pVals[:2] + [False, True, 0], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbspbrk', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbspbrk_l')
    def _mbspbrk_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string', 'charset', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchSpan', pVals[:2] + [False, True, pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbspbrk_l', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsspn')
    def _mbsspn(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string', 'charset']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchSpan', pVals[:2] + [True, False, 0], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsspn', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsspn_l')
    def _mbsspn_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string', 'charset', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchSpan', pVals[:2] + [True, False, pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsspn_l', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbscspn')
    def _mbscspn(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string', 'charset']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchSpan', pVals[:2] + [False, False, 0], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbscspn', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbscspn_l')
    def _mbscspn_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string', 'charset', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchSpan', pVals[:2] + [False, False, pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbscspn_l', hex(callAddr), str(retVal), 'size_t', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsspnp')
    def _mbsspnp(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *']
        pNames = ['string', 'charset']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchSpan', pVals[:2] + [True, True, 0], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsspnp', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0

    @add_alias('__mbsspnp_l')
    def _mbsspnp_l(self, uc, eip, esp, export_dict, callAddr, em):
        pTypes = ['const unsigned char *', 'const unsigned char *', '_locale_t']
        pNames = ['string', 'charset', 'locale']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.multibyteOperation(uc, em, 'searchSpan', pVals[:2] + [True, True, pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mbsspnp_l', hex(callAddr), hex(retVal), 'unsigned char *', pVals, pTypes, pNames, False)
        return loggedCalls, 0
    @add_alias('__spawnv')
    @add_alias('spawnv')
    def _spawnv(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const char *', 'const char * const *']
        pNames = ['mode', 'filename', 'argv']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_spawnv', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_spawnv', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__spawnve')
    @add_alias('spawnve')
    def _spawnve(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const char *', 'const char * const *', 'const char * const *']
        pNames = ['mode', 'filename', 'argv', 'envp']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_spawnve', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_spawnve', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__spawnvp')
    @add_alias('spawnvp')
    def _spawnvp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const char *', 'const char * const *']
        pNames = ['mode', 'filename', 'argv']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_spawnvp', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_spawnvp', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__spawnvpe')
    @add_alias('spawnvpe')
    def _spawnvpe(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const char *', 'const char * const *', 'const char * const *']
        pNames = ['mode', 'filename', 'argv', 'envp']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_spawnvpe', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_spawnvpe', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__spawnl')
    @add_alias('spawnl')
    def _spawnl(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const char *', 'const char *']
        pNames = ['mode', 'filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_spawnl', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_spawnl', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__spawnle')
    @add_alias('spawnle')
    def _spawnle(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const char *', 'const char *']
        pNames = ['mode', 'filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_spawnle', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_spawnle', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__spawnlp')
    @add_alias('spawnlp')
    def _spawnlp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const char *', 'const char *']
        pNames = ['mode', 'filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_spawnlp', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_spawnlp', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__spawnlpe')
    @add_alias('spawnlpe')
    def _spawnlpe(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const char *', 'const char *']
        pNames = ['mode', 'filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_spawnlpe', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_spawnlpe', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wspawnv')
    @add_alias('wspawnv')
    def _wspawnv(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const wchar_t *', 'const wchar_t * const *']
        pNames = ['mode', 'filename', 'argv']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wspawnv', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wspawnv', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wspawnve')
    @add_alias('wspawnve')
    def _wspawnve(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const wchar_t *', 'const wchar_t * const *', 'const wchar_t * const *']
        pNames = ['mode', 'filename', 'argv', 'envp']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wspawnve', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wspawnve', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wspawnvp')
    @add_alias('wspawnvp')
    def _wspawnvp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const wchar_t *', 'const wchar_t * const *']
        pNames = ['mode', 'filename', 'argv']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wspawnvp', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wspawnvp', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wspawnvpe')
    @add_alias('wspawnvpe')
    def _wspawnvpe(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const wchar_t *', 'const wchar_t * const *', 'const wchar_t * const *']
        pNames = ['mode', 'filename', 'argv', 'envp']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wspawnvpe', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wspawnvpe', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wspawnl')
    @add_alias('wspawnl')
    def _wspawnl(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const wchar_t *', 'const wchar_t *']
        pNames = ['mode', 'filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wspawnl', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wspawnl', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wspawnle')
    @add_alias('wspawnle')
    def _wspawnle(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const wchar_t *', 'const wchar_t *']
        pNames = ['mode', 'filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wspawnle', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wspawnle', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wspawnlp')
    @add_alias('wspawnlp')
    def _wspawnlp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const wchar_t *', 'const wchar_t *']
        pNames = ['mode', 'filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wspawnlp', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wspawnlp', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wspawnlpe')
    @add_alias('wspawnlpe')
    def _wspawnlpe(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'const wchar_t *', 'const wchar_t *']
        pNames = ['mode', 'filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wspawnlpe', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wspawnlpe', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__execv')
    @add_alias('execv')
    def _execv(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char * const *']
        pNames = ['filename', 'argv']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_execv', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_execv', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__execve')
    @add_alias('execve')
    def _execve(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char * const *', 'const char * const *']
        pNames = ['filename', 'argv', 'envp']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_execve', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_execve', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__execvp')
    @add_alias('execvp')
    def _execvp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char * const *']
        pNames = ['filename', 'argv']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_execvp', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_execvp', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__execvpe')
    @add_alias('execvpe')
    def _execvpe(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char * const *', 'const char * const *']
        pNames = ['filename', 'argv', 'envp']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_execvpe', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_execvpe', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__execl')
    @add_alias('execl')
    def _execl(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char *']
        pNames = ['filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_execl', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_execl', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__execle')
    @add_alias('execle')
    def _execle(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char *']
        pNames = ['filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_execle', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_execle', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__execlp')
    @add_alias('execlp')
    def _execlp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char *']
        pNames = ['filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_execlp', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_execlp', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__execlpe')
    @add_alias('execlpe')
    def _execlpe(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char *']
        pNames = ['filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_execlpe', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_execlpe', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wexecv')
    @add_alias('wexecv')
    def _wexecv(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t * const *']
        pNames = ['filename', 'argv']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wexecv', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wexecv', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wexecve')
    @add_alias('wexecve')
    def _wexecve(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t * const *', 'const wchar_t * const *']
        pNames = ['filename', 'argv', 'envp']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wexecve', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wexecve', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wexecvp')
    @add_alias('wexecvp')
    def _wexecvp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t * const *']
        pNames = ['filename', 'argv']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wexecvp', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wexecvp', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wexecvpe')
    @add_alias('wexecvpe')
    def _wexecvpe(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t * const *', 'const wchar_t * const *']
        pNames = ['filename', 'argv', 'envp']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wexecvpe', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wexecvpe', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wexecl')
    @add_alias('wexecl')
    def _wexecl(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wexecl', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wexecl', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wexecle')
    @add_alias('wexecle')
    def _wexecle(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wexecle', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wexecle', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wexeclp')
    @add_alias('wexeclp')
    def _wexeclp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wexeclp', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wexeclp', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wexeclpe')
    @add_alias('wexeclpe')
    def _wexeclpe(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['filename', 'arg0']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_wexeclpe', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_wexeclpe', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__cwait')
    @add_alias('cwait')
    def _cwait(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int *', 'intptr_t', 'int']
        pNames = ['termstat', 'procHandle', 'action']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_cwait', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_cwait', hex(callAddr), result, 'intptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__getpid')
    @add_alias('getpid')
    def _getpid(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '_getpid', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('_getpid', hex(callAddr), result, 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__threadid')
    def _threadid(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '__threadid', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('__threadid', hex(callAddr), result, 'unsigned long', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__threadhandle')
    def _threadhandle(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        retVal, display = self.crtCore.processOperation(uc, em, '__threadhandle', pVals, stack)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        result = 'process replaced' if em.api_control_transferred and getattr(em.process, 'exited', False) else str(retVal)
        loggedCalls = ('__threadhandle', hex(callAddr), result, 'uintptr_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0
    @add_alias('__fsopen')
    def _fsopen(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char *', 'int']
        pNames = ['filename', 'mode', 'shflag']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'open', [pVals[0], pVals[1], False, pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_fsopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def tmpnam(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['char *']
        pNames = ['buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'temporaryName', [pVals[0], None, False], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('tmpnam', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__mktemp')
    def _mktemp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['char *']
        pNames = ['nameTemplate']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'templateTemporaryName', [pVals[0], None, False], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_mktemp', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def tmpnam_s(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['char *', 'size_t']
        pNames = ['buffer', 'sizeInChars']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'temporaryName', [pVals[0], pVals[1], False], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('tmpnam_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__mktemp_s')
    def _mktemp_s(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['char *', 'size_t']
        pNames = ['nameTemplate', 'sizeInChars']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'templateTemporaryName', [pVals[0], pVals[1], False], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_mktemp_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__tempnam')
    def _tempnam(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const char *', 'const char *']
        pNames = ['directory', 'prefix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'allocatedTemporaryName', pVals + [False], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_tempnam', hex(callAddr), hex(retVal), 'char *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wfsopen')
    def _wfsopen(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t *', 'int']
        pNames = ['filename', 'mode', 'shflag']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'open', [pVals[0], pVals[1], True, pVals[2]], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wfsopen', hex(callAddr), hex(retVal), 'FILE *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wtmpnam')
    def _wtmpnam(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['wchar_t *']
        pNames = ['buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'temporaryName', [pVals[0], None, True], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wtmpnam', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wmktemp')
    def _wmktemp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['wchar_t *']
        pNames = ['nameTemplate']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'templateTemporaryName', [pVals[0], None, True], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wmktemp', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wtmpnam_s')
    def _wtmpnam_s(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['wchar_t *', 'size_t']
        pNames = ['buffer', 'sizeInChars']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'temporaryName', [pVals[0], pVals[1], True], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wtmpnam_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wmktemp_s')
    def _wmktemp_s(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['wchar_t *', 'size_t']
        pNames = ['nameTemplate', 'sizeInChars']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'templateTemporaryName', [pVals[0], pVals[1], True], secure=True, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wmktemp_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wtempnam')
    def _wtempnam(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['const wchar_t *', 'const wchar_t *']
        pNames = ['directory', 'prefix']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.pathOperation(uc, em, 'allocatedTemporaryName', pVals + [True], secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & ((1 << em.arch) - 1))
        loggedCalls = ('_wtempnam', hex(callAddr), hex(retVal), 'wchar_t *', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__wfreopen_s')
    def _wfreopen_s(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['FILE **', 'const wchar_t *', 'const wchar_t *', 'FILE *']
        pNames = ['newStream', 'filename', 'mode', 'stream']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'reopenSecure', pVals + [True], secure=True, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_wfreopen_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    def setbuf(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['FILE *', 'char *']
        pNames = ['stream', 'buffer']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'setSimpleBuffer', pVals, secure=False, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        loggedCalls = ('setbuf', hex(callAddr), 'None', 'void', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__fcloseall')
    def _fcloseall(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'bulkStreams', ['close'], secure=False, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_fcloseall', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__flushall')
    def _flushall(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'bulkStreams', ['flush'], secure=False, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_flushall', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__rmtmp')
    def _rmtmp(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'bulkStreams', ['temporary'], secure=False, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_rmtmp', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__getmaxstdio')
    def _getmaxstdio(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = []
        pNames = []
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'maximumStreams', pVals, secure=False, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_getmaxstdio', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__setmaxstdio')
    def _setmaxstdio(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int']
        pNames = ['newMaximum']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.streamOperation(uc, em, 'maximumStreams', pVals, secure=False, failure=-1)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_setmaxstdio', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__locking')
    def _locking(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'int', 'long']
        pNames = ['fd', 'mode', 'nbytes']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'locking', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_locking', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__isatty')
    def _isatty(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int']
        pNames = ['fd']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'terminal', pVals, secure=False, failure=0)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_isatty', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__umask')
    def _umask(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int']
        pNames = ['mode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'creationMask', pVals, secure=False)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_umask', hex(callAddr), str(retVal), 'int', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0

    @add_alias('__umask_s')
    def _umask_s(self, uc, eip, esp, export_dict, callAddr, em):
        # NOTE: __cdecl
        pTypes = ['int', 'int *']
        pNames = ['mode', 'oldMode']
        stack = uc.reg_read(UC_X86_REG_RSP) if em.arch == 64 else esp
        pVals = makeArgVals(uc, em, stack, len(pTypes))
        pVals = [value & 0xFFFFFFFF if kind in ('int', 'long') else value for kind, value in zip(pTypes, pVals)]
        retVal, display = self.crtCore.descriptorOperation(uc, em, 'creationMask', pVals, secure=True)
        pVals = [display.get(index, hex(value)) for index, value in enumerate(pVals)]
        if not em.api_control_transferred:
            regWriteEax(uc, em, retVal & 0xFFFFFFFF)
        loggedCalls = ('_umask_s', hex(callAddr), str(retVal), 'errno_t', pVals, pTypes, pNames, False)
        return processThreads.attachThreadWaitLog(em, loggedCalls), 0
        

class CustomApiHooks(hookAPIs.CustomWinAPIs, CustomCRTs):
    pass


### common helpers (redundant)
# Modified from: https://mathspp.com/blog/base-conversion-in-python
def to_base(number: int, base: int, upper=True) -> str:
    """Converts a non-negative number to a list of digits in the given base.

    The base must be an integer between 2-36 inclusive and the first digit in
    the list of digits is the most significant one.
    """
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if not upper:
        alphabet = alphabet.lower()

    if not (2 <= base <= 36):
        raise ValueError("Base must be between 2 and 36!")

    if not number:
        return "0"

    if (negative := (number < 0)):
        number *= -1

    digits: list[int] = []
    while number:
        digits.append(number % base)
        number //= base

    return ("-" if negative else "") + "".join(map(lambda num: alphabet[num], reversed(digits)))
