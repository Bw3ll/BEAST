#!/usr/bin/env python
from __future__ import annotations
from __future__ import print_function
from beast.beast import peDiagnostics
from .parseconf import Configuration
from . import processProvenance
from . import sectionMemory
from .processThreadState import PrimaryStartupFrame
from beast.beast.helper.variable import Variables
from unicorn import *
from unicorn.unicorn_py3.arch.intel import UcIntel, UcRegMMR, UcRegMSR
from unicorn.x86_const import *
from capstone import *
from struct import pack, unpack
from collections import defaultdict
import collections
from .modules import *
from .DLLs.dict_signatures import *
from .DLLs.dict3_w32 import *
from .DLLs.dict2_signatures import *
from .DLLs.dict4_ALL import *
from .DLLs.dict5_signatures import *
from .DLLs.dict6 import *
from .DLLs.dict7 import *
from .DLLs.hookAPIs import *
from .DLLs.hookAPIs import _NOISY_SYNC_APIS
from .DLLs.emu_helpers.emuSubsystems import ReturnOnlyExports, ExportBehaviors, MfcOrdinalNames, MfcModuleState
from .DLLs.hookCRT import CustomApiHooks
from .DLLs.syscall_signatures import *
from .helper.emuHelpers import *
from .helper.sharemuDeob import *
from .sharem_debugger import *
from .DLLs.emu_helpers.sharem_artifacts import Artifacts_regex
#from .sharem_artifacts import *
from .peInfo import *
from .crtFuncs import *
from . import state as st
from .processExecution import processExecutionBoundary, runProcessEmulation, prepareTimingPoll
from dataclasses import dataclass
from typing import Iterable, Iterator, Sequence
from . import exceptions as exp
from .DLLs.emu_helpers.crtCore import dispatchInittermCallback, finishInittermCallbacks, finishCrtExitCallbacks, finishCrtQuickExitCallbacks
from beast.beast.helper.finalResults import BeastResults,DefaultResultCall,CallJournal

import collections
from collections import OrderedDict

from . import beastSigPats4 as bsp
import json
import re
import os
import colorama
import traceback
from bdb import BdbQuit
from time import perf_counter as _peWallClock


finalAddress=0
# from sharemuDeob import *

# class EMU():
#	 def __init__(self):
#		 self.maxCounter = 500000
#		 self.arch = 32
#		 self.debug = False
#		 self.breakOutOfLoops = True
#		 self.maxLoop = 50000  # to break out of loops
#		 self.entryOffset = 0
#		 self.codeCoverage = True
#		 self.beginCoverage = False
#		 self.timelessDebugging = False  # todo: bramwell
#		 # self.winVersion = "Windows 7" # "Windows 10" ## Should make these value config.
#		 # self.winSP = "SP1" # "2004"
#		 self.winVersion = "Windows 10"
#		 self.winSP = "2004"

lastAddress=0
restartAddress=0
restartCount=0
fRaw=sharDeobf()
vars = Variables()
em = vars.emu
usesCrtFromDll=False

# class EMU():		#### see EMU note below  
#     def __init__(self):
#         self.maxCounter = 500000
#         self.arch = 32
#         self.debug = False
#         self.breakOutOfLoops = True
#         self.maxLoop = 10000  # to break out of loops
#         self.useBreakOutLifetimeLimit = True
#         self.breakLoopLifetimeLimit = 10000
#         self.maxMultiplier =4
#         self.entryOffset = 0
#         self.codeCoverage = True
#         self.beginCoverage = False
#         self.timelessDebugging = False  # todo: bramwell
#         self.timeless_debugging_stack = False
#         self.winVersion = "Windows 10"
#         self.winSP = "2004"

        ############### NOTE: This is not the class any more - the actual EMU class is now in helper/emu.py - this is left here as a placeholder for anyone that needs to add or modify this and is confused.
logged_defaults = collections.Counter()


# genPeInfo=generalPeInfo()

class restartCoverage():
    def __init__(self, uc, restartAddress,lastAddress,UcError, otherError,covObj):
        self.lastAddress=lastAddress
        self.restartAddress=restartAddress
        self.uc=uc 
        self.UcError=UcError
        self.otherError=otherError
        self.covObj=covObj

class CoverageQueue:
    def __init__(self):
        self.pending = collections.OrderedDict()
        self.positions = {}
        self.nextPosition = 0

    def __len__(self):
        return len(self.pending)

    def __iter__(self):
        return iter(self.pending.values())

    def positionAt(self, index):
        if index == 0 and self.pending:
            return next(iter(self.pending))
        return list(self.pending)[index]

    def __getitem__(self, index):
        if isinstance(index, slice):
            return list(self.pending.values())[index]
        return self.pending[self.positionAt(index)]

    def append(self, saved):
        position = self.nextPosition
        self.nextPosition += 1
        self.pending[position] = saved
        self.positions.setdefault(saved.address, []).append(position)

    def removePosition(self, position):
        saved = self.pending.pop(position)
        positions = self.positions[saved.address]
        if len(positions) == 1:
            del self.positions[saved.address]
        else:
            positions.remove(position)

    def reindex(self):
        self.positions.clear()
        for position, saved in self.pending.items():
            self.positions.setdefault(saved.address, []).append(position)

    def clear(self):
        self.positions.clear()
        self.pending.clear()
        self.nextPosition = 0


class Coverage():
    def __init__(self, uc, address):
        # print (cya+"creating Coverage object - coverage number " + res2, coverage_num)
        self.address = address
        if em.arch == 32:
            self.regs = {'eax': 0x0, 'ebx': 0x0, 'ecx': 0x0, 'edx': 0x0, 'edi': 0x0, 'esi': 0x0, 'esp': 0x0, 'ebp': 0x0, 'eflags': 0x0}
        else:
            self.regs = {'rax': 0x0, 'rbx': 0x0, 'rcx': 0x0, 'rdx': 0x0, 'rdi': 0x0, 'rsi': 0x0, 'r8': 0x0, 'r9': 0x0, 'r10': 0x0, 'r11': 0x0, 'r12': 0x0, 'r13': 0x0, 'r14': 0x0, 'r15': 0x0, 'rsp': 0x0, 'rbp': 0x0, 'eflags': 0x0}
        self.stack = b''
        self.ebpStack=b''
        if getattr(em.process, 'waitReplayActive', False):
            from .DLLs.emu_helpers.emuSubsystems import CallbackTasks
            self.guestWaitState = CallbackTasks.captureWaitState(em.process)
        self.setupDiskOwner = em.process
        if getattr(em.process, 'setupDiskLists', None):
            from .DLLs.emu_helpers.emuSubsystems import SetupDiskSpaceList
            self.setupDiskCheckpoint = SetupDiskSpaceList.capture(em.process)
        watch = getattr(uc, 'writeWatch', None)
        if watch is not None:
            self.writeWatchCheckpoint = watch.capture()
        if getattr(em.process, 'hasPowerRequests', False):
            self.powerRequestCheckpoint = SystemProfile.capturePowerRequests(em.process)
        if getattr(em.timer.clockState, 'coverageTimers', None):
            from .DLLs.emu_helpers.emuSubsystems import NativeTimers
            self.timerCheckpoint = NativeTimers.captureTimers(em)
        self.firmwareCheckpoint = getattr(em.timer.clockState, 'firmwareStore', None)
        self.wallAdjustmentCheckpoint = getattr(em.timer.clockState, 'wallAdjustment', None)
        ports = getattr(Handle.nativeDirectoryRoot, 'alpc', None)
        if ports is not None and ports.ports:
            self.alpcCheckpoint = ports.captureState()
        factories = getattr(em.process, 'workerFactories', ())
        if factories or ports is not None and ports.ports:
            from .DLLs.emu_helpers.emuSubsystems import CompletionPort
            completions = {f.port for f in factories}
            if ports is not None:
                completions.update(p.association[0] for p in ports.ports if p.association)
            if completions:
                self.completionCheckpoint = CompletionPort.capture(completions)
        if factories:
            from .DLLs.emu_helpers.emuSubsystems import WorkerFactories
            self.workerFactoryCheckpoint = WorkerFactories.capture(em.process)
        if getattr(Handle.nativeDirectoryRoot, 'wnf', None):
            from .DLLs.emu_helpers.emuSubsystems import WnfState
            self.wnfCheckpoint = WnfState.capture()
        wnf = getattr(Handle.nativeDirectoryRoot, 'wnf', None)
        clients = wnf['clients'].values() if wnf else ()
        self.scheduleManagedReplay = bool(factories or any(c.callbacks for c in clients))
        if self.scheduleManagedReplay:
            from .processExecution import ManagedThreadCheckpoint
            threads = {t for f in factories for t in f.workers}
            threads.update(t for c in clients for t in c.running.values())
            if threads:
                self.managedThreadCheckpoint = ManagedThreadCheckpoint(em.process, threads)
        root = Handle.nativeDirectoryRoot
        if getattr(root, 'registryReplay', None) is not None:
            self.registryTransactionCheckpoint = root.registryReplay.capture()
        if getattr(root, 'privateNamespaces', None) or getattr(root, 'namespaceSerial', 0):
            from .DLLs.emu_helpers.emuSubsystems import NativeObjects
            self.namespaceCheckpoint = NativeObjects.captureNamespaces(root)
        self.atomCheckpoint = AtomTable.capture()
        self.loaderStateOwner = em.process
        if hasattr(em.process, 'installerRecords'):
            self.installerRecordCheckpoint = em.process.installerRecords.state
        contexts = getattr(em.process, 'activationContexts', None)
        if contexts is not None and contexts.contexts:
            self.activationCheckpoint = contexts.capture()
        tables = getattr(em.process, 'growableFunctionTables', None)
        if tables is not None and tables.tables:
            self.growableCheckpoint = tables.tables
        clock = em.timer.clockState
        if getattr(clock, 'resolverAnswers', None):
            if getattr(clock, 'resolverSnapshot', None) is None:
                clock.resolverSnapshot = dict(clock.resolverAnswers)
            self.resolverCheckpoint = clock.resolverSnapshot
        providers = getattr(em.process, 'traceProviders', None)
        if providers is not None and providers.providers:
            self.providerSettingsCheckpoint = providers, providers.settingsSnapshot()
        if getattr(em.process, 'shellReplayActive', False) or getattr(em.timer.clockState, 'shellRecycleActive', False):
            from .DLLs.emu_helpers.emuSubsystems import ShellSupport
            self.shellCheckpoint = em.process, ShellSupport.checkpoint(em)
        if getattr(em.process,'desktopStateUsed',False):
            from .DLLs.emu_helpers.emuSubsystems import WindowAccess
            self.displayCheckpoint = em.process, WindowAccess.displayCheckpoint(em.process)
        if getattr(em.process, 'cppLocaleGeneration', 0):
            self.cppLocaleCheckpoint = (em.process, em.process.cppLocaleGeneration,
                {p: bytes(uc.mem_read(p,12)) for p in em.process.cppTrackedFacets
                 if em.process.maps.getVirtualAccessSize(uc, em, p, 12, 1) == 12})
        provider = getattr(em.process, 'sspiProvider', None)
        if provider is not None and provider.generation:
            self.sspiCheckpoint = provider, provider.generation
        from .DLLs.emu_helpers.emuSubsystems import DeviceNotifications
        self.deviceEventCheckpoint = DeviceNotifications.checkpoint(em)
        self.sessionPolicyGeneration = getattr(em.process,'sessionPolicyGeneration',0)
        reader = getattr(em.process,'eventReader',None)
        if reader is not None:
            self.eventReaderCheckpoint = reader, reader.capture()
        trust = getattr(em.process, 'certTrustState', None)
        if trust is not None:
            self.certTrustCheckpoint = trust, trust.capture()
        cng = getattr(em.process, 'cngState', None)
        if cng is not None:
            self.cngCheckpoint = cng, cng.capture()
        profile = getattr(em.process, 'profileReplay', None)
        if profile is not None and (profile.hives or profile.blocks or profile.current):
            self.profileCheckpoint = profile, profile.capture(uc)
        sessions = getattr(em.process, 'restartSessions', None)
        if sessions is not None and (sessions.handles or sessions.pipes or sessions.changes):
            self.restartSessionCheckpoint = sessions.capture(em.process)
        replay = getattr(em.process, 'lookupReplay', None)
        if replay is not None and (replay.sockets or replay.pending):
            self.lookupCheckpoint = (replay, replay.capture(uc))
        self.inProgress = False
        self.coverage_num=coverage_num
        self.createdFrom = 0
        self.createdWhy = ""
        self.createdMnemonic = ""

        # Save registers into dict
        controller = getattr(uc, 'beastHybridHooks', None)
        if isinstance(controller, HybridCoverageHooks) and controller.snapshotRegs is not None:
            self.regs = dict(zip(controller.registerNames, controller.snapshotRegs.read(uc)))
        elif em.arch == 32 and controller is not None:
            self.regs = self.readHybridRegisters32(uc)
        elif (controller is None and type(uc) is sectionMemory.CoverageSectionUc
                and getattr(uc.reg_read, '__func__', None) is UcIntel.reg_read
                and callable(getattr(uc, '_do_reg_read_batch', None))):
            # Share block mode's register reader. Keep exactly the same fields.
            batch = getattr(uc, 'coverageRegisterReader', None)
            if batch is None or batch.count != len(self.regs):
                ids = tuple(globals()['UC_X86_REG_' + name.upper()] for name in self.regs)
                batch = uc.coverageRegisterReader = RegisterReadBuffer(ids, 64)
            self.regs = dict(zip(self.regs, batch.read(uc)))
        else:
            for reg, val in self.regs.items():
                self.regs[reg] = int(constConvert(uc, reg))
        
        # Save memory
        # self.mem_file = 'coverage_mem_tmp' + str(coverage_num) + '.bin' # Old Jacob way - no longer needed - we use one memory now
        # with open (self.mem_file, 'wb') as f:
        #    f.write(uc.mem_read(0x10000000, 0x10050000))

        # Save memory
        if em.writeToTempFile:
            print ("writeToTempFile 1")
            with open ('coverage_mem_tmp.bin', 'wb') as f:
                f.write(uc.mem_read(0x10000000, 0x10050000))

        # Keep the original register layout. Store each ordinary stack byte once.
        if em.arch == 32:
            sp, bp = self.regs['esp'], self.regs['ebp']
        else:
            sp, bp = self.regs['rsp'], self.regs['rbp']
        self.captureStackWindows(uc, sp, bp, em.codeCoverageStackAmt)
        if controller is not None:
            if em.arch == 32 or isinstance(controller, HybridCoverageHooks):
                windowCacheName = 'beastLastStackWindows32' if em.arch == 32 else 'beastLastStackWindows64'
                previous = getattr(uc, windowCacheName, None)
                if previous is not None:
                    if self.stack == previous[0]:
                        self.stack = previous[0]
                    if self.ebpStack == previous[1]:
                        self.ebpStack = previous[1]
                if previous is None or self.stack is not previous[0] or self.ebpStack is not previous[1]:
                    setattr(uc, windowCacheName, (self.stack, self.ebpStack))
        coverageAdds.add(address)
        coverageLiveAdds.add(address)


    @staticmethod
    def restoreStackWindow(uc, address, data):
        if not data:
            return
        end = address + len(data)
        gran = maps.hookGran
        first, last = address & -gran, (end - 1) & -gran
        if first not in maps.hookPages and (first == last or
                not any(page in maps.hookPages for page in range(first + gran, last + 1, gran))):
            uc.mem_write(address, data)
            return
        offset = 0
        while address < end:
            size = min(end - address, 0x1000 - (address & 0xfff))
            saved = data[offset:offset + size]
            if uc.mem_read(address, size) != saved:
                uc.mem_write(address, saved)
            address += size
            offset += size

    def captureStackWindows(self, uc, sp, bp, amount):
        # Only merge overlapping ordinary RAM. Preserve distinct reads for
        # devices, host-backed regions, hooked pages and section views.
        if abs(sp - bp) < amount * 2:
            low, high = (sp, bp) if sp <= bp else (bp, sp)
            lo, hi = low - amount, high + amount
            gran = maps.hookGran
            first, last = lo & -gran, (hi - 1) & -gran
            if (0 <= lo < hi <= 1 << em.arch and hasattr(uc, 'beastHostRanges')
                    and argumentStackRange(uc, lo, hi)
                    and not getattr(uc, 'beastSectionWriteHooks', None)
                    and first not in maps.hookPages
                    and (first == last or not any(p in maps.hookPages
                                                  for p in range(first + gran, last + 1, gran)))):
                pair = self.captureStackWindow(uc, low, amount, high)
                if pair is not None:
                    self.stackStart, self.stack = pair
                    self.frameStart, self.ebpStack = self.stackStart, b''
                    return
        self.stackStart, self.stack = self.captureStackWindow(uc, sp, amount)
        self.frameStart, self.ebpStack = self.captureStackWindow(uc, bp, amount)

    def captureStackWindow(self, uc, center, amount, upper=None):
        lo = max(0, center - amount)
        hi = min(1 << em.arch, (center if upper is None else upper) + amount)
        if hi <= lo:
            return lo, b''
        limits = getattr(uc, 'coverageWindowLimits', None)
        key = (center, amount) if upper is None else (center, amount, upper)
        if limits and uc.coverageRegionIndex is not None:
            saved = limits.get(key)
            if saved is not None:
                start, size = saved
                if not size:
                    if em.showCCDebugInfo:
                        print(f"[Coverage] No readable stack window at {center:#x}")
                    return start, b''
                try:
                    return start, bytes(uc.mem_read(start, size))
                except UcError:
                    limits.pop(key, None)
        try:
            if (upper is None and hi - lo == 2 * amount and type(uc) is sectionMemory.CoverageSectionUc
                    and getattr(uc.mem_read, '__func__', None) is UcIntel.mem_read
                    and argumentStackRange(uc, lo, hi)):
                return lo, mem_read_fast(uc, lo, hi - lo)
            return lo, bytes(uc.mem_read(lo, hi - lo))
        except UcError as error:
            from unicorn import UC_ERR_READ_UNMAPPED
            remember = (limits is not None and error.errno == UC_ERR_READ_UNMAPPED
                        and (upper is not None or (hasattr(uc, 'beastHostRanges')
                             and argumentStackRange(uc, lo, hi))))

        spans = []
        lookup = getattr(uc, 'coverageRegions', None)
        regions = lookup(lo, hi) if lookup is not None else sorted(uc.mem_regions())
        for first, last, perms in regions:
            if not perms & UC_PROT_READ or last < lo or first >= hi:
                continue
            start, end = max(lo, first), min(hi, last + 1)
            if spans and spans[-1][1] == start:
                spans[-1] = (spans[-1][0], end)
            else:
                spans.append((start, end))

        if remember and len(limits) >= 128:
            limits.clear()
        for start, end in spans:
            if start <= center <= end:
                # An unmapped hole between the pointers requires two windows.
                if upper is not None and upper > end:
                    return None
                try:
                    data = bytes(uc.mem_read(start, end - start))
                except UcError:
                    break
                if remember:
                    limits[key] = start, end - start
                return start, data
        else:
            if upper is not None:
                return None
            if remember:
                limits[key] = lo, 0
        if upper is not None:
            return None
        if em.showCCDebugInfo:
            print(f"[Coverage] No readable stack window at {center:#x}")
        return lo, b''

    def missingRestoreWindow(self, uc):
        watch = getattr(uc, 'writeWatch', None)
        records = getattr(self, 'writeWatchCheckpoint', ())
        if (records and watch is None) or (watch is not None and not watch.compatible(records)):
            return 'write-watch reservation or commitment changed', self.address, 0, self.address
        if getattr(em.process, 'waitReplayActive', False) or hasattr(self, 'guestWaitState'):
            from .DLLs.emu_helpers.emuSubsystems import CallbackTasks
            reason = CallbackTasks.waitRestoreError(em.process, getattr(self, 'guestWaitState', (self.setupDiskOwner, 0, (), {}, False, 0, ())))
            if reason:
                return reason, self.address, 0, self.address
        if getattr(self, 'setupDiskOwner', em.process) is not em.process and (getattr(self, 'setupDiskCheckpoint', None) or getattr(em.process, 'setupDiskLists', None)):
            return 'disk-space lists belong to another process', self.address, 0, self.address
        providers = getattr(em.process, 'traceProviders', None)
        saved = getattr(self, 'providerSettingsCheckpoint', None)
        if saved and (any(saved[1].values()) or providers is not None and any(p.get('settings') for p in providers.providers.values())):
            if providers is not saved[0] or saved[1].keys() != providers.providers.keys():
                return 'guest provider registration lifetime changed', self.address, 0, self.address
        elif not saved and providers is not None and any(p.get('settings') for p in providers.providers.values()):
            return 'guest provider registration lifetime changed', self.address, 0, self.address
        if hasattr(self, 'shellCheckpoint') or getattr(em.process, 'shellReplayActive', False) or getattr(em.timer.clockState, 'shellRecycleActive', False):
            from .DLLs.emu_helpers.emuSubsystems import ShellSupport
            owner, saved = getattr(self, 'shellCheckpoint', (em.process, ShellSupport.emptyCheckpoint))
            reason = 'Shell state belongs to another process' if owner is not em.process else ShellSupport.replayError(em, saved)
            if reason:
                return reason, self.address, 0, self.address
        if hasattr(self,'displayCheckpoint') or getattr(em.process,'desktopStateUsed',False):
            from .DLLs.emu_helpers.emuSubsystems import WindowAccess
            owner,saved = getattr(self,'displayCheckpoint',(em.process,WindowAccess.emptyDisplayCheckpoint))
            reason = 'desktop state belongs to another guest process' if owner is not em.process else WindowAccess.displayReplayError(em.process,saved)
            if reason:
                return reason,self.address,0,self.address
        if getattr(em.process, 'cppLocaleGeneration', 0) or hasattr(self, 'cppLocaleCheckpoint'):
            owner, generation, facets = getattr(self, 'cppLocaleCheckpoint', (em.process, 0, {}))
            if owner is not em.process or generation != getattr(em.process, 'cppLocaleGeneration', 0):
                return 'MSVC locale, lock or stream lifetime changed', self.address, 0, self.address
            if any(em.process.maps.getVirtualAccessSize(uc, em, p, 12, 1) != 12 or
                   bytes(uc.mem_read(p,8)) != data[:8] or em.process.maps.getVirtualAccessSize(uc, em, p + 8, 4, 2) != 4
                   for p, data in facets.items()):
                return 'MSVC facet object changed', self.address, 0, self.address
        provider = getattr(em.process, 'sspiProvider', None)
        current = (provider, provider.generation) if provider is not None and provider.generation else None
        if current != getattr(self, 'sspiCheckpoint', None):
            return 'SSPI credential, context or buffer lifetime changed', self.address, 0, self.address
        from .DLLs.emu_helpers.emuSubsystems import DeviceNotifications
        if getattr(self, 'deviceEventCheckpoint', None) != DeviceNotifications.checkpoint(em):
            return 'guest device or notification state changed', self.address, 0, self.address
        if getattr(self,'sessionPolicyGeneration',0) != getattr(em.process,'sessionPolicyGeneration',0):
            return 'WTS, LSA or NetAPI resource lifetime changed', self.address, 0, self.address
        reader = getattr(em.process,'eventReader',None)
        saved = getattr(self,'eventReaderCheckpoint',None)
        if saved and saved[0] is not reader or reader is not None and not reader.compatible(saved[1] if saved else None):
            return 'Event Log cursor, channel or ETW session dependency', self.address, 0, self.address
        trust = getattr(em.process, 'certTrustState', None)
        saved = getattr(self, 'certTrustCheckpoint', None)
        if saved and saved[0] is not trust or trust is not None and not trust.compatible(saved[1] if saved else None):
            return 'Certificate chain, store, message or catalog dependency', self.address, 0, self.address
        cng = getattr(em.process, 'cngState', None)
        saved = getattr(self, 'cngCheckpoint', None)
        if saved and saved[0] is not cng or cng is not None and not cng.compatible(saved[1] if saved else None):
            return 'CNG key, provider allocation or catalog dependency', self.address, 0, self.address
        profile = getattr(em.process, 'profileReplay', None)
        saved = getattr(self, 'profileCheckpoint', None)
        if saved and saved[0] is not profile or profile is not None and not profile.compatible(uc, saved[1] if saved else None):
            return 'registry hive or environment dependency', self.address, 0, self.address
        sessions = getattr(em.process, 'restartSessions', None)
        if sessions is not None and not sessions.compatible(em.process, getattr(self, 'restartSessionCheckpoint', None)):
            return 'Restart Manager or pipe peer dependency', self.address, 0, self.address
        checkpoint = getattr(self, 'lookupCheckpoint', None)
        if checkpoint and (checkpoint[0].em.process is not em.process or not checkpoint[0].compatible(uc, checkpoint[1])):
            return 'extended network dependency', self.address, 0, self.address
        if getattr(self, 'loaderStateOwner', em.process) is not em.process and (
                getattr(self, 'activationCheckpoint', None) or getattr(self, 'growableCheckpoint', None) or
                getattr(em.process, 'activationContexts', None) or getattr(em.process, 'growableFunctionTables', None)):
            return 'loader state belongs to another process', self.address, 0, self.address
        for array, count, capacity, base, end, lease, published in getattr(self, 'growableCheckpoint', {}).values():
            if published and em.process.maps.getVirtualAccessSize(uc, em, array, count * 12, 1) != count * 12:
                return 'growable unwind table', array, count * 12, self.address
        if not hasattr(self, 'stackStart'):
            return None
        for label, address, data in (('stack', self.stackStart, self.stack), ('frame', self.frameStart, self.ebpStack)):
            if data:
                # The coverage engine invalidates this index on every mapping change.
                # Validate saved ranges without reading the stack or touching devices.
                if type(uc) is sectionMemory.CoverageSectionUc:
                    hole = address
                    end = address + len(data)
                    for first, last, _ in uc.coverageRegions(address, end):
                        if first > hole:
                            break
                        hole = last + 1
                        if hole >= end:
                            break
                    if hole < end:
                        return label, address, len(data), hole
                    continue
                try:
                    uc.mem_read(address, len(data))
                except UcError as error:
                    from unicorn import UC_ERR_READ_UNMAPPED
                    if error.errno != UC_ERR_READ_UNMAPPED:
                        raise
                    hole = address
                    for first, last, perms in sorted(uc.mem_regions()):
                        if first > hole:
                            break
                        if last >= hole:
                            hole = last + 1
                    return label, address, len(data), hole
        return None

    def readHybridRegisters32(self, uc):
        read = getattr(uc, '_do_reg_read_batch', None)
        if read is None:
            return {name: int(constConvert(uc, name)) for name in self.regs}
        batch = getattr(uc, 'beastCoverageRegs32', None)
        if batch is None:
            import ctypes
            ids = (ctypes.c_int * 9)(UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX,
                 UC_X86_REG_EDX, UC_X86_REG_EDI, UC_X86_REG_ESI, UC_X86_REG_ESP,
                 UC_X86_REG_EBP, UC_X86_REG_EFLAGS)
            values = (ctypes.c_uint64 * 9)()
            start = ctypes.addressof(values)
            pointers = (ctypes.c_void_p * 9)(*(start + i * ctypes.sizeof(ctypes.c_uint64) for i in range(9)))
            batch = uc.beastCoverageRegs32 = ids, values, pointers
        ids, values, pointers = batch
        status = read(ids, pointers, 9)
        if status != 0:
            raise UcError(status)
        return dict(zip(('eax', 'ebx', 'ecx', 'edx', 'edi', 'esi', 'esp', 'ebp', 'eflags'), values))


    def dump_saved_info(self, uc):
        records = getattr(em.process, 'installerRecords', None)
        if records is not None and getattr(self, 'loaderStateOwner', None) is em.process:
            records.state = getattr(self, 'installerRecordCheckpoint', (1, {}))
        em.timer.clockState.firmwareStore = self.firmwareCheckpoint
        if getattr(em.timer.clockState, 'wallAdjustment', None) != self.wallAdjustmentCheckpoint:
            em.timer.clockState.wallAdjustment = self.wallAdjustmentCheckpoint
            from . import processApc
            processApc.refreshAbsoluteTimers(em)
        if hasattr(self, 'timerCheckpoint') or getattr(em.timer.clockState, 'coverageTimers', None):
            from .DLLs.emu_helpers.emuSubsystems import NativeTimers
            NativeTimers.restoreTimers(em, getattr(self, 'timerCheckpoint', ()))
        ports = getattr(Handle.nativeDirectoryRoot, 'alpc', None)
        if ports is not None and (ports.ports or hasattr(self, 'alpcCheckpoint')):
            ports.restoreState(getattr(self, 'alpcCheckpoint', None))
        if hasattr(self, 'workerFactoryCheckpoint') or getattr(em.process, 'workerFactories', None):
            from .DLLs.emu_helpers.emuSubsystems import WorkerFactories
            WorkerFactories.restore(em.process, getattr(self, 'workerFactoryCheckpoint', None))
        if hasattr(self, 'completionCheckpoint'):
            from .DLLs.emu_helpers.emuSubsystems import CompletionPort
            CompletionPort.restore(self.completionCheckpoint)
        if getattr(Handle.nativeDirectoryRoot, 'wnf', None):
            from .DLLs.emu_helpers.emuSubsystems import WnfState
            WnfState.restore(getattr(self, 'wnfCheckpoint', None))
        if hasattr(self, 'managedThreadCheckpoint'):
            self.managedThreadCheckpoint.restore()
        root = Handle.nativeDirectoryRoot
        if getattr(root, 'registryReplay', None) is not None:
            root.registryReplay.restore(getattr(self, 'registryTransactionCheckpoint', None))
        if getattr(root, 'namespaceSerial', 0):
            from .DLLs.emu_helpers.emuSubsystems import NativeObjects
            NativeObjects.restoreNamespaces(root, getattr(self, 'namespaceCheckpoint', None))
        AtomTable.restore(self.atomCheckpoint)
        if hasattr(self, 'cppLocaleCheckpoint'):
            for pointer, data in self.cppLocaleCheckpoint[2].items():
                uc.mem_write(pointer + 8, data[8:12])
        if getattr(em.process, 'hasPowerRequests', False):
            SystemProfile.restorePowerRequests(em.process, getattr(self, 'powerRequestCheckpoint', {}))
        records = getattr(self, 'writeWatchCheckpoint', ())
        if records:
            uc.writeWatch.restore(records)
        contexts = getattr(em.process, 'activationContexts', None)
        if contexts is not None:
            contexts.restore(getattr(self, 'activationCheckpoint', None))
        tables = getattr(em.process, 'growableFunctionTables', None)
        if tables is not None:
            tables.restore(uc, getattr(self, 'growableCheckpoint', None))
        clock = em.timer.clockState
        if hasattr(clock, 'resolverAnswers'):
            savedAnswers = getattr(self, 'resolverCheckpoint', None)
            clock.resolverAnswers.clear()
            if savedAnswers:
                clock.resolverAnswers.update(savedAnswers)
            clock.resolverSnapshot = savedAnswers
        providerSettings = getattr(self, 'providerSettingsCheckpoint', None)
        if providerSettings and providerSettings[0] is getattr(em.process, 'traceProviders', None):
            providerSettings[0].restoreSettings(providerSettings[1])
        if hasattr(self, 'shellCheckpoint') or getattr(em.process, 'shellReplayActive', False) or getattr(em.timer.clockState, 'shellRecycleActive', False):
            from .DLLs.emu_helpers.emuSubsystems import ShellSupport
            ShellSupport.restore(em, getattr(self, 'shellCheckpoint', (None, ShellSupport.emptyCheckpoint))[1])
        if hasattr(self,'displayCheckpoint') or getattr(em.process,'desktopStateUsed',False):
            from .DLLs.emu_helpers.emuSubsystems import WindowAccess
            WindowAccess.restoreDisplay(em.process,getattr(self,'displayCheckpoint',(None,WindowAccess.emptyDisplayCheckpoint))[1])
        saved = getattr(self,'eventReaderCheckpoint',None)
        if saved:
            saved[0].restore(saved[1])
        saved = getattr(self, 'certTrustCheckpoint', None)
        if saved:
            saved[0].restore(saved[1])
        saved = getattr(self, 'cngCheckpoint', None)
        if saved:
            saved[0].restore(saved[1])
        saved = getattr(self, 'profileCheckpoint', None)
        if saved:
            saved[0].restore(uc, saved[1])
        sessions = getattr(em.process, 'restartSessions', None)
        if sessions is not None:
            sessions.restore(getattr(self, 'restartSessionCheckpoint', None))
        replay = getattr(em.process, 'lookupReplay', None)
        checkpoint = getattr(self, 'lookupCheckpoint', None)
        if replay is not None and (checkpoint or replay.sockets or replay.pending):
            replay.restore(uc, checkpoint[1] if checkpoint else ((), ()))
        if getattr(em.process, 'waitReplayActive', False) or hasattr(self, 'guestWaitState'):
            from .DLLs.emu_helpers.emuSubsystems import CallbackTasks
            CallbackTasks.restoreWaitState(em.process, getattr(self, 'guestWaitState', (self.setupDiskOwner, 0, (), {}, False, 0, ())))
        if getattr(em.process, 'setupDiskLists', None) or getattr(self, 'setupDiskCheckpoint', None):
            from .DLLs.emu_helpers.emuSubsystems import SetupDiskSpaceList
            SetupDiskSpaceList.restore(em.process, getattr(self, 'setupDiskCheckpoint', ()))
        # Dump registers
        controller = getattr(uc, 'beastHybridHooks', None)
        if isinstance(controller, HybridCoverageHooks) and controller.snapshotRegs is not None and callable(getattr(uc, '_do_reg_write_batch', None)) and tuple(self.regs) == controller.registerNames:
            batch = controller.snapshotRegs
            batch.values[:] = tuple(self.regs.values())
            status = uc._do_reg_write_batch(batch.regList, batch.pointers, batch.count)
            if status != 0:
                raise UcError(status)
        else:
            for reg, val in self.regs.items():
                set_register(uc, reg, val)

        # Restore the memory
        # with open(self.mem_file, 'rb') as f:  ## old Jacob way of doing it
        if em.writeToTempFile:
            print ("writeToTempFile 2")
            with open("coverage_mem_tmp.bin", 'rb') as f:
                uc.mem_write(0x10000000, f.read())

        # self.print_saved_info()

        # Restore the stack
        amt =  em.codeCoverageStackAmt
        if hasattr(self, 'stackStart'):
            if self.stack:
                self.restoreStackWindow(uc, self.stackStart, self.stack)
            if self.ebpStack:
                self.restoreStackWindow(uc, self.frameStart, self.ebpStack)
        elif em.arch == 32:
            stackStart=self.regs['esp']-amt
            stackStartEBP=self.regs['ebp']-amt
            try:
                self.restoreStackWindow(uc, stackStart, self.stack)
            except:
                 print ("\tComplete code coverage: restoring memory pointed to by esp,", hex(self.regs['esp']), ", failed for coverage object", self.coverage_num, ".")
            try:
                self.restoreStackWindow(uc, stackStartEBP, self.ebpStack)
            except:
                 print ("\tComplete code coverage: restoring memory pointed to by ebp,", hex(self.regs['ebp']), ", failed for coverage object", self.coverage_num, ". This may be correct behavior.")
        else:
            stackStart=self.regs['rsp']-amt
            stackStartEBP=self.regs['rbp']-amt
            try:
                self.restoreStackWindow(uc, stackStart, self.stack)
            except:
                 print ("\tComplete code coverage: restoring memory pointed to by rsp,", hex(self.regs['rsp']), ", failed for coverage object", self.coverage_num, ".")
            try:
                self.restoreStackWindow(uc, stackStartEBP, self.ebpStack)
            except:
                 print ("\tComplete code coverage: restoring memory pointed to by rbp,", hex(self.regs['rbp']), ", failed for coverage object", self.coverage_num, ". This may be correct behavior.")

    def print_saved_info(self):
        print(f"Address: {hex(self.address)}")
        for reg, val in self.regs.items():
            print(f"{reg}: {hex(val)}")
        print(f"Stack = {binaryToStr(self.stack)}")


    def delete(self, index):
        self.deletePending(coverage_objects.positionAt(index))

    @staticmethod
    def deleteAtAddress(address):
        positions = coverage_objects.positions.get(address)
        if positions:
            Coverage.deletePending(positions[0])
            return True
        return False

    @staticmethod
    def deletePending(position):
        saved = coverage_objects.pending[position]
        global deletedCoverageAdds

        if em.verboseCoverageLogging:
            print(yel+"\t[*] Deleting code coverage object:" + res2, saved.coverage_num, gre+ "   Address:", whi+hex(saved.address))
        # if em.verbose:
        outFile.write("\nDeleting code coverage object - index value: "  +str(saved.coverage_num) + "   Address:" +hex(saved.address) +"\n")

        deletedCoverageAdds.add(saved.address)
        coverageLiveAdds.discard(saved.address)
        coverage_objects.removePosition(position)

    


    def giveAddress(self,address):
        print (cya+"Coverage - adding address", hex(address), "num"+res2, self.coverage_num)
        self.address=address
        coverage_objects.reindex()
        coverageAdds.add(address)
        
def printRestartedCovObjErrors():
    restartErrorFile = open(os.path.join(os.path.dirname(__file__), 'restartUnicornErrors.txt'), 'w')

    for lastAddress in restartCovObjects:
        obj=restartCovObjects[lastAddress]
        out= "Restarting address:\t"+hex(obj.restartAddress)+"\tLast address:"+hex(obj.lastAddress)+"\n"
        out+="UcError:\t"+str(obj.UcError)+"\n"
        out+= disasmToText(obj.uc, obj.restartAddress, end_va=obj.lastAddress,  em=em)
        out+"\n***********************************************************************************\n\n\n"
        # restartCovObjects[restartAddress]=restartCoverage(mu,restartAddress,lastAddress, e, None, curCoverageObject)	# def __init__(self, restartAddress,lastAddress,UcError, otherError,covObj):
        restartErrorFile.write(out)
    restartErrorFile.close()
# artifacts = []
# net_artifacts = []
# file_artifacts = []
# exec_artifacts = []
coverage_objects = CoverageQueue()
restartCovObjects = {}
covObjs =  {}
programCounter = 0
verbose = True
# WinAPI = CustomWinAPIs()
WinAPI = CustomApiHooks()

WinSysCall = CustomWinSysCalls()

CODE_ADDR = 0x12000000
ENTRY_ADDR = 0x1000
# EXTRA_ADDR = 0x20000000 # this one moved to hookAPIs.py
MOD_LOW = 0x14100000
MOD_HIGH = 0x14100000
SYSRET_ADDR = 0x24000000
codeLen = 0
from .helper.versioning import SyscallProfile

with open(os.path.join(os.path.dirname(__file__), 'skipAddressesCCC.json'), 'r') as jsonCCC:
    skipJmpCCC = json.load(jsonCCC)

export_dict = {}

network_activity = {}
jmpInstructs = {}
JmpInstructLast = {}
jmpInstructsLifetime ={}
address_range = []

traversedAdds = set()
traversedAddsDict = {}

traversedAddsTotalSize = 0 

coverageAdds = set()
coverageLiveAdds=set()
deletedCoverageAdds=set()
skipForCoverage=set()
coverage_num = 1
loadModsFromFile = True

cleanStackFlag = False
# stopProcess = False  # moved to hookAPIs.py
stopProcessCC = False
cleanBytes = 0
bad_instruct_count = 0

if platformType == "Windows":
    expandedDLLsPath32 = os.path.join(os.path.dirname(__file__), "DLLs\\x86\\")
    expandedDLLsPath64 = os.path.join(os.path.dirname(__file__), "DLLs\\x64\\")
else:
    expandedDLLsPath32 = os.path.join(os.path.dirname(__file__), "DLLs/x86/")
    expandedDLLsPath64 = os.path.join(os.path.dirname(__file__), "DLLs/x64/")

bVerbose = True

colorama.init()

red = '\u001b[31;1m'
gre = '\u001b[32;1m'
yel = '\u001b[33;1m'
blu = '\u001b[34;1m'
mag = '\u001b[35;1m'
cya = '\u001b[36;1m'
whi = '\u001b[37m'
res = '\u001b[0m'
res2 = '\u001b[0m'






# class BeastLogFile:  -- moved to hookAPIs.py
#     def __init__(self, path):
#         self.path = path
#         self.closed = False
#         self.bytesSinceFlush = 0
#         self.file = open(path, "w", buffering=1024 * 1024, encoding="utf-8", errors="ignore")

#     def write(self, text):
#         global logAlwaysFlush
#         global logFlushBytes

#         if self.closed:
#             return
#         if text is None:
#             return

#         text = str(text)
#         self.file.write(text)

#         if logAlwaysFlush:
#             self.file.flush()
#             self.bytesSinceFlush = 0
#             return

#         if int(logFlushBytes) <= 0:
#             return

#         self.bytesSinceFlush += len(text.encode("utf-8", "ignore"))

#         if self.bytesSinceFlush >= int(logFlushBytes):
#             self.file.flush()
#             self.bytesSinceFlush = 0

#     def flush(self):
#         if self.closed:
#             return
#         self.file.flush()
#         self.bytesSinceFlush = 0

#     def close(self):
#         if self.closed:
#             return
#         self.file.flush()
#         self.file.close()
#         self.closed = True


def installLogExceptionHook(logFile):
    import sys
    import atexit

    oldHook = sys.excepthook

    def beastExceptionHook(excType, excValue, excTraceback):
        try:
            logFile.write("\n***** UNHANDLED EXCEPTION *****\n")
            logFile.flush()
        except Exception:
            pass

        oldHook(excType, excValue, excTraceback)

    sys.excepthook = beastExceptionHook
    atexit.register(logFile.close)

foundDLLAddresses32 = os.path.join(os.path.dirname(__file__), "foundDLLAddresses32.json")
foundDLLAddresses64 = os.path.join(os.path.dirname(__file__), "foundDLLAddresses64.json")
# outFile = open(os.path.join(os.path.dirname(__file__), 'emulationLog.txt'), 'w')  
# outFile = BeastLogFile(os.path.join(os.path.dirname(__file__), "emulationLog.txt")) -- moved to hookAPIs.py
installLogExceptionHook(outFile)
missingFile=open(os.path.join(os.path.dirname(__file__), 'missingLog.txt'), 'w')
stackFile = open(os.path.join(os.path.dirname(__file__), 'stackLog.txt'), 'w', encoding='utf-8', buffering=1)

def loadDlls(mu,fullPath=None, PE_path=None):
    # print (red,"loadDlls",res)
    global reverseExports
    global forwarders
    global export_dict
    global expandedDLLsPath
    global MOD_HIGH
    global liveExportDict

    # Set 32 bit variables
    if em.arch == 32:
        foundDLLAddrs = foundDLLAddresses32
        source_path = 'C:\\Windows\\SysWOW64\\'
        save_path = expandedDLLsPath32

    # Set 64 bit variables
    else:
        foundDLLAddrs = foundDLLAddresses64
        source_path = 'C:\\Windows\\System32\\'
        save_path = expandedDLLsPath64
    export_dict0 = readDLLsAddsFromFile(foundDLLAddrs, export_dict)
  
    # mods, export_dict, MOD_HIGH = initMods(mu, em, export_dict0, source_path, save_path)


    mods, reverseExports, forwarders, MOD_HIGH = initMods2(mu, em, reverseExports, forwarders, source_path, save_path,fullPath, PE_path)

   

    if len(export_dict) > 0:
        saveDLLAddsToFile(foundDLLAddrs, export_dict)
    # print ("export_dict size", len(export_dict))
    
    export_dict = readDLLsAddsFromFile(foundDLLAddrs, export_dict)
    # print ("export_dict size", len(export_dict))
    return mods


def coverage_branch(uc):
    # this function is deprecated per Jacob
    global coverage_objects

    if len(coverage_objects) > 0:
        uc.reg_write(UC_X86_REG_EIP, coverage_objects[0].address)
        coverage_objects[0].delete(0)
    else:
        # print (red,"uc.emu_stop() 4",res) 
        uc.emu_stop()

def calculateAddressesSkipCCC():
    if em.excludeJmpCallCoverage:
        for address in skipJmpCCC:
            lim=skipJmpCCC[address]
            address = int(address,16)
            for x in range(lim):
                skipForCoverage.add(address)
                address=address+1


loopRegs32 = (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_ESP, UC_X86_REG_EBP)

loopRegs64 = (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RSP, UC_X86_REG_RBP)


loopFlagRegs32 = loopRegs32 + (UC_X86_REG_EFLAGS,)
loopFlagRegs64 = loopRegs64 + (UC_X86_REG_EFLAGS,)

loopJumpMnemonics = {"jmp", "jecxz", "jcxz", "jrcxz", "loop", "loope", "loopz", "loopne", "loopnz"}

def getLoopRegisterState(uc, arch, includeFlags=False):
    if includeFlags:
        regIds = loopFlagRegs64 if arch == 64 else loopFlagRegs32
        reader = getattr(uc, 'loopFlagRegisterReader', None)
        if reader is None or reader.regIds != regIds:
            reader = RegisterReadBuffer(regIds, arch)
            uc.loopFlagRegisterReader = reader
        return reader.read(uc)
    regIds = loopRegs64 if arch == 64 else loopRegs32
    reader = getattr(uc, 'loopRegisterReader', None)
    if reader is None or reader.regIds != regIds:
        reader = RegisterReadBuffer(regIds, arch)
        uc.loopRegisterReader = reader
    return reader.read(uc)


def stagnantFilePositions(em, state):
    from .DLLs.emu_helpers.handles import HandlesDict
    process = getattr(em, 'process', None)
    if process is None:
        return True
    pid = process.processInfo.getProcessID()
    previous = state.get('fileHighWater')
    current = {}
    advancing = False
    for handle in HandlesDict.values():
        if pid not in handle.owners or not hasattr(handle.data, 'files') or getattr(handle, 'fileDevice', '') or getattr(handle, 'fileDirectory', False):
            continue
        if handle.name not in handle.data.files:
            continue
        position = handle.filePos
        old = previous.get(handle) if previous is not None else None
        current[handle] = position if old is None else max(old, position)
        if old is not None and position > old:
            advancing = True
    state['fileHighWater'] = current
    if advancing or (previous is None and current):
        state['stagnant'] = 0
        return False
    return True


def breakLoop2(uc, em, jmpFlag, jmpType, addr, size, jumpAddr=-1, instructionBytes=None, branchFlags=None):
    try:
        if jumpAddr == -1:
            return False

        if jumpAddr > addr and not em.loopStates and not em.codeCoverage:
            return False

        jmpType = str(jmpType).lower()
        takeJump = False
        countReg = None
        nextCount = None
        key = (int(addr), int(jumpAddr))
        currentRegs = None
        countValue = None
        eflags = branchFlags
        if em.stagnantLoopLimit > 0 and branchFlags is None and key in em.loopStates and key[1] <= key[0] and jmpType != "jmp" and (jmpFlag != "" or jmpType in loopJumpMnemonics):
            includeFlags = jmpType not in {"jecxz", "jcxz", "jrcxz", "loop"}
            currentRegs = getLoopRegisterState(uc, em.arch, includeFlags)
            if includeFlags:
                eflags = currentRegs[-1]
                currentRegs = currentRegs[:-1]
            countValue = currentRegs[2]

        if jmpType == "jmp":
            takeJump = True
        elif jmpType == "jecxz":
            takeJump = ((uc.reg_read(UC_X86_REG_ECX) if countValue is None else countValue) & 0xFFFFFFFF) == 0
        elif jmpType == "jcxz":
            takeJump = ((uc.reg_read(UC_X86_REG_ECX) if countValue is None else countValue) & 0xFFFF) == 0
        elif jmpType == "jrcxz" and em.arch == 64:
            takeJump = (uc.reg_read(UC_X86_REG_RCX) if countValue is None else countValue) == 0
        elif jmpType in {"loop", "loope", "loopz", "loopne", "loopnz"}:
            prefixes = (bytes(uc.mem_read(addr, size)) if instructionBytes is None else instructionBytes)[:-2]
            addressOverride = 0x67 in prefixes
            countBits = (32 if addressOverride else 64) if em.arch == 64 else (16 if addressOverride else 32)
            countReg = {16: UC_X86_REG_CX, 32: UC_X86_REG_ECX, 64: UC_X86_REG_RCX}[countBits]
            mask = (1 << countBits) - 1

            nextCount = ((uc.reg_read(countReg) if countValue is None else countValue) - 1) & mask

            if jmpType == "loop":
                takeJump = nextCount != 0
            else:
                zf = getBit(uc.reg_read(UC_X86_REG_EFLAGS) if eflags is None else eflags, 6)
                takeJump = nextCount != 0 and ((jmpType in {"loope", "loopz"} and zf == 1) or (jmpType in {"loopne", "loopnz"} and zf == 0))
        elif jmpFlag != "":
            takeJump = not boolFollowJump(jmpFlag, jmpType, uc.reg_read(UC_X86_REG_EFLAGS) if eflags is None else eflags, uc,em.arch)
        else:
            return False

        # if not hasattr(em, "loopStates"):
        #     em.loopStates = {}

        if not takeJump:
            em.loopStates.pop(key, None)
            return False

        for activeKey, state in list(em.loopStates.items()):
            if state["start"] <= int(addr) <= state["end"] and not state["start"] <= int(jumpAddr) <= state["end"]:
                del em.loopStates[activeKey]

        if int(jumpAddr) > int(addr):
            return False

        if em.stagnantLoopLimit > 0 and currentRegs is None:
            currentRegs = getLoopRegisterState(uc, em.arch)
        state = em.loopStates.get(key)

        if state is None:
            state = {"total": 1, "stagnant": 0, "lastRegs": currentRegs, "start": int(jumpAddr), "end": int(addr)}
            em.loopStates[key] = state
        else:
            state["total"] += 1
            state["stagnant"] = state["stagnant"] + 1 if currentRegs is not None and currentRegs == state["lastRegs"] else 0
            state["lastRegs"] = currentRegs

        stagnantLimit = em.stagnantLoopLimit
        hardLimit = em.maxLoop
        reason = None

        if not em.debug and em.loopBreakHotkey and em.pollLoopBreakHotkey():
            reason = "manual"
        elif state["total"] & 63 == 0 and prepareTimingPoll(uc, em, state, addr, size, jumpAddr):
            return False
        elif em.breakOutOfLoops:
            if stagnantLimit > 0 and state["stagnant"] >= stagnantLimit and stagnantFilePositions(em, state):
               reason = "stagnant"
            elif hardLimit > 0 and state["total"] >= hardLimit:
                reason = "hard-limit"

        if reason is None:
            return False

        if countReg is not None:
            writeReg = UC_X86_REG_RCX if em.arch == 64 and countReg == UC_X86_REG_ECX else countReg
            uc.reg_write(writeReg, nextCount)

        jmpLoc = int(addr) + int(size)
        uc.reg_write(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP, jmpLoc)
        em.loopStates.pop(key, None)

        # print(cya + "\t[*] " + res2 + "Breaking out of a loop at " + gre + hex(addr) + res2 + " - going to " + red + hex(jmpLoc) + res2 + ". Reason: " + reason + ", total: " + hex(state["total"]) + ", stagnant: " + hex(state["stagnant"]) + ".")

        
        print("[LOOP2 BREAK] reason:", reason, "address:", hex(addr), "target:", hex(jumpAddr), "reached:", hex(state["total"]), "stagnant:", hex(state["stagnant"]), "next:", hex(jmpLoc))
        try:

            outFile.write("[LOOP2 BREAK] reason: " + reason + " address: " + hex(addr) + " target: " + hex(jumpAddr) + " reached: " + hex(state["total"]) + " stagnant: " + hex(state["stagnant"]) + " next: " + hex(jmpLoc) + "\n")
        except Exception:
            pass
            
                
        except Exception:
            pass

        return True
    except Exception as e:
        print(e, traceback.format_exc())
        return False

def breakLoop(uc, jmpFlag, jmpType, op_str, addr, size, jumpAddr=-1, maxBkLim=None,Lifetime=False):
    print (gre,"breakLoop",yel, jmpType,cya, hex(addr), res)
    try:	
        global maps
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        jmpLoc = addr + size
        takeJump = False

        # Figure out what the jump would do right now
        if jmpType == "jmp":
            # print (mag,"jmp",res, cya,hex(addr),res)
            takeJump = True

        elif jmpType == "jecxz":
            # print (mag,"jmp",res)
            takeJump = (uc.reg_read(UC_X86_REG_ECX) == 0)

        elif jmpType == "jcxz":
            # print (mag,"jcxz",res)
            takeJump = ((uc.reg_read(UC_X86_REG_ECX) & 0xFFFF) == 0)

        elif jmpType == "loop":
            # print (mag,"loop",res)
            ecxVal = (uc.reg_read(UC_X86_REG_ECX) - 1) & 0xFFFFFFFF
            takeJump = (ecxVal != 0)

        elif jmpType == "loope" or jmpType == "loopz":
            # print (mag,"loope",res)
            ecxVal = (uc.reg_read(UC_X86_REG_ECX) - 1) & 0xFFFFFFFF
            zf = getBit(eflags, 6)
            takeJump = (ecxVal != 0 and zf == 1)

        elif jmpType == "loopne" or jmpType == "loopnz":
            # print (mag,"loopne",res)
            ecxVal = (uc.reg_read(UC_X86_REG_ECX) - 1) & 0xFFFFFFFF
            zf = getBit(eflags, 6)
            takeJump = (ecxVal != 0 and zf == 0)

        elif jmpFlag != "":
            # print (mag,"elif jmpFlag != "":",yel, jmpFlag,red, jmpType, res)
            # boolFollowJump() in your code really means "fall through?"
            takeJump = (boolFollowJump(jmpFlag, jmpType, eflags,uc) == False)

        # break out by forcing the OPPOSITE of the current behavior
        if takeJump:
            # was going to jump -> force fall-through
            jmpLoc = addr + size
        else:
            # was going to fall through -> force the jump target
            if jumpAddr != -1 and maps.containsAddr(jumpAddr):
                jmpLoc = jumpAddr
            else:
                # fallback to old parsing style, but validate against maps instead of "0x12"
                tryLoc = -1

                try:
                    tryLoc = int(op_str, 16)
                except:
                    try:
                        if "0x" in op_str:
                            print (yel,"SIGNED",gre)
                            tryLoc = addr + signedNegHexTo(op_str)
                        else:
                            tryLoc = addr + int(op_str)
                    except:
                        try:
                            tryLoc = addr + int(op_str, 16)
                        except:
                            tryLoc = -1

                if tryLoc != -1:# and maps.containsAddr(tryLoc):
                    jmpLoc = tryLoc
                else:
                    jmpLoc = addr + size

        uc.reg_write(UC_X86_REG_EIP, jmpLoc)
        if not Lifetime:
            print(cya + "\t[*] " + res2 + "Breaking out of a loop at " + gre + hex(addr) + res2 +
                  " - going to " + red + hex(jmpLoc) + res2 + ". Reached " + hex(maxBkLim)+".")
            print (blu,"jmpType",res,jmpType, blu,"address",res,hex(addr),gre, "jumpAddr",res, hex(jumpAddr))
            # if em.verbose:
            outFile.write("***** Breaking out of a loop at " + hex(addr) + " - going to " + hex(jmpLoc) + ".Reached " + hex(maxBkLim)+".\n")
        else:
            print(cya + "\t[*] " + res2 + "Breaking out of a loop at " + gre + hex(addr) + yel +
                  "(lifetime limit) " +res+"- going to " + red + hex(jmpLoc) + res2 + ". Reached " + hex(maxBkLim)+".")
            print (blu,"jmpType",res,jmpType, blu,"address",res,hex(addr),gre, "jumpAddr",res, hex(jumpAddr))
            # if em.verbose:
            outFile.write("***** Breaking out of a loop at " + hex(addr) + "(lifetime limit) - going to " + hex(jmpLoc) + ".Reached " + hex(maxBkLim)+".\n")
            

    except Exception as e:
        print (e, traceback.format_exc())

def debugIatThunk64(uc, thunkVa, disp):
    ptrSize = 8
    iatVa = int(thunkVa) + 6 + int(disp)
    target = readPointer(uc, iatVa, ptrSize)

    print("[IAT THUNK] thunk:", hex(int(thunkVa)), "iatVa:", hex(int(iatVa)), "target:", hex(int(target)))
    print("[IAT THUNK] hook64:", hex(int(target) & ~0xFFFF), ((int(target) & ~0xFFFF) in maps.hookPages))
    print("[IAT THUNK] hook4k:", hex(int(target) & ~0xFFF), ((int(target) & ~0xFFF) in maps.hookPages))
    print("[IAT THUNK] liveExport:", st.liveExportDict.get(int(target)))

    try:
        owner = maps.containsAddr(int(target))
    except Exception as e:
        owner = None

    print("[IAT THUNK] owner:", owner)

    try:
        print("[IAT THUNK] bytes:", bytes(uc.mem_read(int(target), 16)).hex())
    except Exception as e:
        print("[IAT THUNK] target read failed:", e)

def catchComThunk(uc, address, size, thunkAddress, em, valInstruction=None):
    global cleanBytes, extraAddrDoCleanup
    nextAddr = address + int(size)

    if valInstruction and valInstruction.split()[0].lower() == "call":
        push(uc, em.arch, nextAddr)

    esp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
    order = CallJournal.nextOrder()
    funcInfo, cleanBytes = hookComMethod(uc, esp, thunkAddress, address, em)
    logCall(funcInfo[0], funcInfo, em, order=order)
    if getattr(em, 'api_control_transferred', False):
        em.api_control_transferred = False
        cleanBytes, extraAddrDoCleanup = 0, False
        return nextAddr
    extraAddrDoCleanup = cleanBytes > 0
    regWriteIP(uc, em, EXTRA_ADDR)
    return nextAddr



def catchThunk(uc, address, ret, size, thunkAddress, thunkName, em, valInstruction=None):
    global outFile, cleanBytes
    cleanBytes = 0

    if em.comRuntime is not None and int(thunkAddress) in em.comRuntime.thunks:
        return catchComThunk(uc, address, size, thunkAddress, em, valInstruction)

    ret += size

    # If the original instruction was a CALL, synthesize the return like WinAPI hooks do
    if valInstruction and "call" in valInstruction:
        push(uc, em.arch, ret)

    eip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
    esp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)

    if not getattr(outFile, 'discardChildLog', False):
        print("catchThunk", whi, hex(address), blu, thunkName, yel, hex(int(thunkAddress)), res)

        try:
            outFile.write("\n\t^*^*^*^*  CALL TO RUNTIME THUNK:\t" + thunkName + "\t" + hex(int(thunkAddress)))
        except:
            pass

    handled = False

    try:
        thunkName = thunkName.replace("__", "")
        handled, cleanBytes = getattr(SpecialThunk, thunkName)(uc, eip, esp, address, em, valInstruction, size)

        if not handled:
            regWriteIP(uc, em, EXTRA_ADDR)

    except Exception as e:
        print(e, traceback.format_exc())
        print("opps")

    return ret



class CustomThunks():
    def _return_only(self, uc: Uc, em: EMU):
        global cleanBytes
        global extraAddrDoCleanup

        cleanBytes = 0
        extraAddrDoCleanup = False
        regWriteIP(uc, em, EXTRA_ADDR)
        return True, 0

    def _write_ret_ptr(self, uc: Uc, em: EMU, val: int):
        if em.arch == 64:
            uc.reg_write(UC_X86_REG_RAX, int(val))
        else:
            uc.reg_write(UC_X86_REG_EAX, int(val))
    def fiber_thread_return(self, uc, eip, esp, callAddr, em, valInstruction, size):
        from .DLLs.emu_helpers.emuSubsystems import FiberRuntime
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag
        cleanBytes, extraAddrDoCleanup, cleanStackFlag = 0, False, False
        runtime = FiberRuntime(uc, em)
        runtime.delete(runtime.thread.activeFiber)
        em.api_control_transferred = False
        return True, 0

    def fiber_cleanup_return(self, uc, eip, esp, callAddr, em, valInstruction, size):
        from .DLLs.emu_helpers.emuSubsystems import FiberRuntime
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag
        cleanBytes, extraAddrDoCleanup, cleanStackFlag = 0, False, False
        FiberRuntime(uc, em).nextCallback()
        em.api_control_transferred = False
        return True, 0


    def guard_dispatch_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        return handleGuardDispatchLike(uc, callAddr, size, em, valInstruction)

    def guard_dispatch_icall_fptrOld(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global stopProcess

        if em.arch == 64:
            target = uc.reg_read(UC_X86_REG_RAX)
        else:
            target = uc.reg_read(UC_X86_REG_EAX)

        if target == 0:
            print("CFG dispatch target is 0")
            stopProcess = True
            return True, 0

        # WinAPI target -> keep current hook path
        if (int(target) & ~0xFFFF) in maps.hookPages:
            print("\t", "target", hex(target), hex(MOD_LOW), hex(MOD_HIGH))
            ret = callAddr
            ret = catch_windows_api(uc, callAddr, ret, size, target, valInstruction, False)
            return True, 0

        # Internal/mapped target -> actually dispatch to it
        if maps.containsAddr(int(target)):
            print("\tCFG dispatch -> internal target", hex(int(target)))
            regWriteIP(uc, em, int(target))
            return True, 0

        # Unknown target -> fail hard for now
        print("CFG dispatch target not mapped:", hex(int(target)))
        stopProcess = True
        return True, 0
    def guard_check_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global cleanBytes
        global extraAddrDoCleanup

        cleanBytes = 0
        extraAddrDoCleanup = False

        regWriteIP(uc, em, EXTRA_ADDR)
        return True, 0

    def guard_xfg_check_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        regWriteIP(uc, em, EXTRA_ADDR)
        return True, 0

    def guard_xfg_dispatch_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        return handleGuardDispatchLike(uc, callAddr, size, em, valInstruction)

    def guard_xfg_table_dispatch_icall_fptr(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        return handleGuardDispatchLike(uc, callAddr, size, em, valInstruction)

    def GuardRFFailureRoutine(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        print("GuardRFFailureRoutine hit")
        return self._return_only(uc, em)

    def GuardRFFailureRoutineFunctionPointer(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        print("GuardRFFailureRoutineFunctionPointer hit")
        return self._return_only(uc, em)

    def GuardRFVerifyStackPointerFunctionPointer(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        print("GuardRFVerifyStackPointerFunctionPointer hit")
        return self._return_only(uc, em)

    def GuardMemcpyFunctionPointer(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        try:
            if em.arch == 64:
                dst   = uc.reg_read(UC_X86_REG_RCX)
                src   = uc.reg_read(UC_X86_REG_RDX)
                count = uc.reg_read(UC_X86_REG_R8)
            else:
                dst   = unpack("<I", uc.mem_read(esp + 4, 4))[0]
                src   = unpack("<I", uc.mem_read(esp + 8, 4))[0]
                count = unpack("<I", uc.mem_read(esp + 12, 4))[0]

            if int(dst) != 0 and int(src) != 0 and int(count) > 0:
                buf = uc.mem_read(int(src), int(count))
                uc.mem_write(int(dst), bytes(buf))

            self._write_ret_ptr(uc, em, int(dst))
        except Exception as e:
            print("GuardMemcpyFunctionPointer failed:", e)

        regWriteIP(uc, em, EXTRA_ADDR)
        return True, 0
    def initterm_continue(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        try:
            state = getattr(em, "inittermState", None)

            if not state:
                return True, 0

            if state.get("kind") == "_initterm_e":
                retVal = int(uc.reg_read(UC_X86_REG_EAX)) & 0xFFFFFFFF
                if retVal != 0:
                    finishInittermCallbacks(uc, em, retVal)
                    return True, 0

            callbacks = state.get("callbacks", []) or []
            index = int(state.get("index", 0) or 0) + 1
            state["index"] = index

            while index < len(callbacks):
                target = int(callbacks[index])

                if target != 0:
                    dispatchInittermCallback(uc, em, target)
                    return True, 0

                index += 1
                state["index"] = index

            if state.get("kind") == "exit":
                finishCrtExitCallbacks(uc, em)
                return True, 0
            if state.get("kind") == "_cexit":
                try:
                    print("[CRT CEXIT] finished callbacks return:", hex(int(state.get("returnAddress", 0) or 0)))
                except Exception:
                    pass
                finishInittermCallbacks(uc, em, 0)
                return True, 0

            if state.get("kind") == "quick_exit":
                finishCrtQuickExitCallbacks(uc, em)
                return True, 0
                
            finishInittermCallbacks(uc, em, 0)
            return True, 0

        except Exception as e:
            print(e)
            print(traceback.format_exc())

            state = getattr(em, "inittermState", None)
            if state and state.get("kind") == "exit":
                finishCrtExitCallbacks(uc, em)
                return True, 0
            if state and state.get("kind") == "_cexit":
                finishInittermCallbacks(uc, em, 0)
                return True, 0
            state = getattr(em, "inittermState", None)

            if state and state.get("kind") == "quick_exit":
                finishCrtQuickExitCallbacks(uc, em)
                return True, 0
            finishInittermCallbacks(uc, em, 0)
            return True, 0
            finishInittermCallbacks(uc, em, 0)
            return True, 0
    def urlmon_continue(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global stopProcess
        try:
            continueUrlMonCallbacks(uc, em)
            return True, 0
        except Exception as e:
            print("[URLMON CALLBACK ERROR]", e, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
            return True, 0            
    
    def crt_invalid_parameter_continue(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag, stopProcess
        cleanBytes = 0
        extraAddrDoCleanup = False
        cleanStackFlag = False
        try:
            WinAPI.crtCore.resumeInvalidParameter(uc, em)
        except Exception as error:
            print('[CRT INVALID PARAMETER CALLBACK]', error, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
        return True, 0

    def urlmon_continue(self, uc: Uc, eip: int, esp: int, callAddr: int, em: EMU, valInstruction: str, size: int):
        global stopProcess
        try:
            continueUrlMonCallbacks(uc, em)
            return True, 0
        except Exception as e:
            print("[URLMON CALLBACK ERROR]", e, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
            return True, 0          
    def crt_lifecycle_continue(self, uc, eip, esp, callAddr, em, valInstruction, size):
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag, stopProcess
        cleanBytes = 0
        extraAddrDoCleanup = False
        cleanStackFlag = False
        try:
            WinAPI.crtCore.resumeLifecycle(uc, em)
        except Exception as error:
            print('[CRT LIFECYCLE CALLBACK]', error, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
        em.api_control_transferred = False
        return True, 0

    def crt_thread_return(self, uc, eip, esp, callAddr, em, valInstruction, size):
        global cleanBytes, extraAddrDoCleanup, cleanStackFlag, stopProcess
        cleanBytes = 0
        extraAddrDoCleanup = False
        cleanStackFlag = False
        try:
            WinAPI.crtCore.endCrtThread(uc, em)
        except Exception as error:
            print('[CRT THREAD RETURN]', error, traceback.format_exc())
            stopProcess = True
            uc.emu_stop()
        em.api_control_transferred = False
        return True, 0


def handleGuardDispatchLike(uc, callAddr, size, em, valInstruction):
    global stopProcess

    if em.arch == 64:
        target = uc.reg_read(UC_X86_REG_RAX)
    else:
        target = uc.reg_read(UC_X86_REG_EAX)

    target = int(target)

    if target == 0:
        print("guard dispatch target is 0")
        stopProcess = True
        return True, 0

    if target in runtimeThunkNames:
        thunkName = runtimeThunkNames[target]
        print("\tguard dispatch -> runtime thunk", hex(target), thunkName)
        catchThunk(uc, callAddr, callAddr, 0, target, thunkName, em, None)
        return True, 0

    if (target & ~0xFFFF) in maps.hookPages and target in st.liveExportDict and isApiHookTarget(target, callAddr):
        entry = st.liveExportDict.get(target)
        apiName = entry["apiName"] if entry else "unknown"
        dllName = entry["dllName"] if entry else "unknown"
        print("\tguard dispatch -> api", hex(target), apiName, dllName)
        catch_windows_api(uc, callAddr, callAddr, size, target, valInstruction, False)
        return True, 0

    if maps.containsAddr(target):
        print("\tguard dispatch -> internal target", hex(target))
        regWriteIP(uc, em, target)
        return True, 0

    print("guard dispatch target not mapped:", hex(target))
    stopProcess = True
    return True, 0

def handleGuardDispatchLikeOld(uc, callAddr, size, em, valInstruction):
    global stopProcess

    if em.arch == 64:
        target = uc.reg_read(UC_X86_REG_RAX)
    else:
        target = uc.reg_read(UC_X86_REG_EAX)

    if target == 0:
        print("guard dispatch target is 0")
        stopProcess = True
        return True, 0

    # WinAPI target
    if (int(target) & ~0xFFFF) in maps.hookPages:
        print("\t", "target", hex(target), hex(MOD_LOW), hex(MOD_HIGH))
        ret = callAddr
        ret = catch_windows_api(uc, callAddr, ret, size, target, valInstruction, False)
        return True, 0

    # Internal mapped target
    if maps.containsAddr(int(target)):
        print("\tguard dispatch -> internal target", hex(int(target)))
        regWriteIP(uc, em, int(target))
        return True, 0

    print("guard dispatch target not mapped:", hex(int(target)))
    stopProcess = True
    return True, 0

SpecialThunk = CustomThunks()

#sys.stdout.reconfigure(line_buffering=False)

def isApiHookTarget(address, origin=None, observeMfc=False):
    address = int(address)
    if address & ~0xFFF in maps.apiExcludedPages:
        return False
    entry = st.liveExportDict.get(address)
    if not isinstance(entry, dict) or entry.get("nativeRuntimeCode"):
        return False
    dllName = entry.get("dllName")
    apiName = entry.get("apiName")
    if not isinstance(dllName, str) or not dllName or not isinstance(apiName, str) or not apiName:
        return False
    owner = maps.hookOwner(address)
    if owner is None:
        return False
    mapping = maps.getByName(owner)
    if mapping is not None and (mapping.get('kind') == 'mapped' or not mapping['base'] <= address < mapping['end']):
        return False
    main = peDict.get("main")
    if main is not None:
        base = int(getattr(main, "emBase", 0) or 0)
        size = int(getattr(main, "sizeOfImage", 0) or 0)
        if base <= address < base + size:
            return False
    if isinstance(owner, str) and owner.lower().startswith("__forwarded"):
        helper = maps.getByName(owner)
        if helper is not None and helper["base"] <= address < helper["end"]:
            return True
        helper = peDict.get(owner)
        if helper is not None:
            base = int(getattr(helper, "emBase", 0) or 0)
            size = int(getattr(helper, "sizeOfImage", 0) or 0)
            if base <= address < base + size:
                return True
    name = dllName.lower()
    ownerInfo = peDict.get(owner)
    if getattr(ownerInfo, "mfcApplicationRuntime", False) and name != ownerInfo.modName.lower():
        return False
    info = peDict.get(name) or peDict.get(dllName) or peDict.get(name.upper())
    if info is not None:
        if (getattr(info, "mfcApplicationRuntime", False) or getattr(info, "mfcReviewedExportsOnly", False)) and "rva" in entry:
            if address != entry.get("apiMappingBase", info.emBase) + entry["rva"]:
                return False
            imported = entry
            if entry.get('sharedOrdinal') and origin is not None and origin != address:
                from .peInfo import sharedOrdinalImport
                imported = sharedOrdinalImport(em.process.uc, em, origin, address, entry)
            decision = MfcOrdinalNames.dispatchEntry(imported, address, info, imported is not entry)
            if registeredApiHooks(decision, 32, em.process.uc):
                return True
            guestName = entry.get('mfcGuestName')
            if not guestName and imported is not entry and decision.get('mfcExportName') and getattr(info, 'mfcReviewedGuestFunctions', {}).get(decision.get('ordinal')) == decision['apiName']:
                section = info.pe.get_section_by_rva(entry['rva'])
                if section is not None and section.Characteristics & 0x20000000:
                    guestName = decision['apiName']
            guestOrdinal = decision.get('ordinal')
            if not guestName and entry['rva'] in getattr(info, 'mfcEmptyStringConstructors', ()):
                ctor = MfcModuleState.emptyStringConstructor(em.process.uc, info, entry, imported, address)
                if ctor:
                    guestName, guestOrdinal = ctor
            if guestName:
                if observeMfc:
                    MfcModuleState.reportEntry(em, info, address, guestName, guestOrdinal)
                return False
            if getattr(info, "mfcApplicationRuntime", False) and origin is not None and info.emBase <= origin < info.emBase + info.sizeOfImage:
                return False
        return bool(getattr(info, "systemWin", False))
    return True

def getApiHookName(funcName, arch=None):
    global apiHookAliases

    archTargets = apiHookArchAliases.get(funcName)
    if archTargets is not None:
        if arch == 32:
            return archTargets[0]
        if arch == 64:
            return archTargets[1]
        raise ValueError('unsupported emulated architecture: ' + str(arch))

    if funcName in apiHookAliases:
        return apiHookAliases[funcName]

    if funcName.startswith("Zw"):
        ntName = "Nt" + funcName[2:]
        if hasattr(WinAPI, ntName):
            return ntName

    return funcName
def registeredApiHooks(entry, arch, uc=None):
    name = entry['apiName']
    if arch == 32 and entry.get('mfcExportName'):
        hookName = MfcModuleState.hookName(uc, entry)
        if hookName:
            return [(name, hookName, getattr(WinAPI, hookName))]
    if name.startswith('Nt'):
        candidates = (name, 'Zw' + name[2:])
    elif name.startswith('Zw'):
        candidates = (name, 'Nt' + name[2:])
    else:
        candidates = (name,)
    hooks = []
    previous = None
    for candidate in candidates:
        if entry.get('crtStreamOperation'):
            hookName = 'legacyStreamMember'
        elif candidate in entry.get('cppOperations', ()):
            hookName = 'cppRuntimeMember'
        else:
            hookName = getApiHookName(candidate, arch)
        if candidate == 'DllCanUnloadNow' and entry['dllName'].lower() == 'msctfp.dll':
            hookName = 'msctfpDllCanUnloadNow'
        if hookName != previous:
            previous = hookName
            hook = getattr(WinAPI, hookName, None)
            if hook is not None:
                hooks.append((candidate, hookName, hook))
    return hooks


def resolveExportBehavior(uc, entry, address):
    catalog = ExportBehaviors.candidates(entry['dllName'], em.arch)
    record = catalog.get(entry['apiName']) if catalog else None
    if record is None:
        return entry, address, (), None
    modules = em.process.peDict if em.process is not None else peDict
    info = modules.get(entry['dllName'].lower())
    source = entry, address, (), None
    visited = set()
    while record is not None:
        if address in visited:
            return source
        visited.add(address)
        detail = ExportBehaviors.verified(uc, em, info, entry, address, record)
        if detail is None:
            return entry, address, (), None
        if record['type'] != 'direct jump':
            return entry, address, (), (record, *detail)
        rva, names = detail
        target = info.emBase + rva
        live = st.liveExportDict.get(target)
        if (not live or not isApiHookTarget(target) or live['dllName'].lower() != entry['dllName'].lower()
                or live.get('rva') != rva or live.get('forwarder')):
            return entry, address, (), None
        choices = []
        for name in names:
            candidate = dict(live, apiName=name)
            hooks = registeredApiHooks(candidate, em.arch)
            choices.append((candidate, hooks))
        candidate, hooks = choices[0]
        if len(choices) > 1:
            functions = tuple(hook for _, _, hook in hooks)
            if not functions or any(tuple(hook for _, _, hook in other) != functions for _, other in choices[1:]):
                return entry, address, (), None
        entry, address = candidate, target
        if hooks:
            return entry, address, hooks, None
        record = catalog.get(entry['apiName'])
    return entry, address, (), None


@peDiagnostics.measured("Windows API handling")
def catch_windows_api(uc, addr, ret, size, funcAddress,valInstruction=None, bPushReturn=True, origin=None):
    global outFile
    # print ("catch_windows_api", hex(ret), size)
    global stopProcess
    global cleanBytes
    global extraAddrDoCleanup
    apiTraceCall = None
    ambiguousExit = False
    deferredApiTrace = False
    timingApiModeled = False
    em.timingPollTick = None

    #sys.stdout.reconfigure(line_buffering=False) # Disable flushing on newline. Instead flush everything at once at the end
    # print ("catch_windows_api")

    # print ("catch_windows_api funcAddress", funcAddress, "Ret", hex(ret), "size", size)



    funcAddress = int(funcAddress, 16) if isinstance(funcAddress, str) and funcAddress.startswith("0x") else int(funcAddress)
    apiEntry = st.liveExportDict.get(funcAddress)
    if not isApiHookTarget(funcAddress, addr if origin is None else origin):
        print(f"[UNRESOLVED API] skipping 0x{funcAddress:X}")
        ret += size
        if bPushReturn and valInstruction and "call" in valInstruction:
            push(uc, em.arch, ret)
        regWriteEax(uc, em, 0)
        cleanBytes = 0
        extraAddrDoCleanup = False
        regWriteIP(uc, em, EXTRA_ADDR)
        return ret


    isCall = bool(valInstruction and "call" in valInstruction)
    isJmp  = bool(valInstruction and "jmp" in valInstruction)

    ret += size
    # if "call" in valInstruction:
    if bPushReturn and isCall:
        push(uc, em.arch, ret)
    ipReg, spReg = ((UC_X86_REG_RIP, UC_X86_REG_RSP) if em.arch == 64
                    else (UC_X86_REG_EIP, UC_X86_REG_ESP))
    regRead = uc.reg_read
    if (getattr(regRead, '__func__', None) is UcIntel.reg_read
            and callable(getattr(uc, '_do_reg_read_batch', None))):
        reader = getattr(uc, 'beastApiEntryRegisters', None)
        if reader is None or reader.regIds != (ipReg, spReg):
            reader = RegisterReadBuffer((ipReg, spReg), em.arch)
            uc.beastApiEntryRegisters = reader
        try:
            eip, esp = reader.read(uc)
        except UcError:
            eip, esp = regRead(ipReg), regRead(spReg)
    else:
        eip, esp = regRead(ipReg), regRead(spReg)
  

    try:

        funcAddress = int(funcAddress, 16) if isinstance(funcAddress, str) and funcAddress.startswith("0x") else int(funcAddress)
        # print ("we are trying funcAddress", hex(funcAddress))

        # entry = st.liveExportDict.get(funcAddress)
        entry = apiEntry
        if entry and entry.get('sharedOrdinal') and em.process is not None:
            from .peInfo import sharedOrdinalImport
            entry = sharedOrdinalImport(uc, em, addr, funcAddress, entry)
        if entry and entry['apiName'].startswith('ord_'):
            exports = em.process.reverseExportsByName if em.process is not None else st.reverseExportsByName
            modules = em.process.peDict if em.process is not None else peDict
            if em.arch == 32 and entry['dllName'].lower() in MfcOrdinalNames.modules:
                fromImport = bool(apiEntry.get('sharedOrdinal') and entry is not apiEntry)
                owner = modules.get(entry['dllName'].lower())
                entry = MfcOrdinalNames.dispatchEntry(entry, funcAddress, owner, fromImport)
            else:
                entry = ReturnOnlyExports.namedEntry(entry, funcAddress, exports, modules)
        allowBehavior = True
        if entry and entry.get('behaviorAliases') and em.process is not None:
            selected = ExportBehaviors.importedEntry(uc, em, addr, funcAddress, entry)
            if selected is None:
                allowBehavior = False
            else:
                entry = selected
        if entry and entry['apiName'] in ('FatalExit', 'ExitProcess') and entry['dllName'].lower() in ('kernel32.dll', 'kernelbase.dll') and em.process is not None:
            from .peInfo import importedProcessExit
            resolved = importedProcessExit(uc, em, addr, funcAddress, entry['dllName'])
            if resolved is not None:
                entry = resolved
            else:
                exports = em.process.reverseExportsByName.get(entry['dllName'].lower(), {})
                ambiguousExit = all(exports.get(name, {}).get('va') == funcAddress for name in ('ExitProcess', 'FatalExit'))
        elif entry and entry['apiName'] in ('RestoreClusterDatabase', 'SetClusterServiceAccountPassword') and em.arch == 64 and entry['dllName'].lower() == 'clusapi.dll' and em.process is not None:
            from beast.beast.peInfo import clusterCompatibilityExport
            entry = clusterCompatibilityExport(uc, em, addr, funcAddress, entry)
        elif entry and entry['apiName'] in ('ReadClassStg', 'ReadStorageProperties', 'GetThemeColor', 'GetThemeInt', 'GetSoftwareUpdateInfo', 'SetSoftwareUpdateAdvertisementState') and em.process is not None:
            from beast.beast.peInfo import sharedNamedImport
            if entry['dllName'].lower() == 'ole32.dll':
                entry = sharedNamedImport(uc, em, addr, funcAddress, entry, ('ReadClassStg', 'ReadStorageProperties'))
            elif entry['dllName'].lower() == 'uxtheme.dll':
                entry = sharedNamedImport(uc, em, addr, funcAddress, entry, ('GetThemeColor', 'GetThemeInt'))
            elif entry['dllName'].lower() == 'urlmon.dll':
                entry = sharedNamedImport(uc, em, addr, funcAddress, entry, ('GetSoftwareUpdateInfo', 'SetSoftwareUpdateAdvertisementState'))
        if entry and entry['apiName'] in ('DestroyCursor', 'DestroyIcon') and entry['dllName'].lower() == 'user32.dll' and em.process is not None:
            from .peInfo import sharedNamedImport
            entry = sharedNamedImport(uc, em, addr if origin is None else origin, funcAddress, entry, ('DestroyCursor', 'DestroyIcon'))
        if entry and entry['apiName'] in NoisyApis.byteOrder and entry['dllName'].lower() in ('ws2_32.dll', 'wsock32.dll'):
            from .peInfo import sharedNamedImport
            names = ('htons', 'ntohs') if entry['apiName'].endswith('s') else ('htonl', 'ntohl')
            entry = sharedNamedImport(uc, em, addr, funcAddress, entry, names)
        if entry and em.process is not None:
            aliases = MfcModuleState.importAliases.get(entry['apiName'])
            if aliases and (entry['dllName'].lower() in ('kernel32.dll', 'kernelbase.dll', 'user32.dll')
                            or entry['dllName'].lower().startswith(('msvcr', 'ucrtbase'))):
                from .peInfo import sharedNamedImport
                entry = sharedNamedImport(uc, em, addr if origin is None else origin, funcAddress, entry, aliases)
        if entry and len(entry.get('cppAliases', ())) > 1:
            from .peInfo import sharedNamedImport
            actual = sharedNamedImport(uc, em, addr, funcAddress, entry, entry['cppAliases'])
            entry = dict(entry, apiName=actual['apiName'])
        if entry and entry.get('crtStreamAliases'):
            from beast.beast.peInfo import sharedNamedImport
            actual = sharedNamedImport(uc, em, addr, funcAddress, entry, entry['crtStreamAliases'])
            if actual['apiName'] != entry['apiName']:
                from .DLLs.emu_helpers.crtCore import CrtStreamTable
                entry = dict(entry, apiName=actual['apiName'], crtStreamOperation=CrtStreamTable.legacyStreamBindings(em.arch)[actual['apiName']])
        hooks = registeredApiHooks(entry, em.arch, uc) if entry else ()
        behavior = None
        exportTraceMode = False
        if entry and allowBehavior and not hooks and entry['apiName'] != '_except_handler3':
            sourceAddress = funcAddress
            entry, funcAddress, hooks, behavior = resolveExportBehavior(uc, entry, funcAddress)
            if behavior is not None or sourceAddress != funcAddress:
                exportTraceMode = 'console'
        em.activeApiExport = entry

        # print ("we are trying entry", entry)
        if entry is None:
            print(f"unknown export VA 0x{funcAddress:016X}")
            funcName = None
            dllName = None
        else:
            funcName = entry["apiName"]
            dllName = entry["dllName"]
            if funcName == '_except_handler3' and dllName.lower().startswith(('msvcr', 'ucrtbase')) and exp.dispatchActiveEH3(uc, em, esp):
                cleanBytes, extraAddrDoCleanup = 0, False
                return ret

            
            # print("WinAPI:", whi,hex(addr), gre,funcName, yel,dllName,res)
            # try:
            #     outFile.write("\n\t^*^*^*^*  CALL TO:\t" +funcName +"\t"+dllName)
            # except:
            #     print ("outfile.write failed for ", funcName)
            traceName = funcName
            if (not hooks and behavior is None and entry.get('sharedOrdinal') and not entry.get('mfcExportName')
                    and dllName.lower() in MfcOrdinalNames.modules and em.process is not None
                    and ReturnOnlyExports.cleanup(em, em.process.peDict, entry, funcAddress) is not None):
                traceName = f"{dllName}+{entry['rva']:#x} (shared export)"
                exportTraceMode = True
            if funcName not in _NOISY_SYNC_APIS:
                counts = getattr(em, 'apiCallCounts', None)
                previous = counts.get(dllName.lower() + '!' + funcName) if counts else None
                if previous is not None:
                    limit = previous['detailLimit']
                    deferredApiTrace = limit is not None and previous['total'] >= limit
            if funcName not in _NOISY_SYNC_APIS and not deferredApiTrace:
                apiTraceCall = beginApiTrace(em, addr, 'ExitProcess / FatalExit' if ambiguousExit else traceName, dllName, outFile, (whi, gre, yel, cya, res), emuSimVals.currentThread, entryOnly=exportTraceMode)
            else:
                trace = getattr(em, 'apiTrace', None)
                if trace is not None and trace.history:
                    trace.finish()


        dll = dllName[0:-4]
        # Log usage of DLL
        dllL=dll.lower()
        foundAlready=False
        for each in logged_dlls:
            if dll == each or dllL == each.lower():
                foundAlready=True
                break
        if not foundAlready:
            logged_dlls.append(dll)


    except Exception as e:
        print("Unable to export:", hex(funcAddress), repr(e))
        print(traceback.format_exc())
        # stopProcess = True
        # uc.emu_stop()
        # return ret
    reportThread = emuSimVals.currentThread
    order = CallJournal.nextOrder()
    for candidate, hookName, hook in hooks:
        try:
            if candidate == funcName == hookName and hookName in NoisyApis.compactable and NoisyApis.compact(em, hookName, dllName):
                result = hook(uc, eip, esp, st.liveExportDict, addr, em, compactReport=True)
            else:
                result = hook(uc, eip, esp, st.liveExportDict, addr, em)
            if result is None:
                continue
            funcInfo, cleanBytes = result
            if cleanBytes is not None:
                cleanBytes = adjustStackCleanBytes(hookName, cleanBytes, dllName)
            if candidate in apiHookArchAliases:
                funcInfo = (candidate,) + funcInfo[1:]
            logName = hookName if candidate == funcName and candidate.startswith('Zw') and hookName.startswith('Nt') else candidate
            if ambiguousExit:
                logName = 'ExitProcess / FatalExit'
                funcInfo = (logName,) + funcInfo[1:]
            retained = logCall(logName, funcInfo, em, dllName, reportThread, order=order, liveExport=bool(exportTraceMode))
        except BdbQuit:
            raise
        except Exception:
            print(traceback.format_exc(), end='')
            continue
        timingApiModeled = True
        break
    else:
        funcInfo, cleanBytes = hook_default(uc, eip, esp, funcAddress, funcName, addr,
                                            customHookFound=bool(hooks), recordCall=False, behavior=behavior)
        retained = funcInfo is not None and logCall(funcInfo[0] if isinstance(funcInfo, ReturnOnlyCall) else funcName, funcInfo, em, dllName, reportThread, order=order, liveExport=bool(exportTraceMode))
        if funcInfo is not None and em.arch == 32 and not isinstance(funcInfo, VerifiedExportCall):
            cleanBytes = adjustStackCleanBytes(funcName, cleanBytes, dllName)
    if funcName == 'Sleep' and funcInfo is not None and funcInfo[2] in ('PENDING', 'None') and not getattr(funcInfo, 'isDefaultResult', False):
        if not (getattr(em, 'apiTraceSettings', None) or {}).get('limit100Calls', True):
            apiTraceCall = beginApiTrace(em, addr, funcName, dllName, outFile, (whi, gre, yel, cya, res), reportThread, noisy=True, entryOnly=exportTraceMode)
    elif isinstance(funcInfo, SimulatedSelectWait.Call):
        funcInfo.trace = apiTraceCall
        if deferredApiTrace and retained:
            funcInfo.traceLocation = addr, funcName, dllName, outFile, reportThread
        apiTraceCall = None
    elif deferredApiTrace and retained:
        apiTraceCall = beginApiTrace(em, addr, funcName, dllName, outFile, (whi, gre, yel, cya, res), reportThread, noisy=True, entryOnly=exportTraceMode)
    elif funcName in NoisyApis.names and retained:
        visible = NoisyApis.consoleVisible(funcName, funcInfo[2])
        if visible:
            apiTraceCall = beginApiTrace(em, addr, funcName, dllName, outFile, (whi, gre, yel, cya, res), reportThread, noisy=True, entryOnly=exportTraceMode)
    if apiTraceCall is not None:
        if (funcInfo is None or isinstance(funcInfo, ReturnOnlyCall)
                or str(funcInfo[3]).strip().casefold() == 'void'
                or (funcInfo[2] == 'PENDING' and not getattr(em, 'api_control_transferred', False))):
            apiTraceCall.entryOnly = True
            endApiTrace(apiTraceCall)
            apiTraceCall = None
    if apiTraceCall is not None and getattr(funcInfo, 'consoleEntryOnly', False):
        apiTraceCall.entryOnly = 'console'
    if getattr(em, "api_control_transferred", False):
        if apiTraceCall is not None and apiTraceCall in apiTraceCall.owner.pending:
            endApiTrace(apiTraceCall)
        em.api_control_transferred = False
        return ret

    timingPoll = timingApiModeled and isCall and funcName in ('GetTickCount', 'GetTickCount64', 'NtGetTickCount', 'ZwGetTickCount') and dllName.casefold() in ('kernel32.dll', 'kernelbase.dll', 'ntdll.dll')
    if apiTraceCall is not None or timingPoll:
        retVal = uc.reg_read(UC_X86_REG_EAX if em.arch == 32 else UC_X86_REG_RAX)
        if timingPoll:
            em.timingPollTick = (addr, funcAddress, funcName, retVal, em.programCounter)
        endApiTrace(apiTraceCall, retVal)
    fRaw.add(funcAddress, funcName)
    if exitAPI(funcName) and (funcName != 'TerminateProcess' or getattr(em, 'process', None) is None or getattr(em.process, 'exited', False)):
        stopProcess = True
        debugAPI(f"{funcName}: stopping the emulated process")

    if cleanBytes is None:
        cleanBytes = 0
    extraAddrDoCleanup = (cleanBytes > 0)

    #sys.stdout.reconfigure(line_buffering=True) # NOTE: reconfiguring forces a buffer flush

    # uc.reg_write(UC_X86_REG_EIP, EXTRA_ADDR)
    regWriteIP(uc,em, EXTRA_ADDR)
    return ret


bAddRead=set()
bAddReadTwice=set()
bAddReadTwiceTuple=set()
bAddReadThrice=set()
bAddReadThriceTuple=set()

bAddWrite=set()

bAddReadTuple=set()
bAddWriteTuple=set()
bAddWriteTwiceTuple=set()
bAddWriteTwice=set()
bAddWriteThriceTuple=set()
bAddWriteThrice=set()

bReadListTuple=[]
bWriteListTuple=[]

def check_guard_pages(uc, address, size, user_data) -> bool:
    em = user_data
    PAGE_SIZE   = 0x1000
    guard_addr   = getattr(em, 'guard_page_addr', None)
    stack_bottom = getattr(em, 'stack_bottom', None)

    if guard_addr is not None and guard_addr <= address < guard_addr + PAGE_SIZE:
        maps.perms.setStackGuardPage(uc, guard_addr, False)

        next_guard = guard_addr - PAGE_SIZE
        if stack_bottom is not None and next_guard < stack_bottom + (getattr(em, 'stackGuaranteeBytes', 0) or 0):
            # no room left below — this is the true stack limit
            em.guard_page_addr = None
            em.stack_overflow  = True
            raise exp.WindowsException(exp.STATUS_STACK_OVERFLOW)
        maps.perms.setStackGuardPage(uc, next_guard, True)
        em.guard_page_addr = next_guard
        return True

    return True



def diagSnapshot(uc, trigger_addr, n_prev=32, n_next=32, n_stack=16):
    """
    Print disassembly: n_prev instructions before trigger_addr,
    n_next instructions starting at trigger_addr,
    plus the top n_stack dwords of the stack.

    Assumes Capstone is available via the module-level `cs` (Intel x86 mode).
    For 64-bit, swap to UC_X86_REG_RSP/RIP and Capstone CS_MODE_64.
    """
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EIP

    md = Cs(CS_ARCH_X86, CS_MODE_32)

    # --- Disasm BEFORE the trigger ---
    # x86 has variable-length instructions, so we can't seek backward
    # exactly. Trick: start ~5*n_prev bytes earlier, disasm forward, keep
    # the last n_prev that end at or before trigger_addr.
    backscan_bytes = max(64, n_prev * 8)
    start = max(0, trigger_addr - backscan_bytes)
    try:
        buf = bytes(uc.mem_read(start, backscan_bytes))
    except Exception as e:
        print(f"[diag] could not read pre-bytes @ 0x{start:x}: {e}")
        buf = b''
    insns_before = [i for i in md.disasm(buf, start) if i.address < trigger_addr]
    insns_before = insns_before[-n_prev:]

    # --- Disasm AT and AFTER the trigger ---
    forward_bytes = max(64, n_next * 8)
    try:
        buf2 = bytes(uc.mem_read(trigger_addr, forward_bytes))
    except Exception as e:
        print(f"[diag] could not read post-bytes @ 0x{trigger_addr:x}: {e}")
        buf2 = b''
    insns_after = list(md.disasm(buf2, trigger_addr))[:n_next]

    # --- Stack snapshot ---
    esp = uc.reg_read(UC_X86_REG_ESP)
    eip = uc.reg_read(UC_X86_REG_EIP)
    stack_dwords = []
    for i in range(n_stack):
        try:
            data = bytes(uc.mem_read(esp + i*4, 4))
            stack_dwords.append((esp + i*4, int.from_bytes(data, 'little')))
        except Exception as e:
            stack_dwords.append((esp + i*4, None))

    # --- Print ---
    print(f"\n{'='*72}")
    print(f"[diag snapshot]  trigger=0x{trigger_addr:x}  EIP=0x{eip:x}  ESP=0x{esp:x}")
    print(f"{'='*72}")

    print(f"--- {len(insns_before)} instruction(s) before 0x{trigger_addr:x} ---")
    for i in insns_before:
        print(f"  0x{i.address:08x}: {i.mnemonic:<6} {i.op_str}")

    print(f"--- {len(insns_after)} instruction(s) from 0x{trigger_addr:x} ---")
    for i in insns_after:
        marker = " <-- HERE" if i.address == trigger_addr else ""
        print(f"  0x{i.address:08x}: {i.mnemonic:<6} {i.op_str}{marker}")

    print(f"--- stack (top {n_stack} dwords at ESP=0x{esp:x}) ---")
    for addr, val in stack_dwords:
        if val is None:
            print(f"  0x{addr:08x}: <unreadable>")
        else:
            print(f"  0x{addr:08x}: 0x{val:08x}")
    print(f"{'='*72}\n")


def hook_mem_access(uc, access, address, size, value, user_data):

    # accessKey = (address, size)
    # firstAccess = accessKey not in (bAddWriteTuple if access == UC_MEM_WRITE else bAddReadTuple)

    if access == UC_MEM_WRITE:
        if em.enableProcessProvenance:
            processProvenance.observeGuestWrite(uc, address, size)

        if 0x1000 <= address < 0x2000:
            print(f"[IDT-WATCH] write into IDT region at 0x{address:x}, size={size}, from RIP=0x{uc.reg_read(UC_X86_REG_RIP):x}")
    #     if 1==2:

    #         if address in bAddWriteTwice:
    #             bAddWriteThrice.add(address)
    #             bAddWriteThriceTuple.add(accessKey)
    #             bAddWriteTwiceTuple.add(accessKey)
    #         elif address in bAddWrite:
    #             bAddWriteTwice.add(address)
    #             bAddWriteTwiceTuple.add(accessKey)
    #         else:
    #             bAddWrite.add(address)
    #         if firstAccess:
    #             bAddWriteTuple.add(accessKey)

    #     if firstAccess and (address < MOD_LOW or address > MOD_HIGH  and (address < STACK_ADDR-0x5000  or address > STACK_ADDR +0x5000 ) and address != ENTRY_ADDR and address != EXTRA_ADDR):
    #         bWriteListTuple.append((hex(address),size))

    # else:

    #     if 1==2:

    #         if address in bAddReadTwice:
    #             bAddReadThrice.add(address)
    #             bAddReadThriceTuple.add(accessKey)
    #             bAddReadTwiceTuple.add(accessKey)
    #         elif address in bAddRead:
    #             bAddReadTwice.add(address)
    #             bAddReadTwiceTuple.add(accessKey)
    #         else:
    #             bAddRead.add(address)
    #         if firstAccess:
    #             bAddReadTuple.add(accessKey)
        
    #         if firstAccess and (address < MOD_LOW or address > MOD_HIGH  and (address < STACK_ADDR-0x5000  or address > STACK_ADDR +0x5000 ) and address != ENTRY_ADDR and address != EXTRA_ADDR):
    #             bReadListTuple.append((hex(address),size))
    check_guard_pages(uc, address, size, user_data)
    # if address == 0:
    #     raise exp.WindowsException(exp.STATUS_ACCESS_VIOLATION)
    if access == UC_MEM_WRITE:
        maps.recordApiWrite(uc, address, size, guest=True)

        
def dumpRsp(uc):
    rsp = uc.reg_read(UC_X86_REG_RSP)
    try:
        data = uc.mem_read(rsp, 8)   # 8 bytes for x64
        val = int.from_bytes(data, "little")
        print("\tRSP: 0x%016X -> 0x%016X" % (rsp, val))
    except Exception as e:
        print("Failed to read at 0x%016X" % rsp)

def dumpRspWindow(uc):
    rsp = uc.reg_read(UC_X86_REG_RSP)

    for i in range(-3, 4):
        addr = rsp + (i * 8)
        try:
            data = uc.mem_read(addr, 8)
            val = int.from_bytes(data, "little")

            if addr == rsp:
                print("\tRSP: 0x%016X -> 0x%016X" % (addr, val))
            else:
                print("\t	 0x%016X -> 0x%016X" % (addr, val))
        except Exception:
            if addr == rsp:
                print("\tRSP: 0x%016X -> <read failed>" % addr)
            else:
                print("\t	 0x%016X -> <read failed>" % addr)
showInstructions=False

def resetStackCleanup():
    global cleanStackFlag, cleanBytes
    cleanStackFlag = False
    cleanBytes = 0


def disasmFunc(mu, start_va, end_va, is64=True):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32
    mode = CS_MODE_64 if is64 else CS_MODE_32
    cs   = Cs(CS_ARCH_X86, mode)
    code = bytes(mu.mem_read(start_va, end_va - start_va))
    print(f"\n[DISASM] 0x{start_va:016X} — 0x{end_va:016X}")
    for insn in cs.disasm(code, start_va):
        print(f"  0x{insn.address:016X}  {insn.mnemonic:<10} {insn.op_str}")


def isPrivilegedInstruction(opcode_bytes: bytes) -> bool:
    if not opcode_bytes:
        return False
    b0 = opcode_bytes[0:1]
    # one-byte privileged opcodes
    if b0 in (b'\xF4',   # HLT
              b'\xFA',   # CLI
              b'\xFB'):  # STI
        return True
    # legacy port I/O (IOPL-restricted, commonly probed as anti-VM/anti-debug)
    if b0 in (b'\xE4', b'\xE5', b'\xE6', b'\xE7',   # IN/OUT with imm8 port
              b'\xEC', b'\xED', b'\xEE', b'\xEF'):  # IN/OUT with DX port
        return True
    # two-byte 0F-prefixed privileged opcodes
    if b0 == b'\x0F' and len(opcode_bytes) >= 2:
        b1 = opcode_bytes[1:2]

        if b1 == b'\x00':  # LLDT/LTR (privileged) vs SLDT/STR/VERR/VERW (not)
            if len(opcode_bytes) >= 3:
                modrm = opcode_bytes[2]
                reg = (modrm >> 3) & 0x7
                if reg in (2, 3):   # LLDT, LTR
                    return True
                return False		# SLDT, STR, VERR, VERW
            return False  # insufficient bytes, don't guess privileged

        if b1 == b'\x01':
            if len(opcode_bytes) >= 3:
                modrm = opcode_bytes[2]
                mod = (modrm >> 6) & 0x3
                reg = (modrm >> 3) & 0x7
                rm  = modrm & 0x7

                if mod == 0b11:
                    # register-operand forms: disambiguate by full modrm byte
                    if modrm == 0xD0:   # XGETBV
                        return False
                    if modrm == 0xD1:   # XSETBV
                        return True
                    if modrm == 0xF8:   # SWAPGS
                        return True
                    if modrm == 0xF9:   # RDTSCP
                        return False
                    # other mod==11 0F 01 forms (VMCALL, VMLAUNCH, etc.)
                    # treat conservatively as privileged
                    return True
                else:
                    # memory-operand forms: reg field selects the op
                    if reg in (0, 1, 4):   # SGDT, SIDT, SMSW
                        return False
                    if reg in (2, 3, 6):   # LGDT, LIDT, LMSW
                        return True
                    if reg == 7:			# INVLPG
                        return True
            return False  # insufficient bytes, don't guess privileged

        if b1 == b'\x06':  # CLTS
            return True
        if b1 == b'\x08':  # INVD
            return True
        if b1 == b'\x09':  # WBINVD
            return True
        if b1 in (b'\x20', b'\x22'):  # MOV to/from CR
            return True
        if b1 in (b'\x21', b'\x23'):  # MOV to/from DR
            return True
        if b1 == b'\x30':  # WRMSR
            return True
        if b1 == b'\x32':  # RDMSR
            return True
        if b1 == b'\xAA':  # RSM
            return True
    return False

REG64_NAMES = ["RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
               "R8","R9","R10","R11","R12","R13","R14","R15"]
REG32_NAMES = ["EAX","ECX","EDX","EBX","ESP","EBP","ESI","EDI",
               "R8D","R9D","R10D","R11D","R12D","R13D","R14D","R15D"]
REG16_NAMES = ["AX","CX","DX","BX","SP","BP","SI","DI",
               "R8W","R9W","R10W","R11W","R12W","R13W","R14W","R15W"]

def _regNameForSize(idx, size, has_rex):
    if size == 8:
        return REG64_NAMES[idx]
    elif size == 4:
        return REG32_NAMES[idx]
    elif size == 2:
        return REG16_NAMES[idx]
    return None  # 8-bit divisors: rare in practice, not handled below

def _ucReg(uc_arch_prefix, name):
    return globals().get(f"UC_X86_REG_{name}") or getattr(
        __import__('unicorn.x86_const', fromlist=['x86_const']), f"UC_X86_REG_{name}")

def singleDisasmForHook(code, address):
    return (address, *_single_disasm_fast(code, address, cs))

@functools.lru_cache(maxsize=512)
def _single_disasm_both(code, address, decoder):
    _, size, mnemonic, op_str = next(decoder.disasm_lite(code, address, count=1), (None, 0, "", ""))
    return (size, mnemonic, op_str)

addressAwareMnemonics = frozenset(jumpFlagByMnemonic) | {"jmp", "ljmp", "call"}
controlFlowMnemonics = addressAwareMnemonics | {"syscall"}


@functools.lru_cache(maxsize=4096)
def _single_disasm_code_only(code, decoder):
    _, size, mnemonic, op_str = next(decoder.disasm_lite(code, 0, count=1), (None, 0, "", ""))
    return (size, mnemonic, op_str)

@functools.lru_cache(maxsize=4096)
def _single_disasm_fast(code, address, decoder, withTarget=False):
    shortBranch = len(code) == 2 and (code[0] == 0xeb or 0x70 <= code[0] <= 0x7f)
    if (withTarget and shortBranch and type(decoder) is Cs and decoder.syntax == CS_OPT_SYNTAX_INTEL
            and decoder.mode in (CS_MODE_32, CS_MODE_64)):
        # A rel8 jump has the same mnemonic and signed displacement at every PC.
        # Use Capstone's cached reference decode to verify the operand format.
        reference = 0x10000
        width, name, operand = _single_disasm_both(code, reference, decoder)
        distance = 2 + int.from_bytes(code[1:], 'little', signed=True)
        target = address + distance
        limit = 1 << (32 if decoder.mode == CS_MODE_32 else 64)
        # Capstone prints destinations below ten in decimal. Defer those and
        # address-space wraparound to the normal address-aware decoder.
        if (width == 2 and name in addressAwareMnemonics and operand == hex(reference + distance)
                and 0 <= address < limit and 10 <= target < limit):
            return width, name, hex(target), True, target
    size, mnemonic, op_str = _single_disasm_code_only(code, decoder)
    if getControlFlowMnemonic(mnemonic):
        size, mnemonic, op_str = _single_disasm_both(code, address, decoder)
    needsHandling = mnemonic in controlFlowMnemonics or mnemonic.startswith('ret') or mnemonic == 'pcmpistri' or 'call' in mnemonic or 'jmp' in mnemonic or mnemonic in loopJumpMnemonics
    if withTarget:
        # -1 is the ordinary no-target result. None calls the live resolver.
        target = -1
        if needsHandling:
            target = None
            if mnemonic in addressAwareMnemonics and re.fullmatch(r'0x[0-9a-fA-F]+', op_str):
                target = int(op_str, 16)
        return size, mnemonic, op_str, needsHandling, target
    return (size, mnemonic, op_str, needsHandling)

def single_disasm(code, address) -> tuple[int, int, str, str]:
    """Cached call returnning (address, size, mnemonic, op_str)."""
    return (address, *_single_disasm_fast(code, address, cs)[:3])


@functools.cache
def getControlFlowMnemonic(mnemonic):
    mnemonic = mnemonic.lower()
    return mnemonic if mnemonic in controlFlowMnemonics else None

def checkDivideByZero(uc, em, raw, address, size):
    idx = 0
    is64 = (em.arch == 64)
    rex = 0
    op_size_override = False
 
    # skip legacy prefixes (segment overrides, operand/address size, lock/rep)
    while idx < len(raw) and raw[idx] in (0x66, 0x67, 0xF0, 0xF2, 0xF3,
                                           0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65):
        if raw[idx] == 0x66:
            op_size_override = True
        idx += 1
 
    if is64 and idx < len(raw) and 0x40 <= raw[idx] <= 0x4F:
        rex = raw[idx]
        idx += 1
 
    if idx >= len(raw) or raw[idx] not in (0xF6, 0xF7):
        return False
    opcode = raw[idx]; idx += 1
 
    if idx >= len(raw):
        return False
    modrm = raw[idx]; idx += 1
    mod = (modrm >> 6) & 3
    reg = (modrm >> 3) & 7
    rm  = modrm & 7
 
    if reg not in (6, 7):   # not DIV/IDIV
        return False
    mnemonic = "idiv" if reg == 7 else "div"
 
    rex_w = bool(rex & 0x8); rex_r = bool(rex & 0x4)
    rex_x = bool(rex & 0x2); rex_b = bool(rex & 0x1)
 
    if opcode == 0xF6:
        op_bytes = 1
    else:
        op_bytes = 8 if rex_w else (2 if op_size_override else 4)
 
    # Register-field name table: 8 entries on x86 (no REX to extend past
    # 0-7), REG64_NAMES on x64 (already handles R8-R15 via the extended
    # index passed in below).
    reg_names = REG64_NAMES if is64 else REG32_NAMES
 
    divisor = None
 
    if mod == 3:
        # register operand
        rm_ext = rm | (8 if rex_b else 0)
        if op_bytes == 1:
            print(f"[DIV0-CHECK] 8-bit register divisor at 0x{address:016X} "
                  f"— skipping proactive check (falls back to hardware path)")
            return False
        name = _regNameForSize(rm_ext, op_bytes, bool(rex))
        try:
            reg_const = getattr(__import__('unicorn.x86_const', fromlist=['x86_const']),
                                 f"UC_X86_REG_{name}")
            divisor = uc.reg_read(reg_const)
        except Exception:
            return False
    else:
        # memory operand — decode SIB/disp for effective address
        base_val = 0
        index_val = 0
        disp = 0
        rip_relative = False
 
        if rm == 4:  # SIB present
            if idx >= len(raw):
                return False
            sib = raw[idx]; idx += 1
            scale = 1 << ((sib >> 6) & 3)
            index = ((sib >> 3) & 7) | (8 if rex_x else 0)
            base  = (sib & 7) | (8 if rex_b else 0)
            if index != 4:  # index=4 (RSP-slot) means "no index"
                index_val = uc.reg_read(getattr(
                    __import__('unicorn.x86_const', fromlist=['x86_const']),
                    f"UC_X86_REG_{reg_names[index]}")) * scale
            if mod == 0 and (base & 7) == 5:
                pass  # no base, disp32 follows
            else:
                base_val = uc.reg_read(getattr(
                    __import__('unicorn.x86_const', fromlist=['x86_const']),
                    f"UC_X86_REG_{reg_names[base]}"))
        else:
            rm_ext = rm | (8 if rex_b else 0)
            # mod==0,rm==5 means RIP-relative *only* on x64. On x86 the
            # identical encoding means "no base register, disp32 follows
            # as an absolute address" -- there's no instruction pointer
            # involved at all, so this must be architecture-gated.
            if is64 and mod == 0 and rm == 5:
                rip_relative = True
            else:
                base_val = uc.reg_read(getattr(
                    __import__('unicorn.x86_const', fromlist=['x86_const']),
                    f"UC_X86_REG_{reg_names[rm_ext]}"))
 
        if mod == 1:
            if idx >= len(raw): return False
            disp = C.c_int8(raw[idx]).value; idx += 1
        elif mod == 2 or (mod == 0 and (rm == 5 or (rm == 4 and (raw[idx-1] & 7) == 5))):
            if idx + 4 > len(raw): return False
            disp = struct.unpack_from('<i', raw, idx)[0]; idx += 4
 
        if rip_relative:
            effective = address + size + disp
        else:
            # On x86 with mod==0,rm==5, base_val is correctly 0 here
            # (never assigned in that branch), so this reduces to the
            # disp32 absolute address, matching real x86 semantics.
            effective = (base_val + index_val + disp) & 0xFFFFFFFFFFFFFFFF
 
        try:
            mem_val = bytes(uc.mem_read(effective, op_bytes))
            divisor = int.from_bytes(mem_val, 'little')
        except Exception:
            return False
 
    if divisor is None or divisor != 0:
        return False
 
    print(f"[DIV0] {mnemonic} at 0x{address:016X} — divisor is zero, "
          f"synthesizing #DE (op_bytes={op_bytes})")
    next_rip = address + size
    uc.reg_write(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP, next_rip)
    from beast.beast.exceptions import dispatchVEH, STATUS_INTEGER_DIVIDE_BY_ZERO
    dispatchVEH(uc, em, except_code=STATUS_INTEGER_DIVIDE_BY_ZERO,
                except_address=address)
    return True

def readStackPointerForRet(uc, em):
    if em.arch == 64:
        sp = uc.reg_read(UC_X86_REG_RSP)
        raw = uc.mem_read(sp, 8)
        return int.from_bytes(raw, "little", signed=False), sp, 8

    sp = uc.reg_read(UC_X86_REG_ESP)
    raw = uc.mem_read(sp, 4)
    return int.from_bytes(raw, "little", signed=False), sp, 4


def retImmediateBytes(op_str):
    try:
        txt = str(op_str or "").strip()
        if not txt:
            return 0
        return int(txt, 0)
    except Exception:
        return 0


def emulateRetToAddress(uc, em, target, op_str, stackPointer=None):
    target = int(target)
    imm = retImmediateBytes(op_str)

    if em.arch == 64:
        rsp = uc.reg_read(UC_X86_REG_RSP) if stackPointer is None else stackPointer
        uc.reg_write(UC_X86_REG_RSP, rsp + 8 + imm)
        regWriteIP(uc, em, target)
        return

    esp = uc.reg_read(UC_X86_REG_ESP) if stackPointer is None else stackPointer
    uc.reg_write(UC_X86_REG_ESP, esp + 4 + imm)
    regWriteIP(uc, em, target)

def dumpExportDirQuick(uc, base):
    try:
        e = int.from_bytes(bytes(uc.mem_read(base + 0x3c, 4)), "little")
        magic = int.from_bytes(bytes(uc.mem_read(base + e + 0x18, 2)), "little")
        dirOff = 0x88 if magic == 0x20b else 0x78
        expRva = int.from_bytes(bytes(uc.mem_read(base + e + dirOff, 4)), "little")
        expSize = int.from_bytes(bytes(uc.mem_read(base + e + dirOff + 4, 4)), "little")
        expVa = base + expRva
        numNames = int.from_bytes(bytes(uc.mem_read(expVa + 0x18, 4)), "little")
        addrFuncs = int.from_bytes(bytes(uc.mem_read(expVa + 0x1c, 4)), "little")
        addrNames = int.from_bytes(bytes(uc.mem_read(expVa + 0x20, 4)), "little")
        addrOrds = int.from_bytes(bytes(uc.mem_read(expVa + 0x24, 4)), "little")
        print("[EXPORT DIR]", "base:", hex(base), "e:", hex(e), "magic:", hex(magic), "expRva:", hex(expRva), "expSize:", hex(expSize), "numNames:", hex(numNames), "addrFuncs:", hex(addrFuncs), "addrNames:", hex(addrNames), "addrOrds:", hex(addrOrds))
        if addrNames:
            nameTable = base + addrNames
            print("[EXPORT DIR]", "nameTable:", hex(nameTable), "owner:", maps.containsAddr(nameTable))
            print("[EXPORT DIR]", "first names rvas:", [hex(int.from_bytes(bytes(uc.mem_read(nameTable + (i * 4), 4)), "little")) for i in range(min(numNames, 8))])
    except Exception as e:
        print("[EXPORT DIR] failed", hex(base), e)


@functools.lru_cache(maxsize=256)
def decodePcmpistriMemory(arch, code):
    from capstone.x86_const import X86_OP_MEM

    decoder = Cs(CS_ARCH_X86, CS_MODE_64 if arch == 64 else CS_MODE_32)
    decoder.detail = True
    instruction = next(decoder.disasm(code, 0, count=1), None)
    if instruction is None or instruction.mnemonic != 'pcmpistri':
        return None
    if len(instruction.operands) != 3 or instruction.operands[1].type != X86_OP_MEM:
        return None
    memory = instruction.operands[1].mem
    if memory.segment:
        return None
    baseName = instruction.reg_name(memory.base) if memory.base else ''
    indexName = instruction.reg_name(memory.index) if memory.index else ''
    return baseName, indexName, memory.scale, memory.disp, instruction.addr_size

def readPcmpistriMemory(uc, em, address, size):
    trace = not getattr(em, 'pcmpistriMemoryTraceDone', False)
    if trace:
        em.pcmpistriMemoryTraceDone = True
        import capstone
        from capstone.x86_const import X86_OP_MEM
        # print(f'[PCMP memory] file={__file__} arch={em.arch} capstone={capstone.__version__} CS_OP_MEM={CS_OP_MEM} X86_OP_MEM={X86_OP_MEM} UC_PROT_READ={UC_PROT_READ}')
    code = bytes(uc.mem_read(address, size))
    decoded = decodePcmpistriMemory(em.arch, code)
    # if trace:
        # print(f'[PCMP memory] instruction=0x{address:X} bytes={code.hex()} decoded={decoded!r}')
    if decoded is None:
        if trace:
            decoder = Cs(CS_ARCH_X86, CS_MODE_64 if em.arch == 64 else CS_MODE_32)
            decoder.detail = True
            instruction = next(decoder.disasm(code, address, count=1), None)
            if instruction is None:
                # print('[PCMP memory] rejected: decoder returned no instruction')
                pass
            else:
                operands = instruction.operands
                # print(f'[PCMP memory] rejected: mnemonic={instruction.mnemonic!r} operands={instruction.op_str!r} types={[operand.type for operand in operands]} addressSize={instruction.addr_size}')
                # if len(operands) > 1 and operands[1].type == X86_OP_MEM:
                #     print(f'[PCMP memory] segment={operands[1].mem.segment} base={operands[1].mem.base} index={operands[1].mem.index}')
        return None
    baseName, indexName, scale, displacement, addressSize = decoded
    memoryAddress = displacement
    if baseName in ('rip', 'eip'):
        memoryAddress += address + size
    elif baseName:
        memoryAddress += uc.reg_read(globals()['UC_X86_REG_' + baseName.upper()])
    if indexName and indexName not in ('riz', 'eiz'):
        memoryAddress += uc.reg_read(globals()['UC_X86_REG_' + indexName.upper()]) * scale
    memoryAddress &= (1 << (addressSize * 8)) - 1
    memoryEnd = memoryAddress + 16
    if memoryEnd > 1 << em.arch:
        # if trace:
            # print(f'[PCMP memory] rejected: address wrap start=0x{memoryAddress:X} end=0x{memoryEnd:X}')
        return None
    current = memoryAddress
    for regionStart, regionEnd, permissions in sorted(uc.mem_regions()):
        if regionEnd < current:
            continue
        if regionStart > current or not permissions & UC_PROT_READ:
            # if trace:
                # print(f'[PCMP memory] rejected: start=0x{memoryAddress:X} current=0x{current:X} region=0x{regionStart:X}-0x{regionEnd:X} permissions=0x{permissions:X} readMask=0x{UC_PROT_READ:X}')
            return None
        current = min(memoryEnd, regionEnd + 1)
        if current == memoryEnd:
            break
    if current != memoryEnd:
        # if trace:
            # print(f'[PCMP memory] rejected: mapping ended at 0x{current:X}, required 0x{memoryEnd:X}')
        return None
    hook_mem_access(uc, UC_MEM_READ, memoryAddress, 16, 0, em)
    if memoryAddress >> 12 != (memoryEnd - 1) >> 12:
        check_guard_pages(uc, (memoryEnd - 1) & ~0xFFF, 1, em)
    try:
        data = bytes(uc.mem_read(memoryAddress, 16))
    except UcError as error:
        # if trace:
            # print(f'[PCMP memory] rejected: read at 0x{memoryAddress:X} failed: {error}')
        return None
    # if trace:
        # print(f'[PCMP memory] accepted: address=0x{memoryAddress:X} data={data.hex()}')
    return int.from_bytes(data, 'little')


def emulatePcmpistri(uc, em, address, size, mnemonic, opStr):
    if mnemonic != 'pcmpistri':
        return False
    operands = opStr.replace(' ', '').split(',')
    if len(operands) != 3:
        return False
    registerLimit = 16 if em.arch == 64 else 8
    if not operands[0].startswith('xmm') or not operands[0][3:].isdigit():
        return False
    if not 0 <= int(operands[0][3:]) < registerLimit:
        return False
    immediate = int(operands[2], 0)
    if immediate & 0x0C != 0x0C:
        return False
    if operands[1].startswith('xmm') and operands[1][3:].isdigit():
        if not 0 <= int(operands[1][3:]) < registerLimit:
            return False
        secondValue = uc.reg_read(globals()['UC_X86_REG_' + operands[1].upper()])
    elif '[' in operands[1]:
        secondValue = readPcmpistriMemory(uc, em, address, size)
        if secondValue is None:
            return False
    else:
        return False
    firstValue = uc.reg_read(globals()['UC_X86_REG_' + operands[0].upper()])
    elementBits = 16 if immediate & 1 else 8
    elementCount = 128 // elementBits
    elementMask = (1 << elementBits) - 1
    first = [(firstValue >> (index * elementBits)) & elementMask for index in range(elementCount)]
    second = [(secondValue >> (index * elementBits)) & elementMask for index in range(elementCount)]
    firstLength = first.index(0) if 0 in first else elementCount
    secondLength = second.index(0) if 0 in second else elementCount
    result = 0
    for start in range(elementCount):
        matched = True
        for index in range(min(firstLength, elementCount - start)):
            if start + index >= secondLength or first[index] != second[start + index]:
                matched = False
                break
        if matched:
            result |= 1 << start
    polarity = immediate & 0x30
    if polarity == 0x10:
        result ^= (1 << elementCount) - 1
    elif polarity == 0x30:
        result ^= (1 << secondLength) - 1
    index = elementCount
    if result:
        index = result.bit_length() - 1 if immediate & 0x40 else (result & -result).bit_length() - 1
    flags = uc.reg_read(UC_X86_REG_EFLAGS) & ~0x8D5
    if result:
        flags |= 1
    if secondLength < elementCount:
        flags |= 0x40
    if firstLength < elementCount:
        flags |= 0x80
    if result & 1:
        flags |= 0x800
    uc.reg_write(UC_X86_REG_RCX if em.arch == 64 else UC_X86_REG_ECX, index)
    uc.reg_write(UC_X86_REG_EFLAGS, flags)
    uc.reg_write(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP, address + size)
    return True

class HookReturnDispatch(dict):
    def __init__(self, em):
        super().__init__()
        self.add(em.timer.TIMER_RETURN_ADDR, 'timer')
        self.add(em.timer.TIMER_RETURN_ADDR_64, 'timer')
        self.add(em.events.DIALOG_RETURN_ADDR, 'dialog')
        self.add(em.events.DIALOG_RETURN_ADDR_64, 'dialog')
        if em.arch == 32:
            self.add(exp.SEH_RETURN_ADDR, 'continueSEH')
            self.add(exp.UNWIND_RETURN_ADDR, 'continueUnwind')
            self.add(exp.VEH_RETURN_ADDR, 'continueVEH')
            self.add(exp.VCH_RETURN_ADDR, 'continueVCH')
            self.add(exp.SEHOP_SENTINEL_DEFAULT, 'continueVCH')
        else:
            self.add(exp.SEH_RETURN_ADDR_64, 'seh64')
            self.add(exp.VEH_RETURN_ADDR_64, 'continueVEH')
            self.add(exp.VCH_RETURN_ADDR_64, 'continueVCH')
            self.add(exp.C_SCOPE_RETURN_ADDR_64, 'resumeCScope64')
            self.add(exp.UNWIND_RETURN_ADDR_64, 'unwind64')
        self.add(exp.CppExceptionDispatch.returnAddress(em.arch), 'cppExceptionReturn')
        tables = getattr(em, 'codeReturnDispatch', None)
        if tables is None:
            tables = em.codeReturnDispatch = {}
        tables[em.arch] = self

    def add(self, address, handler):
        self.setdefault(address, []).append(handler)

    def dispatch(self, uc, em, handlers):
        for handler in handlers:
            if handler == 'resumeCScope64':
                if not exp.exceptionStack or not getattr(exp.exceptionStack[-1], 'cScopeCalls', None):
                    continue
            if handler == 'cppExceptionReturn':
                active = getattr(exp.exceptionStack[-1], 'cpp', None) if exp.exceptionStack else None
                if active is None or active.callback is None:
                    continue
            resetStackCleanup()
            if handler == 'cppExceptionReturn':
                exp.CppExceptionDispatch.resume(uc, em)
            elif handler == 'timer':
                em.msgTrace = False
                em.continueTimerCallback(uc)
            elif handler == 'dialog':
                em.continueDialog(uc)
            elif handler == 'seh64':
                info = exp.exceptionStack[-1] if exp.exceptionStack else None
                if info and getattr(info, 'in_unhandled_filter', False):
                    exp.continueUnhandledFilter64(uc, em)
                else:
                    exp.continueSEH64(uc, em)
            elif handler == 'unwind64':
                info = exp.exceptionStack[-1] if exp.exceptionStack else None
                if info and getattr(info, 'pending_dynamic_lookup', False):
                    exp.continueDynamicLookup(uc, em)
                else:
                    exp.continueSEH64(uc, em)
            else:
                getattr(exp, handler)(uc, em)
            return True
        return False


class ExecutionProgress:
    def __init__(self, em, clock):
        self.clock = clock
        self.lastTime = clock()
        self.nextTime = self.lastTime + 180
        self.lastCount = em.timer.clockState.executedInstructions

    @classmethod
    def atBoundary(cls, uc, em, address):
        progress = getattr(uc, 'beastProgress', None)
        if progress is None:
            from time import perf_counter
            progress = uc.beastProgress = cls(em, perf_counter)
        progress.checkpoint(em, address, progress.clock())

    def checkpoint(self, em, address, now):
        if now < self.nextTime:
            return
        count = em.timer.clockState.executedInstructions
        rate = (count - self.lastCount) / (now - self.lastTime)
        self.lastTime = now
        self.lastCount = count
        self.nextTime = now + 180
        reg = 'EIP' if em.arch == 32 else 'RIP'
        message = f"[Progress] {reg}=0x{address:0{em.arch // 4}X}  instructions={count:,}  recent={rate:,.0f} instr/s"
        if Configuration().emulation_verbose_mode:
            message += self.loopStatus(em, address)
        print(message, flush=True)

    @staticmethod
    def loopStatus(em, address):
        # Only called when the existing three-minute progress line is due.
        # Nothing is retained across updates, thread switches or replays.
        if not em.loopStates:
            return ''
        uc = getattr(getattr(em, 'process', None), 'uc', None)
        if uc is not None and not getattr(em, 'restartCCInProgress', False):
            row = peDiagnostics.LoopEvidence.capture(uc, em, address)
            if row and 'counter' in row:
                prefix = 'caller ' if row['location'] == 'callee' else ''
                text = f"  {prefix}counter={row['counter']:,}/{row['boundExclusive']:,}"
                outer = row.get('enclosingLoop')
                if outer:
                    text += f"  outer={outer['counter']:,}/{outer['boundExclusive']:,}"
                return text
        loops = (state for state in em.loopStates.values() if state['start'] <= address <= state['end'])
        active = max(loops, key=lambda state: state['total'], default=None)
        if active is not None:
            return f"  active loop=0x{active['start']:X}..0x{active['end']:X} ({active['total']:,} iterations)"
        return ''


def recordPeStop(uc, em, reason, scope='Emulation', count=None, limit=None):
    native = getattr(uc, 'beastCodeContext', None)
    wide = em.arch == 64 or (native is not None and native.active)
    register = 'RIP' if wide else 'EIP'
    pc = uc.reg_read(UC_X86_REG_RIP if wide else UC_X86_REG_EIP)
    address = f"0x{pc:0{16 if wide else 8}X}"
    metadata = getattr(em, 'peRunMetadata', None)
    if metadata is not None and scope in ('Emulation', 'Coverage replay'):
        stop = metadata if scope == 'Emulation' else metadata.setdefault('coverageReplayStop', {})
        stop.update({'stopReason': reason, 'final' + register: address})
        if scope == 'Emulation':
            process = getattr(em, 'process', None)
            fault = getattr(process, 'unhandledFault', None)
            if fault is not None:
                stop['unhandledException'] = peDiagnostics.GuestFault.report(process, em.arch, fault)
            if getattr(process, 'unsupportedRuntime', None):
                stop['unsupportedRuntime'] = dict(process.unsupportedRuntime)
            if getattr(process, 'wow64Execution', None):
                stop['wow64Execution'] = dict(process.wow64Execution)
                if getattr(process, 'heavensGateRecorder', None) is not None:
                    process.heavensGateRecorder.report(stop)
            from .processExecution import describePrimaryStop
            describePrimaryStop(em, stop)
        if count is not None:
            stop['stopInstructionCount'] = count
        if limit is not None:
            stop['instructionLimit'] = limit
    return register, address


def reportInstructionLimit(uc, em, count, limit, scope, thread=None):
    reg, address = recordPeStop(uc, em, 'instruction limit', scope, count, limit)
    if thread is not None or scope == 'Emulation':
        evidence = peDiagnostics.LoopEvidence.capture(uc, em, int(address, 16))
        if thread is not None:
            thread.limitLoopEvidence = evidence
        elif evidence and getattr(em, 'peRunMetadata', None) is not None:
            em.peRunMetadata['loopEvidence'] = evidence
    message = f"[STOP] {scope} instruction limit reached  {reg}={address}"
    print(message, flush=True)


class Wow64Code:
    """Per-thread native code region inside a 32-bit WoW64 PE."""
    transfers = frozenset(('retf', 'retfq', 'ljmp', 'lcall', 'iret', 'iretd', 'iretq'))
    decoder = None

    def __init__(self, thread):
        self.thread = thread
        self.pending = True
        self.active = False
        self.nativeView = getattr(thread.process, 'wow64Environment', None)
        self.callSite = None

    @classmethod
    def arm(cls, uc, em):
        # The CPU performs the transfer. Determine its outcome from CS, not
        # the requested selector or the contents of the guest stack.
        from .processExecution import ensureInitialThread
        thread = ensureInitialThread(uc, em)
        thread.wow64Code = uc.beastCodeContext = cls(thread)

    def current(self, uc, em):
        if not self.pending:
            return self.active
        self.pending = False
        self.SegCs = uc.reg_read(UC_X86_REG_CS)
        bits = peDiagnostics.GuestFault.instructionBits(uc, em.arch, self, {})
        if bits != 64:
            if self.active:
                self.summary['returns'] += 1
                if self.recorder is not None and self.recorder.visits is not None:
                    self.recorder.returned(self.thread.threadId, self.gateEnd, uc.reg_read(UC_X86_REG_EIP))
            self.active = False
            self.thread.wow64Code = uc.beastCodeContext = None
            return False
        if not self.active:
            self.active = True
            process = self.thread.process
            if not hasattr(process, 'wow64Execution'):
                process.wow64Execution = dict(entries=0, returns=0, instructions64=0)
                view = getattr(process, 'wow64Environment', None)
                if view is not None and view.error:
                    process.wow64Execution['nativeLoaderError'] = view.error
                settings = getattr(em, 'apiTraceSettings', None) or {}
                addresses = settings.get('recordGateAddresses', False)
                calls = settings.get('recordGateCalls', False)
                if addresses or calls:
                    from .helper.finalResults import HeavensGateRecorder
                    process.heavensGateRecorder = HeavensGateRecorder(addresses, calls)
            self.recorder = getattr(process, 'heavensGateRecorder', None)
            if self.recorder is not None and self.recorder.visits is not None:
                self.gateEnd = None
                self.recorder.active[self.thread.threadId] = uc.reg_read(UC_X86_REG_RIP)
            self.summary = process.wow64Execution
            self.summary['entries'] += 1
        return True

    def unsupported(self, uc, em, address, operation):
        if not em.restartCCInProgress:
            reason = f'Unsupported WoW64 operation in 64-bit code at {address:#x} ({operation})'
            self.thread.error = self.summary['stopReason'] = reason
            self.thread.state = 'stopped'
        uc.emu_stop()

    @staticmethod
    def visit(em, address, size):
        global traversedAddsTotalSize, stopProcessCC
        # Count actual visits. The existing x86 snapshot format cannot
        # restore a 64-bit register set for alternate native branches.
        if address not in traversedAdds:
            if em.restartCCInProgress:
                em.restartSeen.add(address)
            traversedAdds.add(address)
            if size < 15:
                traversedAddsDict[address] = size
                traversedAddsTotalSize += size
        elif em.restartCCInProgress and em.StopExecutingAfterTraversed:
            stopProcessCC = True
        if address in coverageLiveAdds:
            Coverage.deleteAtAddress(address)

    class NativeArguments:
        # Supply native argument width to an existing simulation without
        # changing the 32-bit process, its loader or its live architecture.
        arch = 64

        def __init__(self, em):
            self.source = em

        def __getattr__(self, name):
            return getattr(self.source, name)

    def nativeLoaderCall(self, uc, em, address, binding):
        from .DLLs.emu_helpers.handles import HandleOperationError
        view = self.nativeView
        name, original = binding
        if bytes(uc.mem_read(address, len(original))) != original:
            return False
        # Only modeled exports of the mapped DLL can arrive here. All memory,
        # handles, sections and target processes belong to the simulation.
        stack = uc.reg_read(UC_X86_REG_RSP)
        try:
            view.checkBuffer(stack, 8)
            target = int.from_bytes(uc.mem_read(stack, 8), 'little')
        except (HandleOperationError, UcError):
            self.unsupported(uc, em, address, 'unreadable native return address')
            return True
        caller = self.callSite if self.callSite is not None else address
        if name == 'LdrGetProcedureAddress':
            args = [uc.reg_read(r) for r in (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)]
            status, values = view.procedure(*args)
            result = {0: 'STATUS_SUCCESS', 0xc0000005: 'STATUS_ACCESS_VIOLATION',
                      0xc000000d: 'STATUS_INVALID_PARAMETER', 0xc000007a: 'STATUS_PROCEDURE_NOT_FOUND',
                      0xc000007b: 'STATUS_INVALID_IMAGE_FORMAT', 0xc0000135: 'STATUS_DLL_NOT_FOUND'}.get(status, hex(status))
            event = (name, hex(caller), result, 'NTSTATUS', values,
                     ['PVOID','PANSI_STRING','ULONG','PVOID *'],
                     ['DllHandle','ProcedureName','ProcedureNumber','ProcedureAddress'], False)
        elif name[2:] in ('MapViewOfSection', 'UnmapViewOfSection'):
            api = CustomWinSysCalls()
            mapping = name[2:] == 'MapViewOfSection'
            handler = api.NtMapViewOfSection if mapping else api.NtUnmapViewOfSection
            try:
                if mapping:
                    view.checkBuffer(stack + 40, 48)
                event = api.winApiToSyscall(uc, address, stack, caller, self.NativeArguments(em), handler)
            except (HandleOperationError, UcError, TypeError):
                self.unsupported(uc, em, address, name + ' argument or simulation error')
                return True
            status = uc.reg_read(UC_X86_REG_RAX) & 0xffffffff
            name = event[0]
        else:
            return False
        tid = self.thread.threadId
        if self.recorder is not None and self.recorder.calls is not None:
            event = self.recorder.called('WinAPI', name, event)
        if logCall(name, event, em, 'ntdll.dll', tid, order=CallJournal.nextOrder()):
            trace = beginApiTrace(em, caller, name, 'ntdll.dll', outFile, (whi, gre, yel, cya, res), tid)
            endApiTrace(trace, status)
        uc.reg_write(UC_X86_REG_RAX, status & 0xffffffff)
        uc.reg_write(UC_X86_REG_RSP, stack + 8)
        uc.reg_write(UC_X86_REG_RIP, target)
        self.callSite = None
        return True

    def observe(self, uc, em, address, size, line):
        if not self.current(uc, em):
            return False
        if not 1 <= size <= 15:
            raise UcError(UC_ERR_INSN_INVALID)
        if address > 0xffffffff and self.nativeView is not None:
            binding = self.nativeView.nativeTargets.get(address)
            if binding and self.nativeLoaderCall(uc, em, address, binding):
                return True
        if Wow64Code.decoder is None:
            Wow64Code.decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        code = bytes(mem_read_fast(uc, address, size))
        width, name, operands, _ = _single_disasm_fast(code, address, self.decoder)
        if width != size:
            self.unsupported(uc, em, address, 'instruction decode')
            return True
        if em.verbose:
            outFile.write(line + '[x64] ' + name + ' ' + operands + '\n')
        if em.timeless_debugging_stack:
            stackFile.write('  [x64] ' + name + ' ' + operands)
        if em.enableProcessProvenance:
            processProvenance.observeInstruction(uc, address, size)
        if em.codeCoverage:
            self.visit(em, address, size)
        if (name in ('syscall', 'sysenter', 'sysret', 'sysretq', 'sysexit')
                or (name == 'int' and operands.lower() in ('0x2e', '46'))):
            if (self.recorder is not None and self.recorder.calls is not None
                    and name in ('syscall', 'sysenter', 'int') and not em.restartCCInProgress):
                self.recorder.attempts.append(dict(threadId=self.thread.threadId, address=hex(address),
                                                   syscallId=hex(uc.reg_read(UC_X86_REG_EAX))))
            self.unsupported(uc, em, address, name)
        elif address in runtimeThunkNames or ((address & ~0xffff) in maps.hookPages and address in st.liveExportDict):
            self.unsupported(uc, em, address, '32-bit API dispatch')
        else:
            if name == 'call':
                self.callSite = address
            self.summary['instructions64'] += 1
            if name in self.transfers:
                self.pending = True
                if self.recorder is not None and self.recorder.visits is not None:
                    self.gateEnd = address
        return True


def hook_code(uc, address, size, user_data):
    global cleanBytes, verbose
    global outFile
    global stackFile
    global programCounter
    global cleanStackFlag
    global stopProcess
    global stopProcessCC
    global traversedAdds
    global traversedAddsDict
    global traversedAddsTotalSize
    global lastAddress
    global restartAddress
    global restartCount
    global coverageAdds
    global deletedCoverageAdds
    global coverage_objects
    global em
    global bad_instruct_count
    global coverage_num
    global finalAddress
    global showInstructions
    global n2
    global ourAutomaticEnd
    global usesCrtFromDll

    
    if cleanStackFlag:
       cleanStack(uc, em, cleanBytes, False)
       cleanStackFlag = False

    if processExecutionBoundary(uc, em, address):
       return
    usesCrtFromDll = False
    # print ("hook_code stopProcessCC", stopProcessCC, hex(address))

    # if address < 0x1000:
    #     raise exp.WindowsException(exp.STATUS_ACCESS_VIOLATION, address=address)
    #     return

    if address==ourAutomaticEnd:
         stopProcess=True
         print ("special end", hex(address))

    # if em.handling_exception == True:
    #    ctx = snapshotContext(uc, em.arch)
        # breakpoint()

    debug=True
    debug=False
    exceptions = exp.exceptionStack
    # if exceptions:
    #    info = exceptions[-1]
    #    if info.in_filter:
    #        print(f"[FILTER] EIP=0x{address:x}  bytes={bytes(uc.mem_read(address, 8)).hex()}")
    if exp.cached_security_cookie is None and exp.eh4cookieaddr is not None:
        #print("cached cookie: ", exp.cached_security_cookie)
        #print("addr:", exp.eh4cookieaddr)
        if exp.eh4cookieaddr != 0:
            try:
                if em.arch == 32:
                    data = mem_read_fast(uc, exp.eh4cookieaddr, 4)
                    exp.cached_security_cookie = struct.unpack("<I", data)[0]
            except Exception as e:
                print("[SEH] Failed to read security cookie:", e)

    try:
        returnDispatch = em.codeReturnDispatch[em.arch]
    except (AttributeError, KeyError):
        returnDispatch = HookReturnDispatch(em)
    returnHandlers = returnDispatch.get(address)
    if returnHandlers is not None and returnDispatch.dispatch(uc, em, returnHandlers):
        return

    if getattr(em, "msgTrace", False):
        try:
            opcode_bytes = bytes(mem_read_fast(uc, address, min(size, 3)))
        except Exception:
            opcode_bytes = b''
        print(hex(address),": ",opcode_bytes)
    
    previousCodeAddress = lastAddress
    lastAddress=address
    showInstructions=False   #have both of these commentted off if you are using advancedShowInstructions
    # showInstructions=True
    advancedShowInstructions=False
    # advancedShowInstructions=True

    if advancedShowInstructions:     #You only want to see disassembly for certain section
        disassemblyStart=0x401a5e
        disassemblyEnd=0x402754
        if address==disassemblyStart:
            showInstructions=True 
        if address==disassemblyEnd:
            showInstructions=False
            # exit()   #if you want an immediate stop   - comment on or off
    
    finalAddress=address


    addressF = address
    # print ("addressF", hex(addressF),addressF)

    if stopProcess == True or stopProcessCC == True:
        if stopProcessCC and not stopProcess:
            showStop = showForcedStop = em.verboseCoverageLogging
        else:
            showStop = em.debug
            showForcedStop = em.showCCDebugInfo
        if showStop:
            rip = uc.reg_read(UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP)
            print(f"[STOP] stopProcess triggered at RIP=0x{rip:016X}")
        uc.emu_stop()
        if showStop:
            print (red,"uc.emu_stop() 1",res, hex(address), blu, "stopProcess", res, stopProcess, cya,"stopProcessCC",res, stopProcessCC) 
        if showForcedStop:
            print (red+"\t[!] Forced stop"+res)
        return

    # em.maxCounter=400000
    if em.programCounter >= em.maxCounter and em.maxCounter > 0:
        scope = 'Coverage replay' if em.restartCCInProgress else 'Emulation'
        reportInstructionLimit(uc, em, em.programCounter, em.maxCounter, scope)
        if not em.restartCCInProgress:
            uc.beastPrimaryLimitReached = True
        uc.emu_stop()
        return

    programCounter += 1
    em.programCounter += 1

    instructLine = ""
    if em.verbose:
        instructLine += giveRegs(uc, em.arch)
        instructLine += str(programCounter) + ": 0x%x" % address + "\t"
        # timelessStack+=giveStackClass(uc, em.arch,programCounter)
    if em.timeless_debugging_stack:
        timelessStack = giveStack(uc, em.arch)
        timelessStack += str(programCounter) + ": 0x%x" % address + "\t"
        stackFile.write(timelessStack )


    nativeCode = getattr(uc, 'beastCodeContext', None)
    if nativeCode is not None and nativeCode.observe(uc, em, address, size, instructLine):
        bad_instruct_count = 0
        return

    if address != EXTRA_ADDR and address in runtimeThunkNames:
        thunkName = runtimeThunkNames[address]
        if em.verbose:
            instructLine += "runtime-thunk " + str(thunkName) + "\n"
            outFile.write(instructLine)

        if em.timeless_debugging_stack:
            stackFile.write("  runtime-thunk " + str(thunkName))

        ret = catchThunk(uc, address, address, 0, address, thunkName, em, None)

        return

    if address != EXTRA_ADDR and (address & ~0xFFFF) in maps.hookPages:
        if address in st.liveExportDict and isApiHookTarget(address, previousCodeAddress, observeMfc=True):
            entry = st.liveExportDict.get(address)
            apiName = entry["apiName"] if entry else "unknown"
            dllName = entry["dllName"] if entry else "unknown"

            if em.verbose:
                instructLine += "api-entry " + str(apiName) + " " + str(dllName) + "\n"
                outFile.write(instructLine)

            if em.timeless_debugging_stack:
                stackFile.write("  api-entry " + str(apiName) + " " + str(dllName))

            ret = catch_windows_api(uc, address, address, 0, address, "api-entry", False, origin=previousCodeAddress)
            return

    if not 1 <= size <= 15:
        raise UcError(UC_ERR_INSN_INVALID)
    shells = b''
    try:
        shells = mem_read_fast(uc, address, size)
    except Exception as e:
        # print ("Error: ", e)
        # print(traceback.format_exc())
        raise exp.WindowsException(exp.STATUS_ILLEGAL_INSTRUCTION)
        instructLine += " size: 0x%x" % size + '\t'  # size is overflow - why so big?
        outFile.write("abrupt end:  " + instructLine)
        print("abrupt end: error reading line of shellcode")
        try:
            surrounding = bytes(mem_read_fast(uc, address - 8, 24))
            print(f"  bytes around 0x{address:x}: {surrounding.hex()}")
        except Exception as e2:
            print(f"  cannot read surrounding memory: {e2}")
        stopProcess = True
        # return # terminate func early   --don't comment - we want to see the earlyrror
        
    if em.enableCheckDivideByZero and checkDivideByZero(uc, em, shells, address, size):
        return

    if em.enableProcessProvenance:
        processProvenance.observeInstruction(uc, address, size)
    ret = address
    base = 0
    # Print out the instruction
    t = 0
    bad_instruct = False


    #myhere
    if em.runSigsBefore:
        # m = bsp.getLibraryMatchByRvaStart(peDict["main"], address2)
        m = bsp.getLibraryMatchByEmuVaStart(peDict.get("main"), address)
        if m != None:
            name= bsp.matchDisplayName(m)
            print(blu,"library code", whi,hex(address), mag,name[:20],res)
            # exit()
            try:
                outFile.write("\n\t^*^*^*^*  library code:\t" +name)
            except Exception as e:
                print ("outfile.write failed for ", name)
                print (e, traceback.format_exc())
    
    # shell_hex = shells.hex()

    # if shell_hex.startswith('0f33'):    # RDPMC - 2 bytes
    if shells.startswith(b"\x0f\x33"):  # more efficient!!        
        tsc = writeGuestTSC(uc, em)
        regWriteIP(uc, em, address + 2)
        if timingApiConsoleEnabled(em):
            print(f"\t[RDPMC] TSC={tsc}")

    # disabled for performance
    if 1==2: # temp comment out:
        mainStart = int(peDict[n2].emBase) + int(peDict[n2].VirtualAdd)
        mainEnd = mainStart + int(codeLen)

        # Only record bytes into fRaw when we are actually inside the main code blob
        if mainStart <= address < mainEnd:
            fRaw.addBytes(shells, address - mainStart, size)

        # Always snapshot from the fixed main code start, not from the current instruction
        try:
            finalOut = mem_read_fast(uc, mainStart, codeLen)
            fRaw.giveEnd(finalOut)
        except Exception:
            pass

    if shells == b'\x00\x00':
        bad_instruct_count += 1
        if bad_instruct_count > 5:
            bad_instruct = True
    else:
        bad_instruct_count = 0

    valInstruction=""

    i_size, mnemonic, op_str, needsHandling, jumpAddr = _single_disasm_fast(shells, address, cs, True)
    loopInstructionBytes = None if em.debug else shells
    if i_size > 0:
        if em.debug or em.verbose or em.timeless_debugging_stack or showInstructions:
            valInstruction = mnemonic + " " + op_str
        if em.debug:
            em = debugger(uc, em)
        if em.verbose:
            instructLine += valInstruction + "\n"
            outFile.write(instructLine)
        if em.timeless_debugging_stack:
            stackFile.write("  "+valInstruction)
            # giveStackClass(uc, em.arch,programCounter,val)
    else:
        # Jump to code coverage branch if shellcode is already done
        # if em.beginCoverage == True and em.codeCoverage == True:
        #     coverage_branch(uc, address, mnemonic, bad_instruct)
        print(f"[hook_code] WARNING: failed to disassemble at 0x{address:x} "
                f"size={size} shells={shells.hex()}")
        try:
            surrounding = bytes(mem_read_fast(uc, address - 8, 24))
            print(f"  bytes around 0x{address:x}: {surrounding.hex()}")
        except Exception:
            pass
        raise exp.WindowsException(exp.STATUS_ILLEGAL_INSTRUCTION)

    if mnemonic in Wow64Code.transfers and getattr(uc, 'beastWow64', False):
        if em.codeCoverage:
            Wow64Code.visit(em, address, size)
        Wow64Code.arm(uc, em)
        return

    if needsHandling and (em.breakOutOfLoops or em.loopBreakHotkey) and mnemonic.startswith("ret"):
        for key, state in list(em.loopStates.items()):
            if state["start"] <= address <= state["end"]:
                del em.loopStates[key]

    if jumpAddr is None:
        jumpAddr = controlFlow(uc, em, mnemonic, op_str, address, i_size, shells)

    # If jmp instruction, increment jmp counter to track for infinite loop and track in code coverage
    jmpFlag = ""
    if jumpAddr != -1:
        jmpFlag = getJmpFlag(mnemonic)

    loopBroken = False
   
    if needsHandling and (jmpFlag != "" or mnemonic in loopJumpMnemonics):
        if em.breakOutOfLoops or em.loopBreakHotkey:
            loopBroken = breakLoop2(uc, em, jmpFlag, mnemonic, address, i_size, jumpAddr, loopInstructionBytes)
    
    ### Code Coverage stuff

        ###Code Coverage stuff
        em.includeJmpInCC=False  #todo delete this

        if em.codeCoverage == True and address not in traversedAdds:
            if loopBroken:
                if address + size not in coverageAdds and address + size not in traversedAdds:
                    cvg2 = Coverage(uc, address + size)
                    cvg2.createdFrom = address
                    cvg2.createdWhy = "forced-loop-fallthrough"
                    cvg2.createdMnemonic = mnemonic
                    coverage_num += 1
                    coverage_objects.append(cvg2)
            elif jmpFlag != "":
                saveConditionalCoverage(uc, address, size, jumpAddr, jmpFlag, mnemonic)
    elif needsHandling and "call" in mnemonic and em.includeCallInCC and em.codeCoverage:
        if address + size not in coverageAdds and address + size not in skipForCoverage and address + size not in traversedAdds:
            cvg2 = Coverage(uc, address + size)
            cvg2.createdFrom = address
            cvg2.createdWhy = "call-return"
            cvg2.createdMnemonic = mnemonic
            coverage_num += 1
            coverage_objects.append(cvg2)
            if em.verboseCoverageLogging:
                print(yel+"\t[*] "+cya+ "Code Coverage CALL - adding address"+res2, hex(address + size), cya+"- coverage object:"+res2, cvg2.coverage_num)

    elif needsHandling and "jmp" in mnemonic and em.codeCoverage and em.includeJmpInCC:   # we are adding CALL as well.
        if address + size not in coverageAdds and address + size not in skipForCoverage and address + size not in traversedAdds:
          
            cvg2 = Coverage(uc, address + size)
            cvg2.createdFrom = address
            cvg2.createdWhy = "elif jmp"
            cvg2.createdMnemonic = mnemonic
            coverage_num += 1
            coverage_objects.append(cvg2)
            if em.verboseCoverageLogging:
                print(yel+"\t[*] "+cya+ "Code Coverage JMP - adding address"+res2, hex(address + size), cya+"- coverage object:"+res2, cvg2.coverage_num)
    

    # Track addresses we've already visited
    if em.codeCoverage:
        if em.restartCCInProgress:
            if address in traversedAdds  and address != EXTRA_ADDR:
            # if address in traversedAdds and address not in em.restartSeen and address != EXTRA_ADDR:

                # print ("\tInstruction already traversed:", valInstruction)
                if em.verboseCoverageLogging:
                    if stopProcessCC:
                        print(red+"\t[*]"+res+" Complete code coverage: already traversed " + hex(address) + red+ " -  stopping."+res2)
                    elif em.StopExecutingAfterTraversed:
                        print(red+"\t[*]"+res+" Complete code coverage: already traversed " + hex(address) + red+ " -  stopping after next instruction."+res2)

                # if em.verbose:
                if stopProcessCC:
                    outFile.write("\n***** Complete code coverage: already traversed " + hex(address) + " -  stopping.\n")
                elif em.StopExecutingAfterTraversed:
                    outFile.write("\n***** Complete code coverage: already traversed " + hex(address) + " -  stopping after next instruction.\n")

                if em.timeless_debugging_stack:
                    if stopProcessCC:
                        stackFile.write("\n***** Complete code coverage: already traversed " + hex(address) + " - stopping.\n")
                    elif em.StopExecutingAfterTraversed:
                        stackFile.write("\n***** Complete code coverage: already traversed " + hex(address) + " - stopping after next instruction.\n")
                if em.StopExecutingAfterTraversed:
                    if em.verboseCoverageLogging:
                        tok=""
                        if restartAddress == lastAddress and (programCounter-restartCount)==0 :
                            tok="immediate stop"
                        print (cya,"em.StopExecutingAfterTraversed",res, hex(restartAddress), hex(lastAddress), red,tok, res, "(new) counter: ", hex(programCounter), "total coverage objects:", len(coverage_objects), "num instructions", programCounter-restartCount, "*")

                    stopProcessCC = True
        if address not in traversedAdds:
            # print ("before traversedAddsTotalSize\t",traversedAddsTotalSize)
            if em.restartCCInProgress:
                em.restartSeen.add(address)

            traversedAdds.add(address)
            # print ("traversedAdds",traversedAdds)
            if size < 15:
                traversedAddsTotalSize=traversedAddsTotalSize+size
                traversedAddsDict[address]=size

            # print ("\tafter traversedAddsTotalSize\t",traversedAddsTotalSize)
        # if address in coverageAdds and address not in deletedCoverageAdds:
        if address in coverageLiveAdds:
            Coverage.deleteAtAddress(address)

    # Hook usage of Windows API function  - shellcode version

    if needsHandling and mnemonic.startswith("ret"):
        retTarget = None
        try:
            retTarget, retSp, retPtrSize = readStackPointerForRet(uc, em)
            if mnemonic == 'ret' and getattr(uc, 'mfcGuestFrames', None):
                MfcModuleState.reportReturn(uc, em, address, retSp, retTarget)
            if retTarget == getattr(uc, 'beastPrimaryEntryReturn', None) and PrimaryStartupFrame.finish(uc, em, retSp):
                return

            if (int(retTarget) & ~0xFFFF) in maps.hookPages:
                if int(retTarget) in st.liveExportDict and isApiHookTarget(retTarget, address):
                    entry = st.liveExportDict.get(int(retTarget))
                    apiName = entry["apiName"] if entry else "unknown"
                    dllName = entry["dllName"] if entry else "unknown"

                    print("\tret-to-api", hex(address), "->", hex(int(retTarget)), apiName, dllName)

                    try:
                        outFile.write("\n\t^*^*^*^*  RET TO API:\t" + str(apiName) + "\t" + str(dllName) + "\t" + hex(int(retTarget)))
                    except Exception:
                        pass

                    emulateRetToAddress(uc, em, retTarget, op_str, retSp)
                    return

        except Exception as e:
            print("ret-to-api check failed", e)

    if showInstructions: # and False and True:
        if jumpAddr!=-1:
            print (yel, hex(address), red, valInstruction, res, cya, "jumpAddr:", hex(jumpAddr),res)
            # dumpRsp(uc)
            # dumpRspWindow(uc)
        else:
            print (yel, hex(address), red, valInstruction, res)
            # dumpRsp(uc)
            # dumpRspWindow(uc)

    if loopBroken:
        jumpAddr = -1

    # if 0 <= jumpAddr <= 0x1000:
    #     raise exp.WindowsException(exp.STATUS_ACCESS_VIOLATION, address=address)
  
    if jumpAddr != -1:
        if not jmpFlag and jumpAddr in runtimeThunkNames:
            if not valInstruction:
                valInstruction = mnemonic + " " + op_str
            thunkName = runtimeThunkNames[int(jumpAddr)]
            if em.comRuntime is not None and int(jumpAddr) in em.comRuntime.thunks:
                ret = catchThunk(uc, address, address, i_size, int(jumpAddr), thunkName, em, valInstruction)
            else:
                ret = catchThunk(uc, address, ret, size, int(jumpAddr), thunkName, em, valInstruction)        
        elif not jmpFlag and (int(jumpAddr) & ~0xFFFF) in maps.hookPages and jumpAddr in st.liveExportDict and isApiHookTarget(jumpAddr, address):
            ##### need a more precise look up - this could also inflate bigger values
            # print ("\t",hex(address),"jumpAddr", hex(jumpAddr))#, hex(MOD_LOW), hex(MOD_HIGH))

            if not valInstruction:
                valInstruction = mnemonic + " " + op_str
            aligned = int(jumpAddr) & ~0xFFFF   # 0x6B810000
            # pass either aligned or the exact jumpAddr as an int
            ret = catch_windows_api(uc, address, ret, size, int(jumpAddr), valInstruction)
    

        # Hook usage of Windows Syscall
        if jumpAddr == 0x5000:
            hook_sysCall(uc, address, size)

    if needsHandling and mnemonic == "ret" and retEnding(uc, mnemonic,em, retTarget=retTarget if jumpAddr == -1 else None):
        stopProcess = True
        print ("Stop: retEnding", mnemonic)
    # if bad_instruct:
    #     stopProcess = True
    #     print ("Stop: bad_instruct")

    if bad_instruct:
        stopProcess = True
        print(f'Stop: Encountered multiple repeated zero-byte instructions at {address:#x}; ')        
    # Begin code coverage if the shellcode is finished, and the option is enabled
    # if stopProcess and em.codeCoverage and not em.beginCoverage:
    #    stopProcess = False
    #    em.beginCoverage = True
    #    coverage_branch(uc, address, mnemonic, bad_instruct)

    # Prevent the emulation from stopping if code coverage still has objects left
    # if len(coverage_objects) > 0 and em.beginCoverage:
    #    stopProcess = False

    # If parameters were used in the function, we need to clean the stack
    if address == EXTRA_ADDR:
        global extraAddrDoCleanup

        if extraAddrDoCleanup:
            cleanStackFlag = True
        else:
            cleanStackFlag = False
        extraAddrDoCleanup = False

    if needsHandling and mnemonic == 'pcmpistri':
        emulatePcmpistri(uc, em, address, size, mnemonic, op_str)



CPUID_SIZE = 2 # CPUID is 2 bytes long
CPU_HYPERVISOR = (1 << 31)
def hook_cpuid(uc: UcIntel, userdata):
    leaf = uc.reg_read(UC_X86_REG_EAX)
    sub_leaf = uc.reg_read(UC_X86_REG_ECX)

    logical_processors = emuSimVals.logicalProcessorCount # max 255
    cores = 16 # how many of the logical processors are cores

    hypervisorPresent = False # true in the case of many Windows 11 operating systems
    # TODO: Make hypervisorPresent controlled by the config

    if leaf == 0x1:
        # values based off a real x64 windows 11 host
        uc.reg_write(UC_X86_REG_EAX, 0x000b0671)
        uc.reg_write(UC_X86_REG_EBX, 0x28000800 | ((logical_processors & 0xFF) << 16))
        uc.reg_write(UC_X86_REG_ECX, 0xfffaf38b & ~(0x0 if hypervisorPresent else CPU_HYPERVISOR)) # disable hypervisor bit if not windows 11
        uc.reg_write(UC_X86_REG_EDX, 0xbfcbfbff)
        return True
    elif leaf == 0xB and sub_leaf == 0x1: # standard topology leaf - old
        uc.reg_write(UC_X86_REG_EAX, 0x0000_0007)
        uc.reg_write(UC_X86_REG_EBX, logical_processors & 0xFFFF)
        uc.reg_write(UC_X86_REG_ECX, (0x2 << 8) | (sub_leaf & 0xFF))
        uc.reg_write(UC_X86_REG_EDX, 0x0000_0001)
        return True
    # TODO: Handle more topology leafs for CPU count checking
    elif leaf == 0x4000_0000: # hypervisor vendor check
        if hypervisorPresent:
            # return "Microsoft Hv"
            uc.reg_write(UC_X86_REG_EAX, 0x0)
            uc.reg_write(UC_X86_REG_EBX, 0x7263694d) # b"Micr"
            uc.reg_write(UC_X86_REG_ECX, 0x666f736f) # b"osof"
            uc.reg_write(UC_X86_REG_EDX, 0x76482074) # b"t Hv"
        else:
            uc.reg_write(UC_X86_REG_EAX, 0x0)
            uc.reg_write(UC_X86_REG_EBX, 0x0)
            uc.reg_write(UC_X86_REG_ECX, 0x0)
            uc.reg_write(UC_X86_REG_EDX, 0x0)
        return True

    return False

def hook_timing(uc: UcIntel, callback: Callable, user_data = None, begin: int = 1, end: int = 0, insn: int = 0) -> int:
    """Adds Unicorn instruction hook to timing based instructions.
    Had to make this because the person who added support for RDTSC and RDTSCP hooks forgot to update the python bindings"""
    from unicorn.unicorn_py3.unicorn import uccallback
    from unicorn.unicorn_py3.arch.intel import HOOK_INSN_CPUID_CFUNC
    _insn = ctypes.c_int(insn)

    if _insn.value not in [UC_X86_INS_RDTSC, UC_X86_INS_RDTSCP]:
        raise RuntimeError("hook_timing can only hook the RDTSC and RDTSCP instructions")

    @uccallback(uc, HOOK_INSN_CPUID_CFUNC)
    def __hook_insn_timing_cb(uc: Uc, key: int) -> int:
        return callback(uc, user_data)
    
    return getattr(uc, '_Uc__do_hook_add')(UC_HOOK_INSN, __hook_insn_timing_cb, begin, end, _insn)

def timingApiConsoleEnabled(em):
    trace = getattr(em, 'apiTrace', None)
    enabled = trace.console if trace is not None else (getattr(em, 'apiTraceSettings', None) or {}).get('console', True)
    if not enabled:
        return False
    process = getattr(em, 'process', None)
    return (getattr(getattr(process, 'execution', None), 'primary', True)
            and not getattr(getattr(process, 'outFile', None), 'discardChildLog', False))

def writeGuestTSC(uc, em):
    tsc = em.currentTimeRDTSC()
    if em.arch == 64:
        low, high = UC_X86_REG_RAX, UC_X86_REG_RDX
    else:
        low, high = UC_X86_REG_EAX, UC_X86_REG_EDX
    uc.reg_write(low, tsc & 0xFFFFFFFF)
    uc.reg_write(high, (tsc >> 32) & 0xFFFFFFFF)
    return tsc

def hook_rdtscp(uc: UcIntel, em: EMU):
    tsc = writeGuestTSC(uc, em)
    uc.reg_write(UC_X86_REG_RCX if em.arch == 64 else UC_X86_REG_ECX, 0)
    if timingApiConsoleEnabled(em):
        print(f"\t[RDTSCP] TSC={tsc} ECX=0x0")
    return True

def hook_rdtsc(uc: UcIntel, em: EMU):
    tsc = writeGuestTSC(uc, em)
    if timingApiConsoleEnabled(em):
        eax_check = uc.reg_read(UC_X86_REG_EAX)
        edx_check = uc.reg_read(UC_X86_REG_EDX)
        print(f"\t[RDTSC] TSC={tsc} wrote EAX=0x{tsc & 0xFFFFFFFF:x} EDX=0x{(tsc >> 32) & 0xFFFFFFFF:x}")
        print(f"\t[RDTSC] verify EAX=0x{eax_check:x} EDX=0x{edx_check:x}")
        print(f"\t[RDTSC] TSC={tsc}")
    return True

def recordSyscallIssue(uc, em, name, number, address, reason, status, returnType='NTSTATUS', detail=''):
    value = status if returnType == 'NTSTATUS' else 0
    regWriteEax(uc, em, value)
    issues = getattr(em, 'syscallDiagnostics', None)
    if issues is None:
        issues = em.syscallDiagnostics = {}
    key = reason + ' ' + name + ' ' + hex(number)
    issue = issues.get(key)
    if issue is None:
        statusName = getLookUpVal(value, ReverseLookUps.NTSTATUS) if returnType == 'NTSTATUS' else hex(value)
        issue = issues[key] = {'reason': reason, 'service': name, 'id': hex(number), 'firstCall': hex(address),
                               'status': statusName, 'value': hex(value), 'count': 0}
        if detail:
            issue['detail'] = detail
        if getattr(em, 'apiTraceSettings', {}).get('console', True):
            print('[Syscall] ' + key + ' at ' + hex(address) + ' returned ' + str(statusName))
    issue['count'] += 1


def hook_sysCall(uc, address, size):
    global stopProcess, extraAddrDoCleanup
    extraAddrDoCleanup = False
    number = uc.reg_read(UC_X86_REG_EAX)
    gui = bool(number & 0x1000)
    name, complete = SyscallProfile.lookup(uc, em, number)
    stackReg = UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP
    ipReg = UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP
    stack = uc.reg_read(stackReg)
    resumeAddress = address + size
    if em.arch == 32:
        stack -= 4
        uc.mem_write(stack, resumeAddress.to_bytes(4, 'little'))
        uc.reg_write(stackReg, stack)
    em.api_control_transferred = False
    if name is None:
        reason = 'invalid service ID' if complete else 'profile mapping unavailable'
        recordSyscallIssue(uc, em, 'win32k' if gui else 'ntdll', number, address, reason,
                           0xc000001c if complete else 0xc0000002)
    else:
        traceCall = beginApiTrace(em, address, name, '', outFile, (whi, gre, yel, cya, res), emuSimVals.currentThread, syscallId=number)
        handler = getattr(WinSysCall, name, None)
        returnType = syscall_signature[name][3] if name in syscall_signature else ('unknown' if gui else 'NTSTATUS')
        if handler is None:
            recordSyscallIssue(uc, em, name, number, address, 'unimplemented service', 0xc0000002, returnType)
        else:
            order = CallJournal.nextOrder()
            previous = getattr(uc, 'beastSyscallStack', None)
            previousResume = getattr(uc, 'beastSyscallResume', None)
            uc.beastSyscallStack = stack
            uc.beastSyscallResume = resumeAddress if em.arch == 64 else None
            try:
                call = handler(uc, uc.reg_read(ipReg), stack, address, em)
                if not isinstance(call, (list, tuple)) or len(call) != 8 or not isinstance(call[4], (list, tuple)):
                    raise ValueError("Invalid syscall report from " + name)
                if isinstance(call, list):
                    call.append(number)
                else:
                    call = call + (number,)
                logSysCall(name, call)
                CallJournal.record(em, order, 'Syscall', call)
            except UcError as error:
                recordSyscallIssue(uc, em, name, number, address, 'guest memory error', 0xc0000005, returnType, str(error))
            except Exception as error:
                recordSyscallIssue(uc, em, name, number, address, 'handler error', 0xc0000001, returnType,
                                   type(error).__name__ + ': ' + str(error))
            finally:
                uc.beastSyscallStack = previous
                uc.beastSyscallResume = previousResume
        if traceCall is not None:
            value = None if getattr(em, 'api_control_transferred', False) else uc.reg_read(UC_X86_REG_RAX if em.arch == 64 else UC_X86_REG_EAX)
            endApiTrace(traceCall, value)
    if getattr(em, 'api_control_transferred', False):
        em.api_control_transferred = False
        return
    if name == 'NtTerminateProcess' and (getattr(em, 'process', None) is None or em.process.exited):
        stopProcess = True
        print("Stop: NtTerminateProcess syscall")
    regWriteIP(uc, em, resumeAddress if em.arch == 64 else EXTRA_ADDR)


def read_kuser_shared_data(uc: Uc, offset: int, size: int, ud: KUSER_SHARED_DATA):
    process = getattr(uc, 'beastProcess', None)
    active = process.em if process is not None else em
    ud.update_dynamic_fields(active)
    if (offset < 0x2c and offset + size > 0x20 or offset < 0x244 and offset + size > 0x240) and ud._namedGuestZone:
        ud.set_guest_timezone(active)

    result = bytes(ud._buffer[offset:offset+size])
    return int.from_bytes(result, byteorder='little', signed=False)


def dumpEsp3(uc,debug=False):
    if debug:
        esp = uc.reg_read(UC_X86_REG_ESP)
        print(yel, f"ESP=0x{esp:08X}", res)
        for off, label in ((-4, "ESP-4"), (0, "ESP"), (4, "ESP+4")):
            addr = esp + off
            try:
                raw = uc.mem_read(addr, 4)					  # 4 bytes @ addr
                val = int.from_bytes(raw, 'little', signed=False)   # <-- keyword arg fixes your error
                print(blu, f"{label} @ 0x{addr:08X}",
                    cya, f" -> 0x{val:08X}",res)
                    # gre, f"bytes={raw.hex()}", res)
            except Exception as e:
                print(red, f"{label}: read fail @ 0x{addr:08X}: {e}", res)

# Most Windows APIs use stdcall, so we need to clean the stack.

def cleanStackOld(uc, numBytes, debug=False):
    if debug:
        print (gre,"cleanStack", red,numBytes,res)
    if numBytes > 0:
        esp = uc.reg_read(UC_X86_REG_ESP)
        dumpEsp3(uc,debug)
        uc.reg_write(UC_X86_REG_ESP, esp + numBytes)
        if debug:
            print ("\tafter....")
        dumpEsp3(uc,debug)
    # reset cleanBytes
    global cleanBytes
    cleanBytes = 0


def cleanStack(uc, em, numBytes, debug=False):
    oldDebug=debug
    # debug=True
    if debug:
        print(gre, "cleanStack", red, numBytes, res)

    if numBytes > 0:
        if em.arch == 64:
            sp = uc.reg_read(UC_X86_REG_RSP)
            dumpRspWindow(uc)
            uc.reg_write(UC_X86_REG_RSP, sp + numBytes)
            if debug:
                print("\tafter changing sp....")
            dumpRspWindow(uc)
        else:
            sp = uc.reg_read(UC_X86_REG_ESP)
            dumpEsp3(uc, debug)
            uc.reg_write(UC_X86_REG_ESP, sp + numBytes)
            if debug:
                print("\tafter changing sp....")
            dumpEsp3(uc, debug)
    debug=oldDebug
    global cleanBytes
    cleanBytes = 0
# Get the parameters off the stack



def findDict(funcAddress, funcName, dll=None, debug=False):
    global usesCrtFromDll
    if not dll:
        dll = dllNameFromVA(maps, funcAddress)
        if not dll:
            entry = st.liveExportDict.get(funcAddress) or {}
            dll = entry.get('dllName') or ''
            if dll.lower().endswith('.dll'):
                dll = dll[:-4]

    if dll:
        module = dll.casefold().removesuffix('.dll')
        if not any(name.casefold().removesuffix('.dll') == module for name in logged_dlls):
            logged_dlls.append(dll)

    if dll and dll.casefold().removesuffix('.dll') == 'win32u' and funcName in windowServiceSignatures:
        return windowServiceSignature(funcName, em.winVersion), 'dict2', dll

    for kind in ('dict6', 'dict5', 'dict2', 'dict4', 'dict3', 'dict3_w32', 'dict7', 'dict1'):
        if kind == 'dict3_w32':
            if funcName.startswith('ord_') and funcName[4:].isdecimal():
                continue
            table = dict3_w32
        else:
            table = tryDictLocate('dict' if kind == 'dict1' else kind, dll)
        signature = table.get(funcName)
        if signature is not None:
            return signature, kind, dll

    if funcName.startswith('ord_') and funcName[4:].isdecimal():
        return None, None, dll
    prototype = st.prototypeDictByAPI.get(funcName)
    if prototype is not None:
        return prototype[0], prototype[1], dll

    if funcName.startswith('__'):
        usesCrtFromDll = True
        count = crtCleanupByName.get(funcName)
        if count is not None:
            count = int(count)
            return (count, ['DWORD'] * count, ['arg' + str(i+1) for i in range(count)], 'DWORD'), 'crtCleanupByName', dll

    return None, None, dll

def dllNameFromVA(maps, va):
    entry = maps.containsAddr(va)
    if not entry:
        return None   # (dllName, base)
    return entry["name"]

def getParams(uc, esp, apiDict, dictName, withCleanup=False, verifiedCleanup=None):
    # print (red,"apiDict",yel, apiDict,res)
    global cleanBytes

    paramVals = []
    if dictName == 'dict1':
        numParams = apiDict[0]
        paramVals = makeArgVals(uc, em, esp, numParams)
        # print ("paramVals 1", paramVals)
        cleanBytes = apiDict[1] if em.arch == 32 else 0
    else:
        numParams = apiDict[0]
        wideArgs = []
        if withCleanup and em.arch == 32:
            wideTypes = {'DWORDLONG', 'DWORD64', 'QWORD', 'LONGLONG', 'ULONGLONG',
                         'LONG64', 'ULONG64', 'INT64', 'UINT64', 'LARGE_INTEGER',
                         'ULARGE_INTEGER', 'DOUBLE', '__INT64', 'UNSIGNED __INT64',
                         'LONG LONG', 'UNSIGNED LONG LONG', 'INT64_T', 'UINT64_T', 'FILETIME'}
            wideArgs = [i for i, arg in enumerate(apiDict[1]) if arg.strip().upper().removeprefix('CONST ') in wideTypes]
        hiddenThis = (verifiedCleanup is not None and em.arch == 32 and numParams > 0
                      and apiDict[2][0] == 'this' and '__hidden' in apiDict[1][0]
                      and verifiedCleanup == 4 * (numParams - 1 + len(wideArgs)))
        if hiddenThis:
            tail = makeArgValsWith64BitSupport(uc, em, esp, numParams - 1, [i - 1 for i in wideArgs])
            paramVals = [uc.reg_read(UC_X86_REG_ECX), *tail]
        else:
            paramVals = makeArgValsWith64BitSupport(uc, em, esp, numParams, wideArgs)
        cleanBytes = stackCleanup(uc, em, esp, numParams + len(wideArgs))
        # print ("paramVals 2", paramVals)

        for i in range(numParams):

            if apiDict[1][i] in {"PSTR", "LPSTR", "PCSTR", "LPCSTR"}:
                try:
                    paramVals[i] = f"{hex(paramVals[i])} -> {read_string(uc, paramVals[i], raw=True)!r}"
                except:
                    pass
            elif apiDict[1][i] in {"PWSTR", "LPWSTR", "PCWSTR", "LPCWSTR"}:
                try:
                    paramVals[i] = f"{hex(paramVals[i])} -> {read_unicode(uc, paramVals[i], raw=True)!r}"
                except:
                    pass
            # Check if parameter is pointer, then convert
            elif apiDict[1][i][0] == 'P':
                try:
                    pointer = paramVals[i]
                    pointerVal = getPointerVal(uc, pointer)
                    paramVals[i] = buildPtrString(pointer, pointerVal)
                except:
                    pass

            # Check if the type is a string
            elif "STR" in apiDict[1][i] and "STRUCT" not in apiDict[1][i].upper():
                try:
                    paramVals[i] = read_string(uc, paramVals[i])
                except:
                    pass
            else:
                paramVals[i] = hex(paramVals[i])

        # Go through all parameters, and see if they can be interpreted as a string
        for i in range(0, len(paramVals)):
            if "STR" not in apiDict[1][i]:
                try:
                    p = int(paramVals[i], 16)
                    if (0x40000000 < p and p < 0x50010000):
                        string = read_string(uc, p)
                        if len(string) < 30:
                            paramVals[i] = string
                except:
                    pass

    # print (gre,"paramVals final",res, paramVals)

    return (paramVals, cleanBytes) if withCleanup else paramVals


# If we haven't manually implemented the function, we send it to this function
# This function will simply find parameters, then log the call in our dictionary
class VerifiedExportCall(tuple):
    __slots__ = ()
    verifiedExport = True


class ReturnOnlyCall(VerifiedExportCall):
    __slots__ = ()
    returnOnly = True


def hook_default(uc, eip, esp, funcAddress, funcName, callLoc, debug=False, *, customHookFound=False, recordCall=True, behavior=None):
    try:
        entry = getattr(em, 'activeApiExport', None)
        if not entry or entry.get('apiName') != funcName:
            entry = st.liveExportDict.get(funcAddress)
        if funcName == 'ThunRTMain' and em.arch == 32 and entry and entry['dllName'].casefold() == 'msvbvm60.dll' and not customHookFound and behavior is None:
            try:
                project = getStackVal(uc, em, esp, 1)
                vb6 = bytes(uc.mem_read(project, 4)) == b'VB5!'
            except UcError:
                vb6 = False
            if vb6 and em.process is not None:
                from .processExecution import terminateCurrentProcess
                detail = {'dll': entry['dllName'], 'function': funcName, 'callSite': f'0x{callLoc:08X}', 'projectHeader': hex(project)}
                info = (funcName, hex(callLoc), 'unsupported VB6 startup', 'void', [hex(project)], ['VBHeader*'], ['project'], False)
                if recordCall:
                    logCall(funcName, info, em)
                em.api_control_transferred = True
                if getattr(em, 'coverageReplayThread', None) is not None or getattr(em, 'restartCCInProgress', False):
                    uc.emu_stop()
                else:
                    em.process.unsupportedRuntime = detail
                    terminateCurrentProcess(uc, em, 0xC0000002)
                return info, 0
        modules = em.process.peDict if em.process is not None else peDict
        if behavior is not None:
            cleanup = behavior[1]
        else:
            cleanup = ReturnOnlyExports.cleanup(em, modules, entry, funcAddress)
        signatureName = (entry or {}).get('mfcExportName', funcName)
        apiDict, dictName, dll = findDict(funcAddress, signatureName)
        if cleanup is None:
            name = funcName
            if signatureName != funcName:
                name = f"{entry['dllName']}!#{entry['ordinal']} {funcName}"
            if funcName.startswith('ord_') and funcName[4:].isdecimal():
                owner = (entry or {}).get('dllName') or dll
                if owner and '.' not in owner:
                    owner += '.dll'
                name = f"{owner.lower() if owner else 'unresolved module'}!#{funcName[4:]}"
                if callLoc:
                    name += f" (caller 0x{callLoc:0{em.arch // 4}X})"
            logDefault(name)
        module = dll.casefold().removesuffix('.dll')
        if apiDict is None and module == 'ntdll' and funcName.startswith(('Nt', 'Zw')):
            alias = ('Zw' if funcName.startswith('Nt') else 'Nt') + funcName[2:]
            apiDict, dictName, dll = findDict(funcAddress, alias, dll)
        if apiDict is None and module == 'wsock32':
            apiDict, dictName, dll = findDict(funcAddress, funcName, 'ws2_32')

        if behavior is not None and behavior[0]['type'] == 'field Struct' and (apiDict is None or dictName == 'dict1'):
            apiDict = (1, ['P' + behavior[0]['structure']], ['Table'])
            dictName = 'dict2'
        if apiDict is None:
            if cleanup is None and not customHookFound:
                print(f"{cya}{funcName} is unimplemented - no signature exists.{res}")
            paramVals, paramTypes, paramNames = [], [], []
            cleanBytes = 0
        else:
            try:
                paramVals, cleanBytes = getParams(uc, esp, apiDict, dictName, withCleanup=True, verifiedCleanup=cleanup)
            except UcError:
                if cleanup is None:
                    raise
                paramVals, cleanBytes = ['<unreadable>'] * apiDict[0], cleanup
            if dictName == 'dict1':
                paramTypes = ['DWORD'] * len(paramVals)
                paramNames = ['arg'] * len(paramVals)
            else:
                paramTypes, paramNames = apiDict[1], apiDict[2]
        if cleanup is not None:
            if behavior is None:
                owner = modules.get(entry['dllName'].lower())
                if getattr(owner, 'mfcOrdinalModule', None) and entry.get('sharedOrdinal') and not entry.get('mfcExportName'):
                    funcName = f"{owner.modName}+{entry['rva']:#x} (shared export)"
                    paramVals, paramTypes, paramNames = [], [], []
                ordinal = entry.get('ordinal')
                if entry.get('sharedOrdinal') and not entry.get('mfcExportName'):
                    ordinal = None
                info = ReturnOnlyCall((funcName, hex(callLoc), None, '', paramVals, paramTypes, paramNames, False,
                                       entry['dllName'], ordinal))
            else:
                value, label = ExportBehaviors.apply(uc, em, funcAddress, behavior[0], behavior[2], em.process.maps if em.process is not None else maps)
                info = VerifiedExportCall((funcName, hex(callLoc), value, label, paramVals, paramTypes, paramNames, False))
            if recordCall:
                logCall(funcName, info, em)
            return info, cleanup
        retVal, retValStr = findRetVal(funcName, globals().get('dictRS_' + dll, {}))
        regWriteEax(uc, em, retVal)
        if retValStr == 32:
            funcInfo = (funcName, hex(callLoc), hex(retValStr), 'INT', paramVals, paramTypes, paramNames, False)
        else:
            funcInfo = (funcName, hex(callLoc), retValStr, '', paramVals, paramTypes, paramNames, False)
        funcInfo = DefaultResultCall(funcInfo)
        if recordCall:
            logCall(funcName, funcInfo, em)
        if entry and em.arch == 32:
            owner = modules.get(entry['dllName'].lower())
            table = getattr(owner, 'mfcFallbackCleanup', None)
            if table:
                owners = owner.mfcOrdinalsByRva.get(funcAddress - owner.emBase, ())
                if entry.get('mfcExportName') and entry.get('ordinal') in owners:
                    cleanBytes = table.get(entry['ordinal'], cleanBytes)
                elif owners:
                    widths = {table.get(ordinal) for ordinal in owners}
                    if len(widths) == 1 and None not in widths:
                        cleanBytes = widths.pop()
        return funcInfo, cleanBytes
    except BdbQuit:
        raise
    except Exception:
        print(traceback.format_exc(), end='')
        return None, 0


def logSysCall(syscallName, syscallInfo):
    global paramValues
    NoisyApis.boundary(em)
    var = Variables()
    if var.logged_syscalls is not logged_syscalls:
        var.logged_syscalls.append(syscallInfo)
    logged_syscalls.append(syscallInfo)
    paramValues += syscallInfo[4]

def logDefault(funcName: str):
    global logged_defaults
    logged_defaults[funcName] += 1


def findArtifacts():
    Regex = Artifacts_regex()
    Regex.initializeRegex()
    Regex.collectParameters(art, paramValues)
    art.combineRegexEmuCMDline()
    art.exePathToCategory()
    art.regexIntoMisc()
    art.regTechniquesFind()
    art.hierarchyFind()
    art.removeDuplicates()
    art.removeStructures(Regex)




r"""
def findArtifactsOLD():
    artifacts = []
    net_artifacts = []
    file_artifacts = []
    exec_artifacts = []

    for p in paramValues:
        artifacts += re.findall(r"[a-zA-Z0-9_.-]+\.\S+", str(p))
        net_artifacts += re.findall(r"http|ftp|https:\/\/?|www\.?[a-zA-Z]+\.com|eg|net|org", str(p))
        net_artifacts += re.findall(
            r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$", str(p))
        # file_artifacts += re.findall(r"[a-zA-z]:\\[^\\]*?\.\S+|.*(\\.*)$|.exe|.dll", str(p))
        rFile = ".*(\\.*)$"
        # print(p, type(p))
        # result = re.search(rFile, str(p))
        # if result:
        #	 file_artifacts.append(str(p))
        # print(file_artifacts)

        # file_artifacts
        exec_artifacts += re.findall(r"\S+\.exe", str(p))
        artifacts += net_artifacts + file_artifacts

    # result = re.search(r, i)

    #	 if result:
    #		 web_artifacts.append(i)
    #	 if i[-4:] == ".exe":
    #		 exec_artifacts.append(i)

    #	 result = re.search(rfile,i)
    #	 if result:
    #		 file_artifacts.append(i)

    # print (net_artifacts)
    # print (net_artifacts)

    return list(dict.fromkeys(artifacts)), list(dict.fromkeys(net_artifacts)), list(
        dict.fromkeys(file_artifacts)), list(dict.fromkeys(exec_artifacts))


    return list(dict.fromkeys(artifacts)), list(dict.fromkeys(net_artifacts)), list(dict.fromkeys(file_artifacts)), list(dict.fromkeys(exec_artifacts))
"""


def getArtifacts():
    artifacts, net_artifacts, file_artifacts, exec_artifacts = findArtifacts()

@apiTraceBoundary
def test_i386(mode, code):
    global artifacts2
    global outFile
    global stackFile
    global cs
    global codeLen
    global address_range
    global finalAddress
    global em
    arch = 0

    cpu_model = UC_CPU_X86_HASWELL # to bypass cpuid brand checking anti-analysis
    # mu = Uc(UC_ARCH_X86, mode, cpu_model)
    mu = sectionMemory.SectionUc(UC_ARCH_X86, mode, cpu_model)
    startLoc = CODE_ADDR + em.entryOffset

    registerPrimaryProcess(mu, em, raw=True)
    try:
        codeLen = len(code)
        try:
            mu.mem_map(0x00000000, 0x23050000)
            mu.beastPrimaryBacking = (0, 0x23050000)
        except:
            print("memory loading error")

        mu.mem_map(STACK_ADDR - STACK_SIZE, STACK_SIZE)
        exp.initSEH(mu)			
        mods = loadDlls(mu)
        mu.mem_write(CODE_ADDR, code)
        address_range.append([CODE_ADDR, len(code)])
        mu.mem_write(EXTRA_ADDR, b'\xC3')
        em.stack_bottom = STACK_ADDR - STACK_SIZE
        em.stack_top = STACK_ADDR - 0x600
        mu.reg_write(UC_X86_REG_ESP if em.arch == 32 else UC_X86_REG_RSP, em.stack_top)
        mu.reg_write(UC_X86_REG_EBP if em.arch == 32 else UC_X86_REG_RBP, STACK_ADDR)
        push(mu, em.arch, ENTRY_ADDR)
        mu.mem_write(ENTRY_ADDR, b'\x90\x90\x90\x90')
        #print (red,"Before",res)
        if mode == UC_MODE_32:
            print(cya + "\n\t[*]" + res2 + " Emulating x86 shellcode")
            cs = Cs(CS_ARCH_X86, CS_MODE_32)
            addresses = allocateWinStructs32(mu, mods)
            mu.msr_write(0xc0000100, addresses.tib_addr)

        elif mode == UC_MODE_64:
            print(cya + "\n\t[*]" + res2 + " Emulating x86_64 shellcode")
            cs = Cs(CS_ARCH_X86, CS_MODE_64)
            addresses = allocateWinStructs64(mu, mods)
            mu.msr_write(0xc0000101, addresses.tib_addr)
        em.process.winStructs = addresses
        mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem_access)
        mu.hook_add(UC_HOOK_MEM_READ, hook_mem_access)
        mu.hook_add(UC_HOOK_CODE, hook_code)
        mu.hook_add(UC_HOOK_INTR,	  exp.hook_interrupt, user_data=em)

        # mu.hook_add(UC_ERR_FETCH_UNMAPPED, hook_mem_access2)

        if len(coverage_objects) > 0:
            startLoc = coverage_objects[0].address
            coverage_objects[0].dump_saved_info(mu)
            coverage_objects[0].inProgress = True
        else:
            startLoc = CODE_ADDR + em.entryOffset
    except Exception as e:
        print(e)
        print(traceback.format_exc())

    # ── emulation loop with SEH restart support ───────────────────────────────
    currentStart = startLoc
    while True:
        try:
            exstack = exp.exceptionStack
            if exstack and exstack[-1].prev_pc != 0:
                currentStart = exstack[-1].prev_pc
                exstack[-1].prev_pc = 0
                eip = mu.reg_read(UC_X86_REG_EIP)
                readable = bytes(mu.mem_read(eip, 8))
                if exstack[-1].redirect_eip != 0:
                    currentStart = exstack[-1].redirect_eip
                    exstack[-1].redirect_eip = 0
                print(readable)
                mu.emu_start(currentStart, CODE_ADDR + len(code))
                print(f"[SEH] resuming emulation from 0x{currentStart:x}")
                continue
            mu.emu_start(currentStart, CODE_ADDR + len(code))
            
            break
        except UcError as e:
            if isinstance(e, exp.WindowsException) or e.errno == UC_ERR_EXCEPTION:
                eip = mu.reg_read(UC_X86_REG_EIP)
                print(f"[SEH] UC_ERR_EXCEPTION at 0x{eip:x} - attempting dispatch")
                except_address = eip
                try:
                    instr = bytes(mu.mem_read(eip, 1))
                except:
                    instr = b''

                if isinstance(e, exp.WindowsException):
                    except_code = e.errno
                elif instr == b'\xcc':
                    except_code = exp.STATUS_BREAKPOINT
                elif instr == b'\xf4':
                    print(f"[SEH] HLT at 0x{eip:x} - stopping")
                    break
                else:
                    except_code = exp.STATUS_ILLEGAL_INSTRUCTION

                handled = exp.dispatchVEH(mu, em,
                                           except_code	= except_code,
                                           except_address = except_address)
                if handled:
                    currentStart = mu.reg_read(UC_X86_REG_EIP)
                    print(f"[SEH] restarting from 0x{currentStart:x}")
                    continue
                else:
                    print(f"[SEH] unhandled exception at 0x{eip:x} - stopping")
                    break
            else:
                print("Emulation error: ", e)
                print(traceback.format_exc())
                break

    findArtifacts()
    return mu
ourAutomaticEnd=0
def buildSafeSehHandlerSet(peInfo, mu):
    if not peInfo or not peInfo.loadConfig or not peInfo.loadConfig.get("present"):
        return set()

    tblVa = int(peInfo.loadConfig.get("fields", {}).get("SEHandlerTable", 0) or 0)
    cnt = int(peInfo.loadConfig.get("fields", {}).get("SEHandlerCount", 0) or 0)
    if tblVa == 0 or cnt == 0:
        return set()

    emuTblVa = imageVaToEmuVa(peInfo, tblVa)
    if emuTblVa == 0:
        return set()

    handlers = set()

    for i in range(cnt):
        try:
            rva = unpack("<I", mu.mem_read(emuTblVa + i * 4, 4))[0]
            if rva:
                handlers.add(int(peInfo.emBase) + int(rva))
        except Exception:
            break

    return handlers

def dumpSafeSehHandlers(peInfo, mu, limit=None):
    handlers = sorted(buildSafeSehHandlerSet(peInfo, mu))

    print(f"\n[SAFESEH] {peInfo.peName}")
    print(f"\tcount: {len(handlers)}")

    shown = 0
    for va in handlers:
        print(f"\t0x{int(va):08X}")
        shown += 1
        if limit and shown >= limit:
            break
# safeSet = buildSafeSehHandlerSet(peInfo, mu)
# if handlerVa not in safeSet:
#	 # reject / fail  etc


def applyLoadConfigPolicies(peInfo, em):
    if not peInfo or not peInfo.loadConfig or not peInfo.loadConfig.get("present"):
        return

    cfg = peInfo.loadConfig

    if cfg.get("globalFlagsSet") is not None:
        em.globalFlags = int(getattr(em, "globalFlags", 0) or 0) | int(cfg["globalFlagsSet"])

    if cfg.get("globalFlagsClear") is not None:
        em.globalFlags = int(getattr(em, "globalFlags", 0) or 0) & ~int(cfg["globalFlagsClear"])

    if cfg.get("processHeapFlags") is not None:
        em.processHeapFlags = int(cfg["processHeapFlags"])

    if cfg.get("dependentLoadFlags") is not None:
        em.dependentLoadFlags = int(cfg["dependentLoadFlags"])

    if not getattr(peInfo, "isDLL", False) and cfg.get("processAffinityMask") is not None:
        em.processAffinityMask = int(cfg["processAffinityMask"])

    if cfg.get("criticalSectionDefaultTimeout") is not None:
        em.criticalSectionDefaultTimeout = int(cfg["criticalSectionDefaultTimeout"])

def debugCheckMapping(mu, va, peDict):
    try:
        b = bytes(mu.mem_read(va, 1))
        print(f"0x{va:X} = {b.hex()}")
    except Exception as e:
        print(f"0x{va:X} unmapped: {e}")

    for mod_name, info in peDict.items():
        if 'exception' not in mod_name.lower():
            continue
        for s in info.sections:
            sec_va = s.get('va', 0)
            vsize  = s.get('vsize', 0)
            raw_sz = s.get('raw_size', 0)
            print(f"  {s.get('name','?'):12s} va=0x{sec_va:x}  end=0x{sec_va+vsize:x}  raw={raw_sz:#x}")

def hook_trace_range(uc, address, size, user_data):
    rip = uc.reg_read(UC_X86_REG_RIP)
    rsp = uc.reg_read(UC_X86_REG_RSP)
    rax = uc.reg_read(UC_X86_REG_RAX)
    rcx = uc.reg_read(UC_X86_REG_RCX)
    try:
        at_rsp = struct.unpack_from('<Q', bytes(uc.mem_read(rsp, 8)))[0]
    except:
        at_rsp = 0
    print(f"[TRACE] RIP=0x{rip:016X}  RSP=0x{rsp:016X}  [RSP]=0x{at_rsp:016X}  RAX=0x{rax:016X}  RCX=0x{rcx:016X}")

def buildSegmentDescriptor(base: int, privilege_level: int, size_flag: bool, long_mode: bool, executable: bool = False,
                           direction_and_conforming: bool = False, readable_writable: bool = True, is_code_or_data: bool = True,
                           granularity: bool = True, limit: int = 0xFFFFF, present: bool = True, accessed: bool = True) -> bytes:
    base_low = base & 0xFFFF
    base_mid = (base >> 16) & 0xFF
    base_hi  = (base >> 24) & 0xFF
    limit_low = limit & 0xFFFF
    limit_hi  = (limit >> 16) & 0xF

    access_byte = (int(present) << 7) | (privilege_level << 5) | (int(is_code_or_data) << 4) | (int(executable) << 3) | (int(direction_and_conforming) << 2) | (int(readable_writable) << 1) | (int(accessed))
    flags = (int(granularity) << 3) | (int(size_flag) << 2) | (int(long_mode) << 1)

    flags_plus_limit_hi = (flags << 4) | limit_hi

    return struct.pack("<HHBBBB", limit_low, base_low, base_mid, access_byte, flags_plus_limit_hi, base_hi)

def buildCodeSegment(is64: bool, base: int = 0x0, privilege_level: int = 3, readable: bool = True, conforming: bool = False, granularity: bool = True, limit: int = 0xFFFFF):
    return buildSegmentDescriptor(
        base					 = base,
        privilege_level		  = privilege_level,
        size_flag				= not is64, # Cleared if 64 bit mode
        long_mode				= is64,
        executable			   = True,
        direction_and_conforming = conforming,
        readable_writable		= readable,
        is_code_or_data		  = True,
        granularity			  = granularity,
        limit					= limit,
        present				  = True,
        accessed				 = True
    )

def buildDataSegment(base: int = 0x0, privilege_level: int = 3, writable: bool = True, grows_down: bool = False, granularity: bool = True, limit: int = 0xFFFFF):
    return buildSegmentDescriptor(
        base					 = base,
        privilege_level		  = privilege_level,
        size_flag				= True, # 32-bit protected mode segment
        long_mode				= False,
        executable			   = False,
        direction_and_conforming = grows_down,
        readable_writable		= writable,
        is_code_or_data		  = True,
        granularity			  = granularity,
        limit					= limit,
        present				  = True,
        accessed				 = True
    )

def writeSegmentDescriptor(uc: Uc, base: int, offset: int, data: bytes):
    assert (len(data) in [8,16]), "Invalid segment descriptor length"

    address = base + offset * 8
    uc.mem_write(address, data)

def enterUsermode(uc: UcIntel, em: EMU, sysretAddress=None):
    # NOTE: Does not restore the original SS or CS register values
    MSR_EFER = 0xC0000080
    if sysretAddress is None:
        sysretAddress = SYSRET_ADDR
    
    ip_reg = UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP
    original_ecx  = uc.reg_read(UC_X86_REG_ECX)
    original_efer = uc.msr_read(MSR_EFER)
    original_eflags = uc.reg_read(UC_X86_REG_EFLAGS)
    original_ip = uc.reg_read(ip_reg)

    uc.reg_write(UC_X86_REG_ECX, sysretAddress+2)
    uc.msr_write(MSR_EFER, original_efer | 1) # Enable syscall

    uc.emu_start(sysretAddress, sysretAddress+2) # Run only sysret

    uc.msr_write(MSR_EFER, original_efer)
    uc.reg_write(UC_X86_REG_EFLAGS, original_eflags)
    uc.reg_write(ip_reg, original_ip)
    uc.reg_write(UC_X86_REG_ECX, original_ecx)

def segmentSelector(index: int, priv_level: int, use_ldt: bool = False) -> int:
    return (index << 3) | (int(use_ldt) << 2) | priv_level

def buildIdtGateDescriptor(offset: int, selector: int = 0x33, ist: int = 0,
                            gate_type: int = 0xE, dpl: int = 3) -> bytes:
    offset_low  = offset & 0xFFFF
    offset_mid  = (offset >> 16) & 0xFFFF
    offset_high = (offset >> 32) & 0xFFFFFFFF
    type_attr = 0x80 | (dpl << 5) | gate_type
    return struct.pack('<HHBBHI4x', offset_low, selector, ist & 0x7,
                        type_attr, offset_mid, offset_high)




def registerPrimaryProcess(uc, em, raw=False):
    from .DLLs.emu_helpers import handles

    processProvenance.resetProvenance()
    maps.apiExcludedPages.clear()
    maps.apiWriteTracking = False
    maps.apiLoading.clear()
    processInfo = emuSimVals.getProcessByPid(emuSimVals.getCurrentProcessId())
    if processInfo is None:
        raise ValueError('primary process is missing from the process registry')
    processState = st.registerProcessState(processInfo, em, maps, peDict, uc)
    maps.configureImageAddressSpace(None if raw else getattr(peDict.get('main'), 'pe', None))
    processState.primaryMalArg = getattr(st, 'malArg', '')
    handles._CMDLINE_TEXT = None
    handles._CMDLINE_A_ADDR = 0
    handles._CMDLINE_W_ADDR = 0
    processState.liveExportDict = st.liveExportDict
    processState.reverseExportsByName = st.reverseExportsByName
    processState.reverseExports = reverseExports
    processState.forwarders = forwarders
    processState.forwardedExports = forwardedExports
    processState.globalMods = st.globalMods
    processState.modsAlias = st.modsAlias
    processState.runtimeThunkNames = runtimeThunkNames
    processState.heaps = HeapsDict
    processState.exceptionStack = exp.exceptionStack
    processState.outFile = outFile
    processState.stackFile = stackFile
    if em.timeless_debugging_stack:
        print('[STACK LOG] ' + os.path.abspath(stackFile.name))
    return processState


class HybridExecutionHooks:
    managedChild = False
    minimum = 8
    planLimit = 64
    directConditions = frozenset(('ja', 'jae', 'jb', 'jbe', 'je', 'jg', 'jge', 'jl',
                                  'jle', 'jne', 'jno', 'jnp', 'jns', 'jo', 'jp', 'js'))
    names = frozenset(('mov', 'add', 'sub', 'xor', 'and', 'or', 'cmp', 'test', 'inc', 'dec', 'not', 'neg'))
    registers = frozenset(('eax','ebx','ecx','edx','esi','edi','ebp','esp','rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp')) | frozenset('r%d%s' % (n, suffix) for n in range(8, 16) for suffix in ('', 'd'))


    def __init__(self):
        self.blocks = self.returnVisits = self.fastRuns = self.batched = self.rebuilds = 0
        self.handles = []
        self.rangeHandles = []
        self.plans = {}
        self.addresses = ()
        self.spans = {}
        self.fixed = {}
        self.lastBlock = None
        self.newCoverage = self.prunedCoverage = self.plannedArms = 0
        self.request = None
        self.inSlice = False
        self.retired = False
        self.pending = None
        self.discoveringBlocks = False
        self.discoveryLast = -1
        self.blockStartAddress = None
        self.batchDebugRegisters = None
        self.codeHookVersion = None
        self.batchStateClear = None
        self.watchedCode = ()
    def recyclePlanHistory(self):
        from itertools import islice

        once = []
        checked = []
        warming = []
        for key, hits in islice(self.plans.items(), 512):
            if hits == 1:
                once.append(key)
            elif hits == -1:
                checked.append(key)
            else:
                warming.append(key)

        for key in (once + checked + warming)[:256]:
            del self.plans[key]
        if not getattr(self, 'recycledPlanHistory', False):
            self.recycledPlanHistory = True
            print('* block candidate history recycled; later blocks remain eligible')

    def canSuspendGuardRead(self, uc):
        handle = getattr(uc, 'beastGuardReadHook', None)
        observers = getattr(uc, 'beastLoopObservers', None)
        if handle is None or observers is None or observers.get(handle) != (UC_HOOK_MEM_READ, hook_mem_access, 1, 0):
            return False
        for other, (kind, callback, begin, end) in observers.items():
            if other != handle and kind & (UC_HOOK_MEM_READ | UC_HOOK_MEM_READ_AFTER):
                return False
        return True

    def declineLoopPlan(self, head, pc, reason):
        reasons = getattr(self, 'profileLoopReasons', None)
        if reasons is not None and (head in reasons or len(reasons) < 32768):
            reasons[head] = reason, pc
        return None

    def pointerLoopTest(self, comparison, branch, writes, steps):
        left, right = comparison
        if left in steps and writes.get(left) == 1 and right not in writes:
            pointer, bound = left, right
        elif right in steps and writes.get(right) == 1 and left not in writes:
            pointer, bound = right, left
            branch = {'jb':'ja', 'jbe':'jae', 'ja':'jb', 'jae':'jbe', 'jne':'jne'}[branch]
        else:
            return None
        step = steps[pointer]
        if (step > 0 and branch in ('ja', 'jae')) or (step < 0 and branch in ('jb', 'jbe')):
            return None
        return pointer, bound, branch

    def pointerLoopLaps(self, uc, pointer, bound, branch, step):
        maximum = (1 << self.em.arch) - 1
        current = int(uc.reg_read(self.loopWordRegs[pointer]))
        end = bound & maximum if isinstance(bound, int) else int(uc.reg_read(self.loopWordRegs[bound]))
        distance = end - current if step > 0 else current - end
        if distance < 0:
            return 0
        laps, remainder = divmod(distance, abs(step))
        if branch == 'jne' and remainder:
            return 0
        if branch in ('jbe', 'jae') or remainder:
            laps += 1
        if not 0 <= current + laps * step <= maximum:
            return 0
        return laps

    def decodeCountedLoop(self, uc, head):
        from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

        decoder = self.loopDecoder
        pc = head
        visited = {}
        blocks = []
        edges = []
        writes = {}
        steps = {}
        bounds = {}
        reads = []
        output = None
        flagSource = None
        blockStart = pc
        raw = bytearray()
        wordRegs = self.loopWordRegs
        while len(visited) < 64 and pc not in visited:
            limit = next((hi for lo, hi in self.mutable if lo <= pc < hi), pc)
            available = min(15, limit - pc, 4096 - (pc & 4095))
            if available < 1 or pc in self.fixed or pc in runtimeThunkNames or (pc & ~0xffff) in maps.hookPages or pc in (self.until, EXTRA_ADDR, ourAutomaticEnd, 0x5000):
                return self.declineLoopPlan(head, pc, 'code boundary or hook')
            if self.countedLoopTouchesDevice(uc, pc, pc + available):
                return self.declineLoopPlan(head, pc, 'MMIO code')
            ins = next(decoder.disasm(bytes(mem_read_fast(uc, pc, available)), pc, count=1), None)
            if ins is None or (self.em.codeCoverage and ins.size != traversedAddsDict.get(pc)):
                return self.declineLoopPlan(head, pc, 'decode or first coverage visit')
            visited[pc] = len(visited)
            raw.extend(ins.bytes)
            name = ins.mnemonic
            operands = ins.operands
            if name in ('jmp', 'jne', 'jb', 'jbe', 'ja', 'jae'):
                if any(ins.prefix) or len(operands) != 1 or operands[0].type != X86_OP_IMM:
                    return self.declineLoopPlan(head, pc, 'prefixed or indirect branch')
                target = operands[0].imm & ((1 << self.em.arch) - 1)
                edges.append((pc, target))
                blocks.append((blockStart, bytes(raw)))
                raw.clear()
                if name != 'jmp':
                    if target != head or flagSource is None:
                        return self.declineLoopPlan(head, pc, 'branch target or flags')
                    bound = None
                    if isinstance(flagSource, tuple):
                        test = self.pointerLoopTest(flagSource, name, writes, steps)
                        if test is None:
                            return self.declineLoopPlan(head, pc, 'pointer step or bound changes')
                        counter, bound, name = test
                    elif name == 'jne' and writes.get(self.loopRegisterOwners[flagSource]) == 1:
                        counter = flagSource
                    else:
                        return self.declineLoopPlan(head, pc, 'counter or branch condition')
                    if output is not None and (output[0] not in steps or writes.get(output[0]) != 1):
                        return self.declineLoopPlan(head, pc, 'destination step changes')
                    for base, offset, size, position in reads:
                        if base is not None and writes.get(base, 0) != int(base in steps):
                            return self.declineLoopPlan(head, pc, 'source pointer changes')
                    persistent = tuple((src, dst) for src, dst in edges if dst <= src and not any(dst <= a <= src and not dst <= b <= src for a, b in edges))
                    return tuple(visited), tuple(blocks), counter, steps, tuple(reads), tuple(edges), persistent, output, bound, name
                blockStart = pc = target
                continue
            if name in ('mov', 'xor', 'add', 'sub', 'and', 'or') and len(operands) == 2 and operands[0].type == X86_OP_MEM:
                dest, source = operands
                mem = dest.mem
                base = ins.reg_name(mem.base)
                if output is not None or any(ins.prefix) or ins.bytes == b'\x00\x00' or dest.size != 1 or base not in wordRegs or mem.segment or mem.index:
                    return self.declineLoopPlan(head, pc, 'unproved store address or width')
                if source.type != X86_OP_IMM and (source.type != X86_OP_REG or ins.reg_name(source.reg) not in self.loopRegisterOwners):
                    return self.declineLoopPlan(head, pc, 'unsupported store source')
                position = steps.get(base, 0)
                output = (base, mem.disp, position)
                if name != 'mov':
                    reads.append((base, mem.disp, 1, position))
                    flagSource = None
                pc += ins.size
                continue
            if name not in ('mov', 'movzx', 'movsx', 'movsxd', 'xor', 'and', 'or', 'add', 'sub', 'cmp', 'test', 'shr', 'shl', 'sar', 'inc', 'dec', 'not', 'neg', 'clc', 'stc', 'cmc', 'nop') or any(p and (p != 0x66 or name not in ('cmp', 'test')) for p in ins.prefix):
                return self.declineLoopPlan(head, pc, name + ' or prefix outside loop decoder')
            if operands and operands[0].type != X86_OP_REG:
                return self.declineLoopPlan(head, pc, 'non-register destination in ' + name)
            dest = ins.reg_name(operands[0].reg) if operands else None
            if dest and dest not in self.registers:
                return self.declineLoopPlan(head, pc, 'unsupported register in ' + name)
            modifying = dest is not None and name not in ('cmp', 'test')
            for operand in operands[1:]:
                if operand.type == X86_OP_REG and ins.reg_name(operand.reg) not in self.registers:
                    return self.declineLoopPlan(head, pc, 'unsupported register operand')
                if operand.type == X86_OP_MEM:
                    mem = operand.mem
                    base = ins.reg_name(mem.base) if mem.base else None
                    index = ins.reg_name(mem.index) if mem.index else None
                    if mem.segment or operand.size not in (1, 2, 4, 8):
                        return self.declineLoopPlan(head, pc, 'segment or memory width')
                    if base in wordRegs and not index:
                        reads.append((base, mem.disp, operand.size, steps.get(base, 0)))
                    elif base is None and (not index or index in bounds):
                        reads.append((None, mem.disp, operand.size + bounds.get(index, 0) * mem.scale, 0))
                    else:
                        return self.declineLoopPlan(head, pc, 'unbounded memory address in ' + name)
                elif operand.type not in (X86_OP_REG, X86_OP_IMM):
                    return self.declineLoopPlan(head, pc, 'unsupported operand in ' + name)
            if modifying:
                owner = self.loopRegisterOwners.get(dest)
                if owner is None:
                    return self.declineLoopPlan(head, pc, 'untracked register write')
                writes[owner] = writes.get(owner, 0) + 1
                bounds.pop(owner, None)
                if dest in wordRegs and name in ('inc', 'dec'):
                    steps[dest] = 1 if name == 'inc' else -1
                elif dest in wordRegs and name in ('add', 'sub') and len(operands) == 2 and operands[1].type == X86_OP_IMM and abs(operands[1].imm) in (1, 2, 4, 8):
                    steps[dest] = operands[1].imm if name == 'add' else -operands[1].imm
                if dest in wordRegs and name == 'and' and len(operands) == 2 and operands[1].type == X86_OP_IMM and 0 <= operands[1].imm <= 65535:
                    bounds[dest] = operands[1].imm
            if name not in ('mov', 'movzx', 'movsx', 'movsxd', 'not', 'nop', 'clc', 'stc', 'cmc'):
                flagSource = dest if name == 'dec' and dest in self.loopCountRegs else None
                if name == 'cmp' and dest in wordRegs and len(operands) == 2:
                    second = operands[1]
                    if second.type == X86_OP_IMM and dest in steps:
                        flagSource = dest, second.imm
                    elif second.type == X86_OP_REG:
                        other = ins.reg_name(second.reg)
                        if other in wordRegs and (dest in steps or other in steps):
                            flagSource = dest, other
            elif isinstance(flagSource, tuple) and name in ('clc', 'stc', 'cmc'):
                flagSource = None
            pc += ins.size
        return self.declineLoopPlan(head, pc, 'cycle or 64-instruction limit')


    countedLoopTouchesDevice = staticmethod(memoryRangeTouchesDevice)

    def countedLoopBudget(self, uc, plan):
        starts, blocks, counter, steps, reads, edges, persistent, output, bound, branch = plan
        self.loopWriteWindow = None
        em = self.em
        head = starts[0]
        if em.restartCCInProgress or (em.codeCoverage and (not coverageLiveAdds.isdisjoint(starts) or not traversedAdds.issuperset(starts))):
            return 0
        if not self.canBatch(uc, self.thread, (head,), head + 1) or getattr(em, 'handling_exception', False) or getattr(self.thread, 'exceptionStack', ()) or getattr(self.thread, 'suspendCount', 0):
            return 0
        if any(pc == self.until or pc in self.fixed or pc in runtimeThunkNames or (pc & ~0xffff) in maps.hookPages or pc in (EXTRA_ADDR, ourAutomaticEnd) for pc in starts):
            return 0
        n = len(starts)
        remaining = int(uc.reg_read(self.loopCountRegs[counter])) if bound is None else self.pointerLoopLaps(uc, counter, bound, branch, steps[counter])
        laps = min(65536, remaining - 2)
        if em.loopBreakHotkey:
            keyboard = getattr(em, 'loopBreakInput', None)
            if keyboard is None:
                return 0
            if not keyboard['unavailable']:
                if keyboard['clock']() >= keyboard['nextPoll']:
                    return 0
                laps = min(laps, 4096)
        if em.maxCounter > 0:
            laps = min(laps, (em.maxCounter - em.programCounter) // n - 2)
        pos = self.thread.sliceInstructions
        quantum = getattr(em, 'threadTimeSlice', 1024)
        if pos < quantum:
            laps = min(laps, (quantum - pos) // n - 2)
        elif getattr(em.process, 'callbackTasks', None) is not None:
            laps = min(laps, ((-pos) & 1023) // n - 2)
        schedulerLimit = getattr(self.thread, 'schedulerSliceLimit', 0)
        if schedulerLimit:
            laps = min(laps, (schedulerLimit - pos) // n)
        if em.breakOutOfLoops or em.loopBreakHotkey:
            tick = getattr(em, 'timingPollTick', None)
            if (em.breakOutOfLoops and em.maxLoop == 1) or (tick is not None and any(dst <= tick[0] < src and src - dst < 768 for src, dst in edges)):
                return 0
            for edge in persistent:
                state = em.loopStates.get(edge)
                if state is None:
                    return 0
                if em.breakOutOfLoops and em.maxLoop > 0:
                    laps = min(laps, em.maxLoop - state['total'] - 2)
        if laps < 128:
            return 0
        if uc.reg_read(UC_X86_REG_CR0) & 0x80000000:
            return 0
        if em.arch == 32:
            _, table, tableLimit, _ = uc.reg_read(UC_X86_REG_GDTR)
            for reg in (UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_SS):
                selector = uc.reg_read(reg)
                if selector == 0:
                    continue
                offset = selector & ~7
                if selector & 4 or offset + 7 > tableLimit:
                    return 0
                if self.countedLoopTouchesDevice(uc, table + offset, table + offset + 8):
                    return 0
                try:
                    descriptor = bytes(uc.mem_read(table + offset, 8))
                except UcError:
                    return 0
                if descriptor[2:5] != bytes(3) or descriptor[7] or descriptor[:2] != b'\xff\xff' or descriptor[6] & 0xcf != 0xcf or descriptor[5] & 0x90 != 0x90 or (reg != UC_X86_REG_CS and descriptor[5] & 4):
                    return 0
        regions = tuple(uc.mem_regions())
        guard = getattr(em, 'guard_page_addr', None)
        for pc, raw in blocks:
            if self.countedLoopTouchesDevice(uc, pc, pc + len(raw)):
                return 0
            if not any(lo <= pc and pc + len(raw) <= hi + 1 and perms & 4 for lo, hi, perms in regions) or bytes(mem_read_fast(uc, pc, len(raw))) != raw:
                return 0
        observedRanges = []
        checkObservers = output is not None or bound is not None or (bool(reads) and getattr(uc, 'beastGuardReadHook', None) is not None)
        for base, offset, size, position in reads:
            start = offset
            step = steps.get(base, 0)
            if base is not None:
                start += int(uc.reg_read(self.loopWordRegs[base])) + position
            other = start + (laps + 1) * step
            lo, hi = min(start, other), max(start, other) + size
            if lo < 0 or hi > (1 << self.em.arch) or (guard is not None and lo < guard + 4096 and guard < hi):
                return 0
            if self.countedLoopTouchesDevice(uc, lo, hi):
                return 0
            if not any(first <= lo and hi <= last + 1 and perms & 1 for first, last, perms in regions):
                return 0
            if checkObservers:
                observedRanges.append((lo, hi, UC_HOOK_MEM_READ | UC_HOOK_MEM_READ_AFTER))
        if output is not None:
            base, offset, position = output
            first = int(uc.reg_read(self.loopWordRegs[base])) + offset + position
            last = first + (laps - 1) * steps[base]
            lo, hi = min(first, last), max(first, last) + 1
            if lo < 0x2000 or hi > (1 << em.arch) or (guard is not None and lo < guard + 4096 and guard < hi):
                return 0
            if any(lo < end and start < hi for start, end in self.sections):
                return 0
            if not any(first <= lo and hi <= last + 1 and perms & (UC_PROT_READ | UC_PROT_WRITE) == (UC_PROT_READ | UC_PROT_WRITE) for first, last, perms in regions):
                return 0
            if self.countedLoopTouchesDevice(uc, lo, hi) or any(page in maps.hookPages for page in range(lo & ~0xffff, hi, 0x10000)):
                return 0
            if not hasattr(uc, 'beastHostRanges') or any(lo < end and start < hi for start, end in uc.beastHostRanges):
                return 0
            observedRanges.append((lo, hi, UC_HOOK_MEM_WRITE))
            self.loopWriteWindow = lo, hi
        if checkObservers:
            if not hasattr(uc, 'beastLoopObservers'):
                return 0
            observedRanges.extend((pc, pc + len(raw), UC_HOOK_CODE | UC_HOOK_BLOCK | UC_HOOK_MEM_FETCH) for pc, raw in blocks)
            owned = set(self.handles).union(self.rangeHandles)
            for handle, (kind, callback, begin, end) in uc.beastLoopObservers.items():
                if handle in owned or callback is hook_mem_access:
                    continue
                if kind & (UC_HOOK_EDGE_GENERATED | UC_HOOK_TCG_OPCODE | UC_HOOK_TLB_FILL):
                    return 0
                if any(kind & mask and (begin > end or (start <= end and begin < stop)) for start, stop, mask in observedRanges):
                    return 0
        return laps


    def checkCountedLoop(self, uc, address):
        if address == self.loopHead:
            if self.em.programCounter < self.loopNextCheck:
                return False
            if self.loopPlan is not None:
                startTime = self.progressClock()
                laps = self.countedLoopBudget(uc, self.loopPlan)
                self.loopCheckTime += self.progressClock() - startTime
                if laps:
                    self.request = address, 'counted-loop', laps
                    uc.emu_stop()
                    return True
            self.loopNextCheck = self.em.programCounter + 2048
        return False



    def runCountedLoop(self, uc, address, laps):
        global programCounter, lastAddress, finalAddress, usesCrtFromDll, showInstructions, bad_instruct_count
        plan = self.loopPlan
        starts, blocks, counter, steps, reads, edges, persistent, output, bound, branch = plan
        before = uc.reg_read(self.loopCountRegs[counter])
        expected = before - laps if bound is None else before + laps * steps[counter]
        count = laps * len(starts)
        switchStart = self.progressClock()
        saved = None
        suspendRead = bool(reads) and output is None and self.canSuspendGuardRead(uc)
        if output is not None or suspendRead:
            if self.countedLoopBudget(uc, plan) != laps:
                self.loopNextCheck = self.em.programCounter + len(starts)
                return True
        if output is not None:
            window = self.loopWriteWindow
            if window is None:
                return True
            try:
                saved = bytes(uc.mem_read(window[0], window[1] - window[0]))
            except UcError:
                self.loopNextCheck = self.em.programCounter + 65536
                return True
        context = uc.context_save()
        observed = self.blockObserver is not None
        if observed:
            uc.hook_del(self.blockObserver)
            self.handles.remove(self.blockObserver)
            self.blockObserver = None
        readSuspended = False
        try:
            while self.rangeHandles:
                uc.hook_del(self.rangeHandles.pop())
            if suspendRead:
                uc.hook_del(uc.beastGuardReadHook)
                uc.beastGuardReadHook = None
                readSuspended = True
            uc.ctl_flush_tb()
            nativeStart = self.progressClock()
            self.loopSwitchTime += nativeStart - switchStart
            try:
                uc.emu_start(address, self.until, count=count)
                complete = uc.reg_read(self.ip) == address and uc.reg_read(self.loopCountRegs[counter]) == expected
            except UcError:
                complete = False
                retry = True
            except BaseException:
                if saved is not None:
                    Uc.mem_write(uc, window[0], saved)
                if readSuspended or bound is not None or saved is not None:
                    uc.context_restore(context)
                    self.loopNextCheck = self.em.programCounter + 65536
                raise
            else:
                retry = False
            finally:
                switchStart = self.progressClock()
                self.loopNativeTime += switchStart - nativeStart
            if not complete:
                if saved is not None:
                    Uc.mem_write(uc, window[0], saved)
                uc.context_restore(context)
                self.loopNextCheck = self.em.programCounter + 65536
                if retry:
                    self.em.last_mem_fault = None
                return retry
        finally:
            if readSuspended:
                uc.beastGuardReadHook = uc.hook_add(UC_HOOK_MEM_READ, hook_mem_access, user_data=self.em)
            if observed:
                self.blockObserver = uc.hook_add(UC_HOOK_BLOCK, self.enterBlock)
                self.handles.append(self.blockObserver)
            self.setRanges(uc)
            uc.ctl_flush_tb()
            self.loopSwitchTime += self.progressClock() - switchStart
        if readSuspended:
            self.guardReadBursts += 1
            self.guardReadOperands += laps * len(reads)
        if bound is not None:
            self.pointerLoopInstructions += count
            self.pointerLoopBursts += 1
        if saved is not None:
            self.writeLoopInstructions += count
            self.writeLoopBursts += 1
        self.thread.sliceInstructions += count
        self.em.programCounter += count
        programCounter += count
        lastAddress = finalAddress = starts[-1]
        usesCrtFromDll = showInstructions = False
        bad_instruct_count = 0
        self.em.includeJmpInCC = False
        if self.em.breakOutOfLoops or self.em.loopBreakHotkey:
            for edge in persistent:
                self.em.loopStates[edge]['total'] += laps
                self.em.loopStates[edge]['stagnant'] = 0
        self.batched += count
        self.fastRuns += 1
        self.loopInstructions += count
        self.loopBursts += 1
        self.loopNextCheck = self.em.programCounter + 2 * len(starts)
        return True

    def watchCountedLoop(self, uc, address):
        if self.em.programCounter >= self.progressCounter:
            self.progressCounter = self.em.programCounter + 65536
            now = self.progressClock()
            if now >= self.nextProgress:
                self.progress.checkpoint(self.em, address, now)
                self.nextProgress = min(now + 15, self.progress.nextTime)
                if peDiagnostics.current() is not None:
                    print(f"* primary {now - self.progressStart:.1f}s pc={address:#x} instructions={self.em.programCounter:,} queued={len(coverage_objects) if self.em.codeCoverage else 0} coverage={'on' if self.em.codeCoverage else 'off'} counted={self.loopInstructions:,} bursts={self.loopBursts:,}", flush=True)
        if address == self.loopHead:
            if self.checkCountedLoop(uc, address):
                return True
        elif self.imageStart <= address < self.imageEnd:
            hits = self.loopVisits.get(address, 0)
            if hits == 15:
                try:
                    plan = self.decodeCountedLoop(uc, address)
                except UcError:
                    plan = None
                self.loopVisits[address] = plan
                if plan is not None:
                    self.loopHead, self.loopPlan = address, plan
                    self.loopNextCheck = self.em.programCounter
            elif isinstance(hits, tuple):
                self.loopHead, self.loopPlan = address, hits
            elif isinstance(hits, int):
                if len(self.loopVisits) >= 8192 and not hits:
                    self.loopVisits.clear()
                self.loopVisits[address] = hits + 1
        return False
    def describe(self, uc, address, size):
        if not self.imageStart <= address < address + size <= self.imageEnd or not self.minimum <= size <= 2048:
            return None
        if address >> 12 != (address + size - 1) >> 12:
            return None
        if not any(lo <= address and address+size <= hi for lo,hi in self.sections):
            return None
        try:
            raw = bytes(uc.mem_read(address, size))
        except UcError:
            return None
        starts = []
        end = address
        for pc, width, name, operands in self.decoder.disasm_lite(raw, address):
            if name != 'nop':
                if name not in self.names:
                    break
                parts = operands.split(', ')
                if parts[0] not in self.registers:
                    break
                if name == 'lea':
                    if len(parts) != 2 or '[' not in parts[1] or not parts[1].endswith(']'):
                        break
                elif len(parts) == 2 and parts[1] not in self.registers:
                    try:
                        int(parts[1], 0)
                    except ValueError:
                        break
                if len(parts) > 2:
                    break
            elif operands:
                break
            starts.append(pc)
            end = pc+width
            if len(starts) == 64:
                break
        if len(starts) < self.minimum or end > self.imageEnd:
            return None
        if not any(lo <= address < end < hi for lo,hi in self.mutable):
            return None
        return (end, raw[:end - address], tuple(starts))
    def addRange(self, uc, group, lo, hi, callback, data):
        if lo <= hi:
            group.append(uc.hook_add(UC_HOOK_CODE, callback, data, begin=lo, end=hi))

    def discoverBlock(self, uc, address, size, userData):
        if address <= self.discoveryLast and self.inSlice and not self.retired:
            if self.watchCountedLoop(uc, address):
                return
            hits = self.plans.get(address, 0)
            if hits in (7, 31):
                limit = next((hi for lo, hi in self.mutable if lo <= address < hi), address)
                window = min(256, limit - address, 4096 - (address & 4095))
                plan = self.describe(uc, address, window)
                if plan is not None and (len(plan[2]) >= 8 or hits == 31):
                    if not address < self.until < plan[0] and self.canBatch(uc, self.thread, plan[2], plan[0]):
                        self.requestChange(uc, address, plan)
                        return
                if hits == 31:
                    self.requestChange(uc, address, None)
                    return
            if len(self.plans) >= 100_000 and not hits:
                self.recyclePlanHistory()
            self.plans[address] = hits + 1
        self.discoveryLast = address
        self.instruction(uc, address, size, userData)
    def guestDllCode(self, uc, main, limit):
        regions = None
        sections = set()
        for name, info in peDict.items():
            if info is main or getattr(info, 'systemWin', True) or not getattr(info, 'isDLL', False):
                continue
            pe = getattr(info, 'pe', None)
            base = int(getattr(info, 'emBase', 0) or 0)
            if pe is None or not 0 < base < limit:
                continue
            entry = maps.getByBase(base)
            if not entry or entry['name'].casefold() != name.casefold() or entry.get('kind') == 'mapped':
                continue
            header = pe.OPTIONAL_HEADER
            if header.Magic != (0x20b if self.em.arch == 64 else 0x10b):
                continue
            imageEnd = base + int(header.SizeOfImage)
            if imageEnd > min(limit, entry['end']) or (base < self.imageEnd and self.imageStart < imageEnd):
                continue
            if regions is None:
                regions = tuple(uc.mem_regions())
            for section in pe.sections:
                if section.Characteristics & 0xa0000000 != 0x20000000:
                    continue
                start = base + int(section.VirtualAddress)
                end = min(imageEnd, start + max(int(section.Misc_VirtualSize), int(section.SizeOfRawData)))
                if not base <= start < end:
                    continue
                if any(page in maps.hookPages for page in range(start & ~0xffff, end, 0x10000)):
                    continue
                for first, last, permissions in regions:
                    low, high = max(start, first), min(end, last + 1)
                    if low < high and permissions & 4 and not self.countedLoopTouchesDevice(uc, low, high):
                        if not any(a < high and low < b for a, b in getattr(uc, 'beastHostRanges', ())):
                            sections.add((low, high))
        return tuple(sorted(sections))

    def observesCodeRange(self, begin, end):
        return (begin > end or (begin < self.imageEnd and self.imageStart <= end)
                or any(begin < high and low <= end for low, high in self.guestDllSections))

    def installFixed(self, uc):
        # Extend the existing final precise range to cover native code, without
        # adding a callback or changing which x86 blocks qualify for batching.
        limit = (1 << (64 if getattr(uc, 'beastWow64', False) else self.em.arch)) - 1
        edges = {0, limit+1}
        for a in self.fixed:
            edges.update((a,a+1))
        for lo,hi in self.sections:
            edges.update((lo,hi))
        edges = sorted(edges)
        self.mutable = []
        for lo,hi in zip(edges,edges[1:]):
            if lo in self.fixed:
                self.addRange(uc,self.handles,lo,lo,self.enterReturn,None)
            elif any(start <= lo < end for start,end in self.sections):
                self.mutable.append((lo,hi))
            else:
                self.addRange(uc,self.handles,lo,hi-1,self.instruction,self.data)

    def setRanges(self, uc):
        while self.rangeHandles:
            uc.hook_del(self.rangeHandles[-1])
            self.rangeHandles.pop()
        self.addresses = tuple(sorted(self.spans))
        instruction = self.discoverBlock if self.discoveringBlocks else self.instruction
        for lo,hi in self.mutable:
            start = lo
            for a in self.addresses:
                if lo <= a < hi:
                    self.addRange(uc,self.rangeHandles,start,a-1,self.instruction,self.data)
                    end = self.spans[a][0]
                    if end < hi and end not in self.spans:
                        self.addRange(uc,self.rangeHandles,end,end,self.enterPrecise,None)
                        start = end+1
                    else:
                        start = end
            self.addRange(uc,self.rangeHandles,start,hi-1,instruction,self.data)

    def settle(self, address):
        global programCounter, bad_instruct_count, lastAddress, finalAddress, usesCrtFromDll, showInstructions
        starts = self.pending
        self.pending = None
        n = self.left(starts, address) if starts[0] <= address <= starts[-1] else len(starts)
        if n:
            if self.em.codeCoverage:
                self.recordCoverage(starts, n)
            self.thread.sliceInstructions += n
            programCounter += n
            self.em.programCounter += n
            lastAddress = finalAddress = starts[n-1]
            usesCrtFromDll = showInstructions = False
            bad_instruct_count = 0
            self.batched += n
            self.fastRuns += 1

    def enterPrecise(self, uc, address, size, userData):
        if self.pending is not None:
            self.settle(address)
        self.instruction(uc, address, size, self.data)

    def enterReturn(self, uc, address, size, userData):
        if self.pending is not None:
            self.settle(address)
        self.returnVisits += 1
        self.instruction(uc, address, size, self.data)

    def requestChange(self, uc, address, plan):
        self.request = (address, plan)
        uc.emu_stop()

    def canBatch(self, uc, thread, starts, end, operandRegisters=None, debugRegistersClear=False, nativeBudget=False):
        e = self.em
        if (thread is None or thread is not getattr(e.process, 'initialThread', None)
                or not (thread.isInitial or self.managedChild) or thread.state != 'running' or self.data is not None
                or cleanStackFlag or stopProcess or stopProcessCC or e.debug or e.verbose
                or e.timeless_debugging_stack or e.enableProcessProvenance or e.runSigsBefore
                or (e.restartCCInProgress and not isinstance(self, HybridCoverageHooks)) or getattr(e, 'msgTrace', False)
                or e.enableCheckDivideByZero or exp.exceptionStack):
            return False
        first = starts[0]
        dispatch = e.codeReturnDispatch[e.arch]
        single = len(starts) == 1
        if dispatch and (first in dispatch if single else not dispatch.keys().isdisjoint(starts)):
            return False
        version = getattr(uc, 'beastCodeHookVersion', None)
        if version != self.codeHookVersion:
            owned = set(self.handles)
            owned.update(self.rangeHandles)
            watched = []
            for handle, (kind, callback, low, high) in uc.beastLoopObservers.items():
                if kind & UC_HOOK_CODE and handle not in owned:
                    if low > high:
                        watched.append((0, 1 << e.arch))
                    elif self.observesCodeRange(low, high):
                        watched.append((low, high + 1))
            self.watchedCode = tuple(watched)
            self.codeHookVersion = version
        if self.watchedCode and any(low < end and first < high for low, high in self.watchedCode):
            return False
        if self.batchStateClear is not None:
            if not self.batchStateClear(thread, e):
                return False
        elif (thread.pendingSuspend or thread.pendingWait or thread.apcPending or thread.apcFrames
                or thread.specialApcQueue or getattr(thread, 'pendingFileRead', None) is not None
                or getattr(thread, 'serviceFrames', None) or getattr(thread, 'windowFrames', None)
                or getattr(e, 'processExecutionPending', False) or getattr(e, 'processExecutionYielded', False)):
            return False
        if ((exp.cached_security_cookie is None and exp.eh4cookieaddr)
                or first <= EXTRA_ADDR < end or first <= ourAutomaticEnd < end
                or (first & ~0xffff) in maps.hookPages
                or (runtimeThunkNames and (first in runtimeThunkNames if single else not runtimeThunkNames.keys().isdisjoint(starts)))):
            return False

        schedulerLimit = getattr(thread, 'schedulerSliceLimit', 0)
        if schedulerLimit and thread.sliceInstructions + len(starts) > schedulerLimit:
            return False
        if e.restartCCInProgress and getattr(e, 'pendingProcessThreads', ()):
            return False
        if nativeBudget:
            # The native hook enforces both limits before each counted instruction.
            return True
        n = len(starts)
        if e.maxCounter > 0 and e.programCounter+n > e.maxCounter:
            return False
        sl = getattr(e, 'threadTimeSlice', 1024)
        pos = thread.sliceInstructions
        if pos < sl < pos+n:
            return False
        if pos+n > sl and getattr(e.process, 'callbackTasks', None) is not None:
            firstCheck = (max(pos,sl)+1023) & ~1023
            if firstCheck < pos+n:
                return False
        if debugRegistersClear:
            return True
        if operandRegisters is not None:
            flags, debugControl, _ = operandRegisters.read(uc)
            return not (flags & 0x100 or debugControl & 0xff)
        if self.batchDebugRegisters is not None:
            flags, debugControl = self.batchDebugRegisters.read(uc)
            return not (flags & 0x100 or debugControl & 0xff)
        if uc.reg_read(UC_X86_REG_EFLAGS) & 0x100 or uc.reg_read(UC_X86_REG_DR7) & 0xff:
            return False
        return True

    def enterBlock(self, uc, address, size, userData):
        if self.pending is not None:
            self.settle(address)
        self.blocks += 1
        self.lastBlock = address
        if self.retired or self.data is not None or not self.inSlice:
            return
        if self.watchCountedLoop(uc, address):
            return
        if self.addresses:
            index = self.right(self.addresses,address)-1
            owner = self.addresses[index] if index >= 0 else None
            if owner is not None and address < self.spans[owner][0]:
                end, raw, starts = self.spans[owner]
                if (address != owner or address+size < end or (address < self.until < end)
                        or mem_read_fast(uc, address, end - address) != raw):
                    self.requestChange(uc,address,owner)
                    return
                if not self.canBatch(uc,self.thread,starts,end):
                    self.requestChange(uc,address,False)
                    return
                self.pending = starts
                return
            nextIndex = index+1
            if nextIndex < len(self.addresses) and self.addresses[nextIndex] < address+size:
                self.requestChange(uc,address,self.addresses[nextIndex])
                return
        if self.rebuilds >= self.planLimit or len(self.spans) >= self.planLimit or self.em.debug or self.em.verbose or self.em.timeless_debugging_stack or self.em.enableProcessProvenance:
            return
        if not self.imageStart <= address < self.imageEnd or size < self.minimum:
            return
        key = address,size
        hits = self.plans.get(key,0)
        if hits < -1:
            self.plans[key] = hits+1 if hits != -2 else 0
            return
        if hits == -1:
            return
        if len(self.plans) >= (4096 if self.em.codeCoverage else 100_000) and key not in self.plans:
            if self.em.codeCoverage:
                return
            self.recyclePlanHistory()
        self.plans[key] = hits+1
        if hits != 7 and (self.minimum >= 8 or hits != 31):
            return
        self.plans[key] = -1
        plan = self.describe(uc,address,size)
        if plan is not None and len(plan[2]) < 8 and hits == 7:
            self.plans[key] = hits + 1
            return
        if plan is not None and not address < self.until < plan[0]:
            if self.canBatch(uc,self.thread,plan[2],plan[0]):
                self.requestChange(uc,address,plan)
            else:
                self.plans[key] = -57


    def recordCoverage(self, starts, count, blockEnd=None):
        global traversedAddsTotalSize

        complete = count == len(starts)
        visited = starts if complete else starts[:count]
        if traversedAdds.issuperset(visited) and coverageLiveAdds.isdisjoint(visited):
            return

        for index, address in enumerate(visited):
            if address not in traversedAdds:
                if self.em.restartCCInProgress:
                    self.em.restartSeen.add(address)
                end = starts[index + 1] if index + 1 < len(starts) else (self.spans[starts[0]][0] if blockEnd is None else blockEnd)
                size = end - address
                traversedAdds.add(address)
                if size < 15:
                    traversedAddsTotalSize += size
                    traversedAddsDict[address] = size
                self.newCoverage += 1
            if address in coverageLiveAdds and Coverage.deleteAtAddress(address):
                self.prunedCoverage += 1

    def planBranchArms(self, uc, start, plan):
        if not self.em.codeCoverage or self.em.restartCCInProgress:
            return
        branch = plan[0]
        limit = next((hi for lo, hi in self.mutable if lo <= start < branch < hi), branch)
        size = min(15, limit - branch, 4096 - (branch & 4095))
        if size < 2:
            return
        try:
            raw = bytes(uc.mem_read(branch, size))
            insn = next(self.decoder.disasm_lite(raw, branch, count=1), None)
            if insn is None or insn[2] not in self.directConditions:
                return
            target = int(insn[3], 0)
        except (UcError, ValueError):
            return
        for address in (branch + insn[1], target):
            if len(self.spans) >= self.planLimit:
                break
            if address in self.spans:
                continue
            stop = next((hi for lo, hi in self.mutable if lo <= address < hi), address)
            size = min(256, stop - address, 4096 - (address & 4095))
            if size < self.minimum:
                continue
            arm = self.describe(uc, address, size)
            if arm is None:
                continue
            end = arm[0]
            if any(other < end and address < otherPlan[0] for other, otherPlan in self.spans.items()):
                continue
            self.spans[address] = arm
            self.plannedArms += 1


    def run(self, uc, begin, until, thread):
        if self.inSlice:
            raise RuntimeError('Nested hybrid execution slice')
        self.inSlice = True
        self.thread = thread
        self.until = until
        try:
            while True:
                self.request = None
                startTime = self.progressClock()
                try:
                    uc.emu_start(begin,until)
                finally:
                    self.ordinaryTime += self.progressClock() - startTime
                if self.request is None:
                    return
                if len(self.request) == 3:
                    begin, kind, laps = self.request
                    if not self.runCountedLoop(uc, begin, laps):
                        return
                    continue
                begin,plan = self.request
                self.request = None
                if self.discoveringBlocks:
                    self.plans.clear()
                    self.discoveringBlocks = False
                    try:
                        self.blockObserver = uc.hook_add(UC_HOOK_BLOCK, self.enterBlock)
                        self.handles.append(self.blockObserver)
                        self.blockStartAddress = begin
                    except Exception:
                        self.retired = True
                        self.setRanges(uc)
                        uc.ctl_flush_tb()
                        print('* Block observer unavailable; continuing with instruction hooks.')
                        continue
                if plan is False:
                    del self.spans[begin]
                    for key in tuple(self.plans):
                        if key[0] == begin:
                            self.plans[key] = -57
                elif isinstance(plan, int):
                    del self.spans[plan]
                elif plan is not None:
                    self.spans[begin] = plan
                    self.planBranchArms(uc, begin, plan)
                try:
                    self.setRanges(uc)
                    uc.ctl_flush_tb()
                except Exception:
                    self.spans.clear()
                    self.retired = True
                    self.setRanges(uc)
                    uc.ctl_flush_tb()
                    print('* Range update failed; restored instruction hooks for this run.')
                if plan is not None:
                    self.rebuilds += 1
        finally:
            if self.pending is not None and not getattr(uc, 'beastHostFaulted', False):
                self.settle(uc.reg_read(self.ip))
            self.request = self.thread = None
            self.inSlice = False

    def close(self, uc):
        if getattr(uc, 'beastHybridHooks', None) is not self:
            return
        while self.rangeHandles:
            uc.hook_del(self.rangeHandles[-1])
            self.rangeHandles.pop()
        while self.handles:
            uc.hook_del(self.handles[-1])
            self.handles.pop()
        del uc.beastHybridHooks


    def install(self, uc, em, instruction, instructionData):
        if getattr(uc, 'beastHybridHooks', None) is not None:
            raise RuntimeError('Execution hooks are already installed on this engine')
        from bisect import bisect_left, bisect_right
        self.left, self.right = bisect_left, bisect_right
        self.ip = UC_X86_REG_EIP if em.arch == 32 else UC_X86_REG_RIP
        self.em, self.instruction, self.data = em, instruction, instructionData
        self.loopDecoder = Cs(CS_ARCH_X86, CS_MODE_64 if em.arch == 64 else CS_MODE_32)
        self.loopDecoder.detail = True
        names = ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'esp', 'ebp') if em.arch == 32 else ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rsp', 'rbp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
        self.loopWordRegs = {name: globals()['UC_X86_REG_' + name.upper()] for name in names}
        self.loopCountRegs = self.loopWordRegs.copy()
        self.loopRegisterOwners = {}
        for owner in names:
            stem = owner[1:] if owner[0] in ('e', 'r') and not owner[1:].isdigit() else owner
            if stem in ('ax', 'bx', 'cx', 'dx'):
                aliases = (stem, stem[0] + 'l', stem[0] + 'h')
            elif stem in ('si', 'di', 'sp', 'bp'):
                aliases = (stem, stem + 'l')
            else:
                aliases = (stem + 'w', stem + 'b')
            dword = stem + 'd' if stem.startswith('r') else 'e' + stem
            for alias in (owner, dword) + aliases:
                self.loopRegisterOwners[alias] = owner
            self.loopCountRegs[dword] = globals()['UC_X86_REG_' + dword.upper()]
        self.loopWriteWindow = None
        self.loopVisits = {}
        self.loopHead = self.loopPlan = None
        self.loopNextCheck = self.loopInstructions = self.loopBursts = 0
        self.loopNativeTime = self.loopSwitchTime = self.loopCheckTime = self.ordinaryTime = 0.0
        self.writeLoopInstructions = self.writeLoopBursts = 0
        self.guardReadBursts = 0
        self.guardReadOperands = 0
        self.pointerLoopInstructions = self.pointerLoopBursts = 0
        from time import perf_counter
        self.progress = getattr(uc, 'beastProgress', None)
        if self.progress is None:
            self.progress = uc.beastProgress = ExecutionProgress(em, perf_counter)
        self.progressClock = self.progress.clock
        self.progressStart = self.progressClock()
        self.nextProgress = self.progressStart + 15
        self.progressCounter = 0
        self.blockObserver = None
        self.names = type(self).names
        self.registers = type(self).registers
        if instructionData is None and not em.codeCoverage:
            self.minimum = 4
            if callable(getattr(uc, '_do_reg_read_batch', None)):
                self.batchDebugRegisters = RegisterReadBuffer((UC_X86_REG_EFLAGS, UC_X86_REG_DR7), 64)
            self.names = self.names.union(('rol', 'ror', 'shl', 'shr', 'sar', 'movzx', 'movsx', 'adc', 'sbb', 'xchg', 'bswap', 'lea'))
            self.registers = self.registers.union((
                'al', 'ah', 'bl', 'bh', 'cl', 'ch', 'dl', 'dh',
                'ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp'))
            if em.arch == 64:
                self.registers = self.registers.union(('sil', 'dil', 'bpl', 'spl'),
                    ('r%d%s' % (n, suffix) for n in range(8, 16) for suffix in ('b', 'w')))
            if peDiagnostics.current() is not None:
                print('* register batching enabled')

        self.imageStart = self.imageEnd = 0
        main = peDict.get('main')
        self.sections = ()
        if main is not None and getattr(main,'pe',None) is not None:
            self.imageStart = int(main.emBase)
            self.imageEnd = self.imageStart + int(main.pe.OPTIONAL_HEADER.SizeOfImage)
            self.sections = tuple((self.imageStart+int(s.VirtualAddress), self.imageStart+int(s.VirtualAddress)+max(int(s.Misc_VirtualSize),int(s.SizeOfRawData))) for s in main.pe.sections if s.Characteristics & 0x20000000)
        limit = 1 << em.arch
        self.sections = tuple((a,min(b,self.imageEnd,limit)) for a,b in self.sections if 0 <= a < min(b,self.imageEnd,limit))
        self.guestDllSections = self.guestDllCode(uc, main, limit) if isinstance(self, HybridCoverageHooks) else ()
        self.sections += self.guestDllSections
        self.dllMappingChanged = False
        self.blockRegionStart = min((lo for lo, hi in self.sections), default=self.imageStart)
        self.blockRegionEnd = max((hi for lo, hi in self.sections), default=self.imageEnd)
        self.decoder = Cs(CS_ARCH_X86,CS_MODE_64 if em.arch == 64 else CS_MODE_32)
        try:
            dispatch = em.codeReturnDispatch[em.arch]
        except (AttributeError, KeyError):
            dispatch = HookReturnDispatch(em)
        self.fixed = {a for a in dispatch if 0 <= a < (1 << em.arch)}
        self.retired = not callable(getattr(uc,'ctl_flush_tb',None))
        try:
            if instructionData is None and not em.codeCoverage and not self.retired and not isinstance(self, HybridCoverageHooks):
                self.discoveringBlocks = True
            else:
                self.blockObserver = uc.hook_add(UC_HOOK_BLOCK,self.enterBlock)
                self.handles.append(self.blockObserver)
            self.installFixed(uc)
            self.setRanges(uc)
            uc.beastHybridHooks = self
        except BaseException:
            for h in reversed(self.rangeHandles):
                uc.hook_del(h)
            self.rangeHandles.clear()
            for h in reversed(self.handles):
                uc.hook_del(h)
            self.handles.clear()
            raise

    def beforeReplay(self, uc):
        if peDiagnostics.current() is not None:
            print(f"* counted-loop instructions={self.loopInstructions}; native runs={self.loopBursts}")
            print(f"* read bursts={self.guardReadBursts}; guest read operands in those bursts={self.guardReadOperands}")
            print(f"* pointer-loop instructions={self.pointerLoopInstructions}; pointer bursts={self.pointerLoopBursts}")
            print(f"* with ordinary hooks={max(0.0, self.ordinaryTime - self.loopCheckTime):.3f} s; loop validation={self.loopCheckTime:.3f} s; burst setup/restore={self.loopSwitchTime:.3f} s; inside Unicorn bursts={self.loopNativeTime:.3f} s; buffer-write instructions={self.writeLoopInstructions}; buffer-write bursts={self.writeLoopBursts}")
        if self.spans or self.discoveringBlocks:
            if self.discoveringBlocks:
                self.plans.clear()
                self.discoveringBlocks = False
            self.spans.clear()
            self.setRanges(uc)
            uc.ctl_flush_tb()
        self.retired = True



class HybridCoverageHooks(HybridExecutionHooks):
    providesInstructionCount = True

    def __init__(self):
        super().__init__()
        self.coldPages = {}
        self.coldBlock = False
        self.fallbackSpans = {}
        self.fallbackRoute = None
        self.coldVisits = self.coldPromotions = 0
        self.lastDiscovery = self.discoveryStreak = 0
        self.preciseRanges = []
        self.rangePages = {}
        self.layouts = {}
        self.pendingBranch = None
        self.replayBatched = self.replayBlocks = 0
        self.rangeRequests = 0
        self.coveredEnd = self.skipFrom = self.skipTo = 0
        self.coveredCallbacks = self.primaryCoveredCallbacks = 0
        self.coveredBlocks = {}
        self.coveredCacheBytes = 0
        self.coveredBlockLimit = 200000
        self.coveredCandidates = {}
        self.branchSites = {}
        self.hotPrefixes = {}
        self.prefixAddresses = ()
        self.prefixChanges = 0
        self.prefixPages = frozenset()
        self.prefixEnds = {}
        self.prefixBlockEnds = {}
        self.snapshotRegs = None
        self.pendingMemorySites = ()
        self.registerJumps = 0
        self.callReturnSites = {}
        self.nativeTransfers = 0
        self.decodedBlocks = {}
        self.blockDecodeMisses = self.blockDecodeHits = 0
        self.chainHeadRejects = 0
        self.mixedSites = {}
        self.registerValidators = {}
        self.checkMixed = None
        self.mixedRuns = 0
        self.nativeBranches = 0
        self.shortBranchHeads = 0
        self.shortHeads = {}
        self.shortHeadHits = 0
        self.blockObservers = None
        self.readTransfer = None
        self.transferRegisters = {}
        self.primaryTransfers = (0, 0)
        self.internalCalls = 0
        self.internalReturns = 0
        self.blockRoutes = {}
        self.ordinaryPlans = {}
        self.ordinaryPlanPages = {}
        self.directChains = {}
        self.activeChain = None
        self.pendingChainHead = None
        self.chainFallsThrough = {}
        self.chainHeadMisses = {}
        self.chainGate = None
        self.chainState = None
        self.primaryPrefixSkips = 0
        self.chainRuns = self.chainBlocks = self.chainInstructions = 0
        self.primaryChains = (0, 0, 0)
        self.exactObserverMode = False
        self.wow64Precise = False
        self.refreshObserverBlocks = False
        self.observerRangeStart = None
        self.countPlans = {}
        self.mixedBlocksRun = self.mixedInstructions = 0
        self.mixedEventHandoffs = self.mixedStoreHandoffs = 0
        self.singleAccessSites = {}
        self.singleAccessCounts = 0
        self.ordinaryPages = None
        self.activeCount = None
        self.nativeCounted = self.countHandoffs = 0
        self.countEnabled = False
        self.pairPlans = {}
        self.pairSeeds = {}
        self.activePair = None
        self.pairedBlocks = 0
        self.repeatPairReady = False
        self.repeatLimit = 32
        self.repeatActive = False
        self.countByteLimit = 64
        self.beginCount = self.beginWideCount = self.beginPreparedCount = None
        self.primaryCoverageCount = 0
        self.conditionalRuns = self.conditionalBlocks = self.conditionalExits = 0
        self.routeHits = 0
        self.profileEntryTime = 0.0

    def cacheCoveredRun(self, block, raw, starts, end, memorySites):
        # A store already ends each decoded run. Start a fresh byte/debug check
        # after a read when several arithmetic instructions precede the next access.
        cuts = [0]
        if self.checkMixed is not None and end - starts[0] <= 64 and len(memorySites) > 1:
            previous = -1
            anchors = set(memorySites)
            for index, pc in enumerate(starts):
                if pc in anchors:
                    if previous >= 0 and index - previous >= 4:
                        cuts.append(previous + 1)
                    previous = index
        cuts.append(len(starts))
        for lo, hi in zip(cuts, cuts[1:]):
            first = starts[lo]
            stop = starts[hi] if hi < len(starts) else end
            anchors = frozenset(pc for pc in memorySites if first <= pc < stop)
            plan = tuple(starts[lo:hi]), stop, raw[first - block:stop - block], anchors
            self.coveredCandidates[first] = plan
            if self.checkMixed is not None and 0 < len(anchors) < hi - lo and stop - first <= 64:
                reader = self.chainGate.mixedSite(first, stop - first, UC_X86_REG_EFLAGS, UC_X86_REG_DR7)
                counted = None
                if self.countEnabled and not self.em.codeCoverage:
                    mask = sum(1 << (pc - first) for pc in starts[lo:hi] if pc not in anchors)
                    counted = self.chainGate.countedAccess(reader, plan[2], mask)
                self.mixedSites[first] = plan, reader, min(anchors), counted

    def decodeBlock(self, raw):
        if len(raw) > 256:
            return self.decoder.disasm_lite(raw, 0)
        rows = self.decodedBlocks.get(raw)
        if rows is None:
            rows = peDiagnostics.decodeShortBlock(self.decoder, raw)
            if len(self.decodedBlocks) >= 256:
                self.decodedBlocks.clear()
            self.decodedBlocks[raw] = rows
            self.blockDecodeMisses += 1
        else:
            self.blockDecodeHits += 1
        return rows

    def instructionAccess(self, name, operands, covered, data):
        if name == 'nop' or (not operands and name in self.flagOps):
            return 0
        if name in ('shld', 'shrd'):
            parts = operands.split(', ')
            if len(parts) != 3:
                return None
            dest, source, count = parts
            if dest not in self.registers or source not in self.registers:
                return None
            if count != 'cl':
                try:
                    int(count, 0)
                except ValueError:
                    return None
            return 0
        if covered and name in ('pushfd', 'pushfq') and not operands:
            return 2
        if covered and name == 'push' and operands not in self.registers:
            try:
                int(operands, 0)
            except ValueError:
                return None
            return 2
        if covered and name in ('push', 'pop') and operands in self.registers:
            return 2 if name == 'push' else 1
        if name not in self.names:
            return None
        parts = operands.split(', ')
        first = parts[0]
        if first not in self.registers:
            if not covered or len(parts) != 2 or not first.endswith(']') or '[' not in first or data == b'\x00\x00' or name not in ('mov', 'add', 'sub', 'and', 'or', 'xor', 'cmp', 'test'):
                return None
            access = 1 if name in ('cmp', 'test') else 2
        elif len(parts) == 1:
            return 0
        elif name == 'lea':
            return 0 if len(parts) == 2 and '[' in parts[1] and parts[1].endswith(']') else None
        elif len(parts) == 2 and '[' in parts[1]:
            if covered and parts[1].endswith(']') and name in ('mov', 'movsx', 'movsxd', 'movzx', 'imul', 'add', 'sub', 'xor', 'and', 'or', 'cmp', 'test', 'adc', 'sbb'):
                return 1
            return None
        elif len(parts) == 2 or (name == 'imul' and len(parts) == 3 and parts[1] in self.registers):
            access = 0
        else:
            return None
        if parts[-1] not in self.registers:
            try:
                int(parts[-1], 0)
            except ValueError:
                return None
        return access

    def ordinaryTransferRange(self, uc, start, end):
        if not 0 <= start < end <= 1 << self.em.arch:
            return False
        pages = self.ordinaryPages
        page = start >> 12
        wholePage = pages is not None and page == (end - 1) >> 12
        if wholePage and page in pages:
            return True
        hostRanges = getattr(uc, 'beastHostRanges', None)
        if hostRanges is None:
            return False
        if wholePage:
            lo = page << 12
            hi = lo + 4096
            if not self.countedLoopTouchesDevice(uc, lo, hi) and all(
                    a >= hi or b <= lo for a, b in hostRanges):
                # SectionUc invalidates these entries before any new device or
                # host mapping. Guest code bytes and debug state are checked live.
                if len(pages) >= 4096:
                    pages.clear()
                pages.add(page)
                return True
        if self.countedLoopTouchesDevice(uc, start, end):
            return False
        for lo, hi in hostRanges:
            if start < hi and lo < end:
                return False
        return True

    def profileShape(self, uc, address, size):
        end = address + size
        if size < 1 or size > 256 or not self.imageStart <= address < end <= self.imageEnd or address >> 12 != (end - 1) >> 12:
            return 'unclassified', 'other'
        if self.countedLoopTouchesDevice(uc, address, end) or any(lo < end and address < hi for lo, hi in getattr(uc, 'beastHostRanges', ())):
            return 'unclassified', 'other'
        try:
            raw = bytes(mem_read_fast(uc, address, size))
        except UcError:
            return 'unclassified', 'other'
        shape = self.profileLayouts.get(raw)
        if shape is None:
            count = stop = 0
            ending = 'other'
            for offset, width, name, operands in self.decoder.disasm_lite(raw, 0):
                count += 1
                stop = offset + width
                ending = name
            if stop != size:
                return 'unclassified', 'other'
            if ending in self.directConditions or ending in ('loop', 'loope', 'loopne', 'jcxz', 'jecxz', 'jrcxz'):
                ending = 'conditional'
            elif ending not in ('call', 'ret', 'jmp'):
                ending = 'other'
            length = str(count) if count < 3 else ('3-4' if count < 5 else '5+')
            shape = length, ending
            if len(self.profileLayouts) >= 4096:
                self.profileLayouts.clear()
            self.profileLayouts[raw] = shape
        return shape


    def findDirectChain(self, uc, address, raw, conditionalHead=False):
        if self.chainState is None or (not conditionalHead and address in self.directChains):
            return False
        shortJump = len(raw) >= 2 and raw[-2] == 0xeb and raw[-1] < 128
        nearJump = len(raw) >= 5 and raw[-5] == 0xe9 and raw[-1] == 0
        if not conditionalHead and not shortJump and not nearJump:
            shortCondition = len(raw) >= 2 and 0x70 <= raw[-2] <= 0x7f and 0 < raw[-1] < 128
            nearCondition = len(raw) >= 6 and raw[-6] == 0x0f and 0x80 <= raw[-5] <= 0x8f and raw[-1] == 0
            if (shortCondition or nearCondition) and len(raw) <= 256 and not self.em.restartCCInProgress:
                # Defer lookahead until the block is entered again.
                if len(self.directChains) >= 8192:
                    self.directChains.clear()
                    self.chainFallsThrough.clear()
                    self.chainHeadMisses.clear()
                self.directChains[address] = raw
            return False
        if len(self.directChains) >= 8192:
            self.directChains.clear()
            self.chainFallsThrough.clear()
            self.chainHeadMisses.clear()
        self.directChains[address] = False
        limit = min((address | 4095) + 1, address + 2048, next((hi for lo, hi in self.mutable if lo <= address < hi), address))
        if limit - address < 16 or len(raw) > 256:
            return False
        code = None
        data = raw
        alternateExits = {}
        rows = self.decodeBlock(data)
        blocks = []
        starts = []
        head = address
        for _ in range(64):
            branch = None
            pcs = []
            for off, width, name, operands in rows:
                pc = head + off
                ins = data[off:off + width]
                if conditionalHead and name in self.directConditions:
                    short = width == 2 and 0x70 <= ins[0] <= 0x7f
                    near = width == 6 and ins[0] == 0x0f and 0x80 <= ins[1] <= 0x8f
                    if short or near:
                        stop = pc + width
                        target = stop + int.from_bytes(ins[1 if short else 2:], 'little', signed=True)
                        if stop < target < limit:
                            followsFallthrough = self.chainFallsThrough.get(head, False)
                            branch = stop, stop if followsFallthrough else target
                            alternateExits[stop] = target if followsFallthrough else stop
                            pcs.append(pc)
                    break
                if name == 'jmp' and ((width == 2 and ins[0] == 0xeb) or (width == 5 and ins[0] == 0xe9)):
                    delta = int.from_bytes(ins[1:], 'little', signed=True)
                    target = pc + width + delta
                    if delta >= 0 and target < limit:
                        branch = pc + width, target
                        pcs.append(pc)
                    break
                if name not in ('add', 'sub', 'xor', 'and', 'or', 'inc', 'dec', 'cmp', 'test', 'mov', 'not', 'neg', 'nop') or (name == 'nop' and ins != b'\x90') or self.instructionAccess(name, operands, False, ins) != 0 or len(pcs) >= 32:
                    break
                prefix = 0
                while prefix < width and (ins[prefix] == 0x66 or (self.em.arch == 64 and 0x40 <= ins[prefix] <= 0x4f)):
                    prefix += 1
                if prefix == width or ins[prefix] in (0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x67, 0xf0, 0xf2, 0xf3):
                    break
                pcs.append(pc)
            if branch is None or (not blocks and branch[0] != address + len(raw)):
                if not blocks:
                    self.chainHeadRejects += 1
                break
            if code is None:
                if not self.ordinaryTransferRange(uc, address, limit):
                    return False
                try:
                    code = bytes(mem_read_fast(uc, address, limit - address))
                except UcError:
                    return False
                if code[:len(raw)] != raw:
                    return False
            blocks.append((tuple(pcs), branch[0]))
            starts.extend(pcs)
            head = branch[1]
            offset = head - address
            data = code[offset:offset + 256]
            rows = self.decoder.disasm_lite(data, 0)
        if len(blocks) < 4 or not any(lo <= address and head <= hi + 1 and perms & 4 for lo, hi, perms in uc.mem_regions()):
            return False
        # Keep all possible branch destinations within the checked page. Only
        # the predicted instruction bytes belong to the execution-time snapshot.
        extent = max(head, max(alternateExits.values(), default=head))
        plan = head, code[:head - address], tuple(blocks), tuple(starts), self.chainGate.blockBounds(blocks), alternateExits, extent
        self.directChains[address] = plan
        return self.startDirectChain(uc, address, len(raw), plan)

    def startDirectChain(self, uc, address, size, plan):
        end, raw, blocks, starts, bounds, alternateExits, extent = plan
        em = self.em
        if not self.inSlice or self.retired or self.blockObserver is None or self.blockObserver != self.chainGate.blockHandle or size != blocks[0][1] - address:
            return False
        if alternateExits:
            if self.pendingChainHead is not None:
                self.pendingChainHead = None
            # First visits must save alternative CPU/stack snapshots at the actual branch.
            if em.restartCCInProgress or (em.codeCoverage and
                    (not traversedAdds.issuperset(starts) or not coverageLiveAdds.isdisjoint(starts))):
                return False
        if address <= self.until < extent or not self.canBatch(uc, self.thread, starts, extent):
            return False
        if em.restartCCInProgress and em.StopExecutingAfterTraversed and not traversedAdds.isdisjoint(starts):
            return False
        if getattr(em, 'handling_exception', False) or getattr(self.thread, 'exceptionStack', ()) or getattr(self.thread, 'suspendCount', 0):
            return False
        if (em.breakOutOfLoops or em.loopBreakHotkey) and any(address < state['start'] < extent or address <= state['end'] < extent for state in em.loopStates.values()):
            return False
        guard = getattr(em, 'guard_page_addr', None)
        if (guard is not None and guard < extent and address < guard + 4096) or self.countedLoopTouchesDevice(uc, address, extent) or any(lo < extent and address < hi for lo, hi in getattr(uc, 'beastHostRanges', ())):
            return False
        dispatch = em.codeReturnDispatch[em.arch]
        if end in runtimeThunkNames or end in dispatch or end in (EXTRA_ADDR, ourAutomaticEnd, 0x1000) or (dispatch and any(pc in dispatch for pc in starts)) or (address <= 0x5000 <= end):
            return False
        if alternateExits and any(target in runtimeThunkNames or target in dispatch or target in (EXTRA_ADDR, ourAutomaticEnd, 0x1000, 0x5000)
                                  for target in alternateExits.values()):
            return False
        observers = getattr(uc, 'beastLoopObservers', None)
        if observers is None:
            return False
        if uc.reg_read(UC_X86_REG_CR0) & 0x80000000:
            return False
        if em.arch == 32:
            if uc.reg_read(UC_X86_REG_EFLAGS) & (1 << 17):
                return False
            selector = uc.reg_read(UC_X86_REG_CS)
            if selector:
                _, table, limit, _ = uc.reg_read(UC_X86_REG_GDTR)
                offset = selector & ~7
                if selector & 4 or offset + 7 > limit or self.countedLoopTouchesDevice(uc, table + offset, table + offset + 8):
                    return False
                try:
                    desc = bytes(uc.mem_read(table + offset, 8))
                except UcError:
                    return False
                if desc[2:5] != bytes(3) or desc[7] or desc[:2] != b'\xff\xff' or desc[6] & 0xcf != 0xcf or desc[5] & 0x98 != 0x98:
                    return False
        for handle, (kind, callback, lo, hi) in observers.items():
            if handle == self.blockObserver or handle in self.handles or handle in self.rangeHandles:
                continue
            if kind & (UC_HOOK_EDGE_GENERATED | UC_HOOK_TCG_OPCODE | UC_HOOK_TLB_FILL) or (kind & (UC_HOOK_BLOCK | UC_HOOK_MEM_FETCH) and (lo > hi or (lo <= extent and address <= hi))):
                return False
        try:
            same = mem_read_fast(uc, address, end - address) == raw
        except UcError:
            same = False
        if not same:
            self.directChains.pop(address, None)
            return False
        self.activeChain = plan
        self.chainGate.state.bounds = bounds
        self.chainGate.state.entered = 1
        self.chainGate.state.count = len(blocks)
        return True

    def settleDirectChain(self, pc):
        global programCounter, lastAddress, finalAddress, usesCrtFromDll, showInstructions, bad_instruct_count
        plan = self.activeChain
        end, raw, blocks, starts, bounds, alternateExits, extent = plan
        entered = self.chainGate.state.entered
        self.chainGate.state.count = 0
        self.activeChain = None
        sites, stop = blocks[entered - 1]
        target = end if entered == len(blocks) else blocks[entered][0][0]
        alternate = alternateExits.get(stop) == pc
        if pc == target or alternate:
            n = len(sites)
        elif sites[0] <= pc < stop:
            n = self.left(sites, pc)
        else:
            raise RuntimeError(f"Direct chain stopped at unexpected PC {pc:#x} after block {sites[0]:#x}")
        count = len(starts) if entered == len(blocks) and n == len(sites) else self.left(starts, sites[0]) + n
        if not count:
            return
        covered = starts if count == len(starts) else starts[:count]
        if self.em.codeCoverage and (not traversedAdds.issuperset(covered) or not coverageLiveAdds.isdisjoint(covered)):
            for previous, previousEnd in blocks[:entered - 1]:
                self.recordCoverage(previous, len(previous), previousEnd)
            if n:
                self.recordCoverage(sites, n, stop)
        self.thread.sliceInstructions += count
        self.em.programCounter += count
        programCounter += count
        lastAddress = finalAddress = covered[-1]
        usesCrtFromDll = showInstructions = False
        bad_instruct_count = 0
        crossed = entered - 1 + int(n == len(sites))
        if crossed:
            self.em.includeJmpInCC = False
        self.chainRuns += 1
        self.chainInstructions += count
        self.chainBlocks += crossed
        if alternateExits:
            self.conditionalRuns += 1
            self.conditionalBlocks += crossed
            self.conditionalExits += int(alternate)
            head = starts[0]
            if alternate and entered == 1:
                misses = self.chainHeadMisses.get(head, 0) + 1
                if misses >= 4:
                    # The program now favors the other edge at this head.
                    # Rebuild the prediction from the observed successor.
                    self.chainFallsThrough[head] = pc == stop
                    self.directChains[head] = raw[:stop - head]
                    self.chainHeadMisses.pop(head)
                else:
                    self.chainHeadMisses[head] = misses
            elif self.chainHeadMisses:
                self.chainHeadMisses.pop(head, None)
        self.batched += count
        self.fastRuns += 1
        if self.em.restartCCInProgress:
            self.replayBatched += count


    def enterOrdinaryPlan(self, uc, address, size, plan):
        end, raw, lo, hi, nextRange, starts, first, target, condition, single, branchStarts = plan
        if stopProcess or stopProcessCC:
            width = next(self.decoder.disasm_lite(raw, address, count=1), (address, size, '', ''))[1]
            self.instruction(uc, address, width, self.data)
            return
        if single and not self.em.debug and not self.em.verbose and not self.em.timeless_debugging_stack:
            self.instruction(uc, address, size, self.data)
            return
        branch = None
        if target is not None and not self.em.loopStates and end < hi and target < hi and address >> 12 == target >> 12 and target != 0x5000 and target not in runtimeThunkNames and (target & ~0xffff) not in maps.hookPages:
            branch = first
        check = starts if branch is None else branchStarts
        if not check or address <= self.until < end or not self.canBatch(uc, self.thread, check, end):
            self.requireInstructions(uc, address, address, end, lo, hi)
            return
        if self.em.restartCCInProgress and self.em.StopExecutingAfterTraversed and not traversedAdds.isdisjoint(check):
            rejoin = next(pc for pc in check if pc in traversedAdds)
            firstPrecise = rejoin if self.left(check, rejoin) >= 3 else address
            self.requireInstructions(uc, address, firstPrecise, end, lo, hi, firstPrecise == address and programCounter - restartCount <= 2 and abs(rejoin - restartAddress) <= 16)
            return
        precise = end if branch is not None else first
        if precise < end and (nextRange is None or nextRange[0] != precise or nextRange[1] < end):
            self.requireInstructions(uc, address, precise, end, lo, hi)
            return
        if (address < precise < end and size <= self.countByteLimit and self.countEnabled
                and not self.em.restartCCInProgress and self.loopVisits.get(address, False) is None
                and self.blockObservers == {self.blockObserver} and self.profileLoopReasons is None):
            if size <= 64 or (self.mixedEnabled and self.em.breakOutOfLoops and not self.em.loopBreakHotkey and ((end - 2, address) in self.em.loopStates or (end - 6, address) in self.em.loopStates)):
                self.request = address, address, precise
                uc.emu_stop()
                return
        if starts:
            self.pendingMemorySites = ()
            self.pending = starts
            self.pendingEnd = first
        if branch is not None:
            self.pendingBranch = (branch, end, target, condition, uc)


    def finishProfileBlock(self, now):
        if self.profileCurrent is not None:
            self.profileCurrent[0] += max(0.0, now - self.profileStart - (self.loopCheckTime - self.profileCheckStart))
            self.profileCurrent = None

    def profileBlock(self, uc, address, size, data):
        if self.profileLoopReasons is None or not self.inSlice or self.em.restartCCInProgress:
            return HybridCoverageHooks.enterBlock(self, uc, address, size, data)
        now = self.progressClock()
        self.finishProfileBlock(now)
        row = self.profileBlocks.get(address)
        if row is None:
            if len(self.profileBlocks) < 32768:
                row = self.profileBlocks[address] = [0.0, 0, 0, 0]
            else:
                row = self.profileOverflow
        self.profileStart = now
        self.profileCheckStart = self.loopCheckTime
        self.profileCurrent = row
        row[1] += 1
        shape = self.profileShape(uc, address, size)
        bucket = self.profileShapes.get(shape)
        if bucket is None:
            bucket = self.profileShapes[shape] = [0, 0.0]
        bucket[0] += 1
        entryStart = self.progressClock()
        try:
            HybridCoverageHooks.enterBlock(self, uc, address, size, data)
        finally:
            elapsed = self.progressClock() - entryStart
            self.profileEntryTime += elapsed
            bucket[1] += elapsed
        if self.request is not None and len(self.request) == 3 and self.request[1] == 'counted-loop':
            row[3] += 1

    def profileInstruction(self, uc, address, size, data):
        if self.profileCurrent is not None:
            self.profileCurrent[2] += 1
        return self.profileHandler(uc, address, size, data)

    def reportProfileBlocks(self):
        ordinary = max(0.0, self.ordinaryTime - self.loopCheckTime)
        attributed = sum(row[0] for row in self.profileBlocks.values()) + self.profileOverflow[0]
        print(f'* Ordinary execution={ordinary:.3f} s, attributed to observed blocks={attributed:.3f} s, outside observed blocks={max(0.0, ordinary - attributed):.3f} s')
        print(f'* primary block entries={sum(row[1] for row in self.profileBlocks.values()) + self.profileOverflow[1]}; inside block-entry callback={self.profileEntryTime:.3f} s')
        for (length, ending), (visits, elapsed) in sorted(self.profileShapes.items(), key=lambda item: -item[1][0]):
            print(f"*LE] instructions per block={length}; ending={ending}; primary Python block entries={visits}; inside block-entry handler={elapsed:.6f} s")
        print('*Primary ordinary execution by block (seconds, visits, full instruction callbacks, burst requests, loop recognition)')
        for pc, row in sorted(self.profileBlocks.items(), key=lambda item: item[1][0], reverse=True)[:8]:
            reason = self.profileLoopReasons.get(pc)
            if row[3]:
                detail = 'recognized loop, ordinary time between bursts'
            elif reason is not None:
                detail = f'{reason[0]} at {reason[1]:#x}'
            else:
                detail = 'no rejection recorded at this block entry'
            print(f'* {pc:#x}  {row[0]:.3f} s  visits={row[1]:,}  full={row[2]:,}  requests={row[3]:,}  {detail}')
        if self.profileOverflow[1]:
            print(f'* unlisted block entries after limit: {self.profileOverflow[0]:.3f} s')
        self.profileLoopReasons = None

    def startCoveredRun(self, uc, address, limit, plan):
        starts, end, raw, anchors = plan
        if len(starts) == 1 and (address in self.fixed or address in self.em.codeReturnDispatch[self.em.arch]):
            return False
        if end > limit or address <= self.until < end:
            return False
        if self.em.restartCCInProgress and self.em.StopExecutingAfterTraversed and not traversedAdds.isdisjoint(starts):
            return False
        if not self.ordinaryTransferRange(uc, address, end):
            return False
        mixed = self.mixedSites.get(address) if anchors and not self.em.restartCCInProgress else None
        if mixed is not None and mixed[0] is plan:
            if not self.fixed.isdisjoint(starts):
                return False
            if not self.canBatch(uc, self.thread, starts, end, debugRegistersClear=True):
                return False
            if self.countEnabled and not self.em.codeCoverage:
                if not self.chainGate.beginMixedCount(uc._uch, mixed[3]):
                    return False
            elif not self.checkMixed(uc._uch, mixed[1], raw):
                return False
            self.mixedRuns += 1
            if address < mixed[2] and address not in self.hotPrefixes:
                self.chainState.prefixStart = address
                self.chainState.prefixEnd = mixed[2]
        elif (not anchors and self.checkMixed is not None and len(raw) <= 64
              and not self.em.restartCCInProgress and self.loopVisits.get(address, 0) is None
              and address in self.blockRoutes):
            # The loop planner sets a block's visit entry to None only after 16
            # visits when it found no specialized loop. Leave cold code alone.
            # Reuse the native reader for this address and width. The helper
            # reads the current guest bytes and debug registers on every visit.
            if not self.canBatch(uc, self.thread, starts, end, debugRegistersClear=True):
                return False
            key = (address, len(raw))
            reader = self.registerValidators.get(key)
            if reader is None:
                if len(self.registerValidators) >= 1024:
                    self.registerValidators.clear()
                reader = self.chainGate.mixedSite(address, len(raw), UC_X86_REG_EFLAGS, UC_X86_REG_DR7)
                self.registerValidators[key] = reader
            if not self.checkMixed(uc._uch, reader, raw):
                return False
        else:
            if not self.canBatch(uc, self.thread, starts, end) or mem_read_fast(uc, address, end - address) != raw:
                return False
        self.pending = starts
        self.pendingEnd = end
        self.pendingMemorySites = anchors
        self.skipFrom, self.skipTo = address, end
        if self.chainState is not None and not anchors and len(starts) > 1 and address not in self.hotPrefixes:
            self.chainState.prefixStart = address
            self.chainState.prefixEnd = end
        return True

    def visitBranch(self, uc, address, size):
        global programCounter, lastAddress, finalAddress, usesCrtFromDll, showInstructions, bad_instruct_count
        data, name, target, flag, registerJump, reader = self.branchSites[address]
        em = self.em
        end = address + size
        if len(data) != size or (em.codeCoverage and (address not in traversedAdds or address in coverageLiveAdds)) or not self.inSlice or self.retired or em.restartCCInProgress:
            return False
        if address in self.fixed or address in em.codeReturnDispatch[em.arch]:
            return False
        if not self.ordinaryTransferRange(uc, address, end):
            return False
        if reader is None and self.readTransfer is not None and size <= 5:
            reader = self.chainGate.transferSite(address, data, 'call-reg' if registerJump else 'call', target, UC_X86_REG_EFLAGS, UC_X86_REG_DR7, em.arch // 8)
            self.branchSites[address] = data, name, target, flag, registerJump, reader
        native = reader is not None
        if native and not self.readTransfer(uc._uch, reader):
            return False
        if registerJump:
            target = reader.target if native else int(uc.reg_read(target))
            if not self.imageStart <= target < self.imageEnd:
                return False
        if target == 0x5000 or target in runtimeThunkNames or (target & ~0xffff) in maps.hookPages or not self.canBatch(uc, self.thread, (address,), end, debugRegistersClear=native):
            return False
        if native:
            self.nativeBranches += 1
        elif mem_read_fast(uc, address, size) != data:
            return False
        if registerJump:
            self.registerJumps += 1
        self.thread.sliceInstructions += 1
        programCounter += 1
        self.em.programCounter += 1
        lastAddress = finalAddress = address
        usesCrtFromDll = showInstructions = False
        bad_instruct_count = 0
        if (em.breakOutOfLoops or em.loopBreakHotkey) and (
                target <= address or (em.loopStates and self.branchNeedsLoopCheck(address, target))):
            breakLoop2(uc, em, flag, name, address, size, target, data, reader.value[0] if native else None)
        self.em.includeJmpInCC = False
        return True

    def enterPrefix(self, uc, address, end):
        index = self.left(self.prefixAddresses, address)
        if index and self.prefixEnds[self.prefixAddresses[index - 1]] > address:
            index -= 1
        if index == len(self.prefixAddresses) or self.prefixAddresses[index] >= end:
            return False
        owner = self.prefixAddresses[index]
        nextStart = self.prefixAddresses[index + 1] if index + 1 < len(self.prefixAddresses) else end
        if owner == address and self.inSlice and nextStart >= end and any(lo <= address and end <= hi for lo, hi in self.preciseRanges):
            if self.startCoveredRun(uc, address, end, self.hotPrefixes[owner]):
                if len(self.blockRoutes) < 4096:
                    self.blockRoutes[address] = end, self.hotPrefixes[owner], None
                self.coveredEnd = end
                return True
        self.request = address, 'restore', owner
        uc.emu_stop()
        return True

    def install(self, uc, em, instruction, instructionData):
        limit = getattr(em, 'blockCacheLimit', 200000)
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ValueError('block_cache_limit must be a positive integer')
        self.coveredBlockLimit = limit
        self.blockObservers = getattr(uc, 'beastBlockObservers', None)
        if hasattr(uc, 'createDirectChainGate'):
            self.chainGate = uc.createDirectChainGate()
            if self.chainGate is not None and self.chainGate.library is not None:
                self.chainState = self.chainGate.state
                self.readTransfer = getattr(self.chainGate, 'readTransfer', None)
                self.checkMixed = getattr(self.chainGate, 'checkMixed', None)
                self.repeatPairReady = hasattr(self.chainGate.library, 'beastSupportsPairRepeat')
        if instructionData is None:
            self.fallbackRoute = getattr(self.chainGate, 'fallbackRoute', None)
            if self.fallbackRoute is not None:
                self.chainGate.ordinaryCallback = peDiagnostics.callback('precise instruction routing', instruction)
        self.countEnabled = (instructionData is None and
                             self.checkMixed is not None and getattr(self.chainGate, 'beginCount', None) is not None)
        self.mixedEnabled = (self.countEnabled and getattr(uc, 'beastObserveMixed', False) and
                             hasattr(self.chainGate, 'installGuardRead'))
        if self.countEnabled:
            self.beginCount = self.chainGate.beginCount
            self.beginPreparedCount = self.chainGate.beginPrepared
            self.beginWideCount = getattr(self.chainGate, 'beginWideCount', None)
            self.countByteLimit = 256 if self.beginWideCount is not None else 64
            self.memoryHook = hook_mem_access if getattr(uc, 'beastStandardMemory', False) else None
            self.cpu = uc
            self.ordinaryPages = getattr(uc, 'beastOrdinaryPages', None)
        writeCounts = getattr(uc, 'beastOrdinaryWriteCounts', None)
        if writeCounts is not None and self.countEnabled:
            from ctypes import c_void_p, cast
            writeCounts.controller = self
            writeCounts.state = cast(self.chainGate.statePointer, c_void_p)
        from .nativeLoop import NativeLoopStep
        self.nativeLoopStep = NativeLoopStep(self.chainGate, em) if self.chainState is not None else None
        if self.chainState is not None:
            from .nativeLoop import createBatchStateGuard
            self.batchStateClear = createBatchStateGuard()
        self.profileLoopReasons = None
        self.profileCurrent = None
        super().install(uc, em, instruction, instructionData)
        if self.chainState is not None:
            if peDiagnostics.current() is not None:
                print("* Native batch state check", "ready" if self.batchStateClear is not None else "unavailable", flush=True)
                print("* Native direct-chain helper ready", flush=True)
                print("* Native transfer reader", "ready" if self.readTransfer is not None else "unavailable; using Python transfer checks", flush=True)
        else:
            reason = self.chainGate.status if self.chainGate is not None else ("directChain.py unavailable" if hasattr(uc, 'createDirectChainGate') else "engine has no direct-chain hook support")
            if peDiagnostics.current() is not None:
                print(f"* Native direct-chain helper unavailable ({reason}). Using ordinary instruction hooks.", flush=True)
        if self.countEnabled:
            if self.mixedEnabled and self.memoryHook is not None:
                uc.enableNativeReads(self, hook_mem_access, em)
            if peDiagnostics.current() is not None:
                print("* Native instruction counting ready", flush=True)
            if self.mixedEnabled:
                if peDiagnostics.current() is not None:
                    print("* Native mixed blocks ready", flush=True)
        elif not em.codeCoverage:
            print("Using ordinary hybrid instruction checks", flush=True)
        if callable(getattr(uc, '_do_reg_read_batch', None)):
            self.registerNames = ('eax', 'ebx', 'ecx', 'edx', 'edi', 'esi', 'esp', 'ebp', 'eflags') if em.arch == 32 else ('rax', 'rbx', 'rcx', 'rdx', 'rdi', 'rsi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rsp', 'rbp', 'eflags')
            self.snapshotRegs = RegisterReadBuffer(tuple(globals()['UC_X86_REG_' + name.upper()] for name in self.registerNames), 64)
            self.batchDebugRegisters = RegisterReadBuffer((UC_X86_REG_EFLAGS, UC_X86_REG_DR7), 64)
        self.names = self.names.union(('cmov' + name[1:] for name in self.directConditions), ('set' + name[1:] for name in self.directConditions))
        self.names = self.names.union(('sal', 'rcl', 'rcr', 'bt', 'btc', 'btr', 'bts', 'bsf', 'bsr', 'xadd', 'mul', 'imul', 'movsxd'))
        self.flagOps = frozenset(('clc', 'stc', 'cmc', 'cld', 'std', 'cbw', 'cwde', 'cdqe', 'cwd', 'cdq', 'cqo'))
        if em.arch == 32:
            self.flagOps = self.flagOps.union(('lahf', 'sahf'))
        self.names = self.names.union(('rol', 'ror', 'shl', 'shr', 'sar', 'movzx', 'movsx', 'adc', 'sbb', 'xchg', 'bswap', 'lea'))
        self.registers = self.registers.union(('al', 'ah', 'bl', 'bh', 'cl', 'ch', 'dl', 'dh', 'ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp'))
        if em.arch == 64:
            self.registers = self.registers.union(('sil', 'dil', 'bpl', 'spl'), ('r%d%s' % (n, suffix) for n in range(8, 16) for suffix in ('b', 'w')))

    def beforeReplay(self, uc):
        
        _showHybridStats = False

        if self.profileLoopReasons is not None:
            self.reportProfileBlocks()
        if peDiagnostics.current() is not None:
            counts = getattr(uc, 'beastOrdinaryWriteCounts', None)
            if counts is not None:
                print(f"* primary ordinary writes handled in C={counts.skipped}; counted at next handoff={counts.deferred}; forwarded to Python={counts.forwarded}")
        self.primaryPrefixSkips = self.chainState.prefixSkipped if self.chainState is not None else 0
        if (peDiagnostics.current() is not None):
            print(f"short-block visits deferred={self.coldVisits}; blocks promoted={self.coldPromotions}")
        if self.em.codeCoverage:
            self.primaryCoverageCount = self.nativeCounted
            if (peDiagnostics.current() is not None):
                if peDiagnostics.current() is not None:
                    print(f"* primary previously visited instructions counted in C={self.primaryCoverageCount}")
        self.primaryChains = self.chainRuns, self.chainBlocks, self.chainInstructions
        if (peDiagnostics.current() is not None):
            if peDiagnostics.current() is not None:
                print(f"* primary direct chains={self.chainRuns}; blocks in chains={self.chainBlocks}; instructions in chains={self.chainInstructions}; ordinary prefix callbacks skipped={self.primaryPrefixSkips}")
                print(f"* primary native transfer checks={self.nativeTransfers}; short prefixes handled at block entry={self.shortHeadHits}")
                print(f"* primary native branch checks={self.nativeBranches}; short branch prefixes handled at block entry={self.shortBranchHeads}")
                print(f"* mixed-block validator={'ready' if self.checkMixed is not None else 'unavailable'}; primary mixed groups validated={self.mixedRuns}")
                print(f"* primary short block decodes={self.blockDecodeMisses}; reused decodes={self.blockDecodeHits}; chain searches rejected before lookahead={self.chainHeadRejects}")
            mixedSkips = self.chainState.mixedSkipped if self.countEnabled else 0
            if peDiagnostics.current() is not None:
                print(f"* ordinary instructions counted in C={self.nativeCounted}; mixed arithmetic callbacks counted in C={mixedSkips}; individual memory checks={self.singleAccessCounts}")
            ordinaryReads = (self.chainGate.priorReads + sum(hook.ordinaryReads for hook in self.chainGate.readCounters.values())
                             if self.mixedEnabled else 0)
            if peDiagnostics.current() is not None:
                print(f"* native mixed blocks={self.mixedBlocksRun}; instructions in mixed blocks={self.mixedInstructions}; observed memory handoffs={self.mixedEventHandoffs}; ordinary write callbacks={self.mixedStoreHandoffs}; ordinary reads handled in C={ordinaryReads}")
                print(f"* primary conditional chains={self.conditionalRuns}; blocks completed={self.conditionalBlocks}; alternate exits={self.conditionalExits}")
        self.primaryTransfers = self.internalCalls, self.internalReturns
        if (peDiagnostics.current() is not None):
            if peDiagnostics.current() is not None:
                print(f"* primary internal calls={self.internalCalls}; internal returns={self.internalReturns}")
                print(f"* primary repeat block routes={self.routeHits}")
                print(f"* primary register jumps handled={self.registerJumps}")
        self.primaryBatched = self.batched
        self.primaryCoveredCallbacks = self.coveredCallbacks
        if not self.em.codeCoverage:
            self.retired = True
            self.setRanges(uc)
            uc.ctl_flush_tb()
        if (peDiagnostics.current() is not None):
            if peDiagnostics.current() is not None:
                print(f"* counted-loop instructions={self.loopInstructions}; native runs={self.loopBursts}")
                print(f"* read bursts={self.guardReadBursts}; guest read operands in those bursts={self.guardReadOperands}")
                print(f"* pointer-loop instructions={self.pointerLoopInstructions}; pointer bursts={self.pointerLoopBursts}")
                print(f"* with ordinary hooks={max(0.0, self.ordinaryTime - self.loopCheckTime):.3f} s; loop validation={self.loopCheckTime:.3f} s; burst setup/restore={self.loopSwitchTime:.3f} s; inside Unicorn bursts={self.loopNativeTime:.3f} s; buffer-write instructions={self.writeLoopInstructions}; buffer-write bursts={self.writeLoopBursts}")
                print(f"* primary precise range requests={self.rangeRequests}; active hot block prefixes={len(self.hotPrefixes)}; prefix hook changes={self.prefixChanges}")


    def observeInstruction(self, uc, address, size, userData):
        if not self.refreshObserverBlocks:
            return self.instruction(uc, address, size, self.data)


    def setRanges(self, uc):
        observerRanges = []
        if self.exactObserverMode and self.observerRangeStart is not None:
            observerRanges = self.rangeHandles[self.observerRangeStart:]
            del self.rangeHandles[self.observerRangeStart:]
        self.observerRangeStart = None
        while self.rangeHandles:
            uc.hook_del(self.rangeHandles[-1])
            self.rangeHandles.pop()
        if self.exactObserverMode or self.wow64Precise:
            if observerRanges:
                self.rangeHandles.extend(observerRanges)
            else:
                for lo, hi in self.mutable:
                    self.addRange(uc, self.rangeHandles, lo, hi - 1, self.instruction, self.data)
            return
        self.blockRoutes.clear()
        self.ordinaryPlans.clear()
        self.ordinaryPlanPages.clear()
        ranges = self.mutable if self.retired else self.preciseRanges
        holes = []
        if not self.retired:
            for address in self.prefixAddresses:
                starts, end, raw, anchors = self.hotPrefixes[address]
                for pc, stop in zip(starts, starts[1:] + (end,)):
                    if pc not in anchors:
                        if holes and holes[-1][1] == pc:
                            holes[-1] = holes[-1][0], stop
                        else:
                            holes.append((pc, stop))
        for lo, hi in ranges:
            cursor = lo
            for start, end in holes:
                if lo <= start < hi:
                    self.addRange(uc, self.rangeHandles, cursor, start - 1, self.enterPrecise, None)
                    cursor = end
            self.addRange(uc, self.rangeHandles, cursor, hi - 1, self.enterPrecise, None)


    def requireInstructions(self, uc, address, first, end, lo, hi, shortReplay=False):
        page = first >> 12
        misses = self.rangePages.get(page, 0) + 1
        if len(self.rangePages) >= 4096 and page not in self.rangePages:
            self.rangePages.clear()
        self.rangePages[page] = misses
        prefixSkipped = self.chainState.prefixSkipped if self.chainState is not None else 0
        if self.countEnabled:
            # Preserve the density estimate when C handles a former precise callback.
            prefixSkipped += self.chainState.mixedSkipped + self.mixedInstructions
        dense = not self.em.restartCCInProgress and self.batched - self.coveredCallbacks - prefixSkipped <= 2 * (self.rangeRequests + 1)
        group = 1024 if shortReplay or misses >= 36 or (dense and misses >= 3) else (128 if misses >= 18 else 1)
        # Nearby first-visit requests can share a precise range. This only adds
        # ordinary instruction hooks; all batching admission checks still apply.
        if not self.em.restartCCInProgress and misses >= 4:
            group = max(group, 128 if misses < 8 else 1024)
        begin = max(lo, first & -group) if first == address else first
        finish = min(hi, (end + group - 1) & -group)
        self.request = address, begin, finish
        uc.emu_stop()

    def discardOrdinaryPlanPages(self, ranges):
        # Ordinary plans fit within one page. A new precise interval can change
        # their decoded prefix or next precise boundary anywhere on that page.
        # Unrelated pages keep their plans and still validate live bytes on use.
        indexed = self.ordinaryPlanPages
        for start, end in ranges:
            if start >= end or not indexed:
                continue
            first, last = start >> 12, (end - 1) >> 12
            if last - first < len(indexed):
                pages = range(first, last + 1)
            else:
                pages = [page for page in indexed if first <= page <= last]
            for page in pages:
                for address in indexed.pop(page, ()):
                    self.ordinaryPlans.pop(address, None)

    def addPreciseRange(self, uc, lo, hi):
        prefixSkipped = self.chainState.prefixSkipped if self.chainState is not None else 0
        if self.countEnabled:
            # Preserve the density estimate when C handles a former precise callback.
            prefixSkipped += self.chainState.mixedSkipped + self.mixedInstructions
        if 8 <= self.rangeRequests < 32 and len(self.rangePages) >= 6 and not self.em.restartCCInProgress and self.batched - self.coveredCallbacks - prefixSkipped <= 2 * self.rangeRequests:
            for start, end in self.mutable:
                if start <= lo < hi <= end:
                    lo, hi = start, end
                    break
        ranges = []
        uncovered = []
        cursor = lo
        for start, end in self.preciseRanges:
            if start <= hi and lo <= end:
                if cursor < start:
                    uncovered.append((cursor, start))
                cursor = max(cursor, end)
                lo, hi = min(lo, start), max(hi, end)
            else:
                ranges.append((start, end))
        if cursor < hi:
            uncovered.append((cursor, hi))
        ranges.append((lo, hi))
        ranges.sort()
        self.preciseRanges = ranges
        # Existing routes already lie inside precise ranges. Growing those
        # ranges leaves their hook layout and live execution checks intact.
        if len(self.rangeHandles) + len(uncovered) > 48 + 3 * len(self.hotPrefixes):
            while len(ranges) > 20:
                gaps = [(start - ranges[i - 1][1], i) for i, (start, end) in enumerate(ranges) if i and any(a <= ranges[i - 1][0] and end <= b for a, b in self.mutable)]
                if not gaps:
                    break
                _, i = min(gaps)
                ranges[i - 1:i + 1] = [(ranges[i - 1][0], ranges[i][1])]
            self.setRanges(uc)
            uc.ctl_flush_tb()
        else:
            self.discardOrdinaryPlanPages(uncovered)
            for start, end in uncovered:
                self.addRange(uc, self.rangeHandles, start, end - 1, self.enterPrecise, None)
            uc.ctl_flush_tb()
        self.rangeRequests += 1

    def coverageLayout(self, raw, covered=False):
        key = raw, covered
        layout = self.layouts.get(key)
        if layout is not None:
            return layout
        offsets = []
        end = 0
        single = False
        target = condition = None
        reads = False
        for offset, width, name, operands in self.decodeBlock(raw):
            if offset == 0:
                single = width == len(raw)
            if name in self.directConditions and offset + width == len(raw):
                delta = int.from_bytes(raw[offset + 1:] if width == 2 else raw[offset + 2:], 'little', signed=True)
                if ((width == 2 and 0x70 <= raw[offset] <= 0x7f) or (width == 6 and raw[offset] == 0x0f and 0x80 <= raw[offset + 1] <= 0x8f)) and delta > 0:
                    target = offset + width + delta
                    condition = name
                break
            access = self.instructionAccess(name, operands, covered, raw[offset:offset + width])
            if access is None:
                break
            if access:
                reads = access
            offsets.append(offset)
            end = offset + width
        layout = tuple(offsets), end, target, condition, reads, single
        if len(self.layouts) >= 4096:
            self.layouts.clear()
        self.layouts[key] = layout
        return layout

    def prepareCoveredBlock(self, uc, address, end):
        if self.em.restartCCInProgress and (end - address < 8 or (self.em.StopExecutingAfterTraversed and address in traversedAdds)):
            return
        if end <= address or end - address > 2048 or address >> 12 != (end - 1) >> 12:
            return
        if not self.ordinaryTransferRange(uc, address, end):
            return
        self.coveredEnd = end
        key = address, end
        seen = self.coveredBlocks.get(key, 0)
        if seen > 0:
            if self.countEnabled and (plan := self.countPlans.get(key)) and plan[-1]:
                return
            if seen <= 24 and len(self.hotPrefixes) < 12 and self.prefixChanges < 64 and address in self.coveredCandidates:
                self.coveredBlocks[key] = seen + 1
                if seen == 24:
                    starts, stop, raw, anchors = self.coveredCandidates[address]
                    if stop <= end and len(starts) - len(anchors) >= 2 and not any(address < self.hotPrefixes[p][1] and p < stop for p in self.prefixAddresses):
                        self.request = address, 'prefix', self.coveredCandidates[address]
                        uc.emu_stop()
            return
        if self.em.restartCCInProgress and self.em.StopExecutingAfterTraversed and end - address <= 64:
            return
        # Bound both entry count and admitted code bytes. Small blocks can
        # retain their plans across a larger working set without whole-cache churn.
        if (len(self.coveredBlocks) >= self.coveredBlockLimit
                or self.coveredCacheBytes + end - address > 8388608):
            self.coveredBlocks.clear()
            self.coveredCacheBytes = 0
            self.coveredCandidates.clear()
            self.fallbackSpans.clear()
            self.countPlans.clear()
            self.pairPlans.clear()
            self.pairSeeds.clear()
            self.singleAccessSites.clear()
            self.mixedSites.clear()
            self.shortHeads.clear()
            self.branchSites.clear()
        raw = bytes(mem_read_fast(uc, address, end - address))
        if self.findDirectChain(uc, address, raw):
            return
        self.coveredBlocks[key] = 1
        self.coveredCacheBytes += end - address
        firstName = None
        start = None
        starts = []
        memorySites = []
        fallbackStart = None
        fallbackStop = fallbackCount = 0
        for offset, width, name, operands in self.decodeBlock(raw):
            pc = address + offset
            if offset == 0:
                firstName = name
            if name == 'jmp' or name in self.directConditions:
                data = raw[offset:offset + width]
                target = None
                registerJump = False
                if ((width == 2 and (0x70 <= data[0] <= 0x7f or data[0] == 0xeb))
                        or (width == 6 and data[0] == 0x0f and 0x80 <= data[1] <= 0x8f)
                        or (width == 5 and data[0] == 0xe9)):
                    displacement = int.from_bytes(data[-1:] if width == 2 else data[-4:], 'little', signed=True)
                    target = (pc + width + displacement) % (1 << self.em.arch)
                elif name == 'jmp' and operands in self.loopWordRegs and ((width == 2 and data[0] == 0xff) or (self.em.arch == 64 and width == 3 and 0x40 <= data[0] <= 0x4f and data[1] == 0xff)) and (data[-1] & 0xf8) == 0xe0:
                    target = self.loopWordRegs[operands]
                    registerJump = True
                # The existing fast path accepts hexadecimal direct operands.
                # Capstone spells absolute destinations 0 through 9 in decimal.
                if target is not None and (registerJump or target >= 10):
                    self.branchSites[pc] = data, name, target, getJmpFlag(name), registerJump, None
            access = self.instructionAccess(name, operands, True, raw[offset:offset + width])
            # A hint only: these instructions still use the full ordinary hook.
            # Changed bytes may lose an acceleration opportunity, never a check.
            if self.fallbackRoute is not None and access is None and name not in self.directConditions and 'call' not in name and 'jmp' not in name and not name.startswith('ret'):
                if fallbackStart is None or pc != fallbackStop:
                    if fallbackCount >= 2 and len(self.fallbackSpans) < 8192:
                        self.fallbackSpans[fallbackStart] = fallbackStop
                    fallbackStart, fallbackCount = pc, 0
                fallbackCount += 1
                fallbackStop = pc + width
            elif fallbackCount:
                if fallbackCount >= 2 and len(self.fallbackSpans) < 8192:
                    self.fallbackSpans[fallbackStart] = fallbackStop
                fallbackStart = None
                fallbackCount = 0
            if access is not None:
                if start is None:
                    start = offset
                starts.append(pc)
                if access:
                    memorySites.append(pc)
            if (access is None or access == 2 or offset + width == len(raw)) and start is not None:
                stop = offset + width if access is not None else offset
                if len(starts) >= 2 or not memorySites:
                    self.cacheCoveredRun(address, raw, starts, address + stop, memorySites)
                elif self.countEnabled and not self.em.codeCoverage:
                    pc = starts[0]
                    data = raw[pc - address:stop]
                    site = self.chainGate.mixedSite(pc, len(data), UC_X86_REG_EFLAGS, UC_X86_REG_DR7)
                    self.singleAccessSites[pc] = (pc,), data, site
                start = None
                starts = []
                memorySites = []

        if fallbackCount >= 2 and len(self.fallbackSpans) < 8192:
            self.fallbackSpans[fallbackStart] = fallbackStop
        # Count plans are created on demand by enterBlock in both modes.
        mixed = self.mixedSites.get(address)
        if mixed is not None and mixed[0] is self.coveredCandidates.get(address):
            self.shortHeads[key] = mixed[0]
            return
        if self.blockObservers is not None and self.chainState is not None and firstName in ('add', 'sub', 'inc', 'dec', 'mov', 'xor', 'or', 'and', 'test', 'cmp'):
            head = self.coveredCandidates.get(address)
            if head and len(head[0]) == 1 and not head[3]:
                tail = raw[head[1] - address:]
                branch = self.branchSites.get(head[1])
                if (branch is not None and branch[0] == tail) or tail == b'\xc3' or (len(tail) == 3 and tail[0] == 0xc2) or (len(tail) == 5 and tail[0] == 0xe8):
                    self.shortHeads[key] = head

    def enterPrecise(self, uc, address, size, userData):
        if self.coldBlock:
            return self.instruction(uc, address, size, self.data)
        if self.activeCount is not None:
            self.finishCountPlan()
            if address == self.until:
                uc.emu_stop()
                return
        if self.activeChain is not None:
            self.settleDirectChain(address)
        if self.skipFrom <= address < self.skipTo:
            self.coveredCallbacks += 1
            if address in self.pendingMemorySites:
                self.settle(address + 1, partial=True)
            return
        if self.pending is not None or self.pendingBranch is not None:
            self.settle(address)
        if self.coveredEnd and address in self.coveredCandidates and self.startCoveredRun(uc, address, self.coveredEnd, self.coveredCandidates[address]):
            self.coveredCallbacks += 1
            if address in self.pendingMemorySites:
                self.settle(address + 1, partial=True)
            return
        if self.countEnabled and self.coveredEnd and not self.em.codeCoverage:
            single = self.singleAccessSites.get(address)
            if single and self.countSingleAccess(uc, address, size, single):
                return
        if self.branchSites and address in self.branchSites and self.visitBranch(uc, address, size):
            return
        if size in (1, 2, 3, 5):
            site = self.callReturnSites.get(address)
            if site is not False and self.visitCallReturn(uc, address, size, site):
                return
        if self.fallbackRoute is not None and self.coveredEnd:
            end = self.fallbackSpans.get(address)
            if end is not None:
                self.fallbackRoute.start = address
                self.fallbackRoute.end = min(self.coveredEnd, end)
        self.instruction(uc, address, size, self.data)


    def visitCallReturn(self, uc, address, size, site):
        global programCounter, lastAddress, finalAddress, usesCrtFromDll, showInstructions, bad_instruct_count
        em = self.em
        end = address + size
        if not self.inSlice or self.retired or not self.imageStart <= address < end <= self.imageEnd:
            return False
        if not self.ordinaryTransferRange(uc, address, end):
            return False
        fast = False
        if site and len(site) == 4 and size == len(site[0]):
            reader = site[3]
            if site[1] == 'ret' and not (getattr(uc, 'beastStandardMemory', False)
                    and not uc.beastHostRanges and getattr(uc, '_mmio_callbacks', None) == {}):
                sp = uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
                if not self.ordinaryTransferRange(uc, sp, sp + em.arch // 8):
                    return False
            fast = self.readTransfer(uc._uch, reader)
        if fast:
            kind = site[1]
            target = reader.target
        else:
            try:
                raw = mem_read_fast(uc, address, size)
            except UcError:
                return False
            if site is None or raw != site[0]:
                opcode = raw[0]
                if opcode == 0xe8 and size == 5:
                    target = (end + int.from_bytes(raw[1:], 'little', signed=True)) & ((1 << em.arch) - 1)
                    site = raw, 'call', target
                elif raw[-1] & 0xf8 == 0xd0 and ((size == 2 and opcode == 0xff) or (size == 3 and em.arch == 64 and 0x40 <= opcode <= 0x4f and raw[1] == 0xff)):
                    index = (raw[-1] & 7) + (8 if size == 3 and opcode & 1 else 0)
                    if em.arch == 32:
                        names = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
                    else:
                        names = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')
                    site = raw, 'call-reg', self.loopWordRegs[names[index]]
                elif (opcode == 0xc3 and size == 1) or (opcode == 0xc2 and size == 3):
                    site = raw, 'ret', None
                else:
                    site = False
                if len(self.callReturnSites) >= 4096 and address not in self.callReturnSites:
                    self.callReturnSites.clear()
                if site and self.readTransfer is not None:
                    operand = self.loopWordRegs['rsp' if em.arch == 64 else 'esp'] if site[1] == 'ret' else site[2]
                    reader = self.chainGate.transferSite(address, raw, site[1], operand, UC_X86_REG_EFLAGS, UC_X86_REG_DR7, em.arch // 8)
                    site += (reader,)
                self.callReturnSites[address] = site
                if site is False:
                    return False
            kind, target = site[1:3]
        try:
            dispatch = em.codeReturnDispatch[em.arch]
        except (AttributeError, KeyError):
            return False
        if address in dispatch:
            return False
        operandRegisters = None
        if not fast and kind != 'call' and self.batchDebugRegisters is not None:
            operand = target if kind == 'call-reg' else self.loopWordRegs['rsp' if em.arch == 64 else 'esp']
            operandRegisters = self.transferRegisters.get(operand)
            if operandRegisters is None:
                operandRegisters = self.transferRegisters[operand] = RegisterReadBuffer((UC_X86_REG_EFLAGS, UC_X86_REG_DR7, operand), 64)
        if not self.canBatch(uc, self.thread, (address,), end, operandRegisters, fast):
            return False
        if em.codeCoverage:
            if em.restartCCInProgress and em.StopExecutingAfterTraversed and address in traversedAdds:
                return False
            if kind != 'ret' and em.includeCallInCC and end not in coverageAdds and end not in traversedAdds and end not in skipForCoverage:
                return False
        if not fast and kind == 'ret':
            sp = operandRegisters.values[2] if operandRegisters is not None else uc.reg_read(UC_X86_REG_RSP if em.arch == 64 else UC_X86_REG_ESP)
            width = em.arch // 8
            if not self.ordinaryTransferRange(uc, sp, sp + width):
                return False
            try:
                target = int.from_bytes(mem_read_fast(uc, sp, width), 'little')
            except UcError:
                return False
        elif not fast and kind == 'call-reg':
            target = operandRegisters.values[2] if operandRegisters is not None else uc.reg_read(target)
        if not self.imageStart <= target < self.imageEnd or target in (0x1000, 0x5000, EXTRA_ADDR, ourAutomaticEnd) or target in dispatch or target in runtimeThunkNames or (target & ~0xffff) in maps.hookPages:
            return False
        if kind == 'ret' and em.loopStates and (em.breakOutOfLoops or em.loopBreakHotkey):
            for key, state in list(em.loopStates.items()):
                if state["start"] <= address <= state["end"]:
                    del em.loopStates[key]
        self.thread.sliceInstructions += 1
        programCounter += 1
        em.programCounter += 1
        lastAddress = finalAddress = address
        usesCrtFromDll = showInstructions = False
        bad_instruct_count = 0
        if em.codeCoverage and (address not in traversedAdds or address in coverageLiveAdds):
            self.recordCoverage((address,), 1, end)
        if fast:
            self.nativeTransfers += 1
        if kind == 'ret':
            self.internalReturns += 1
        else:
            self.internalCalls += 1
        return True


    def enterBlock(self, uc, address, size, userData):
        if self.refreshObserverBlocks and self.observesCodeRange(address, address):
            self.request = address, 'refresh-observer', None
            uc.emu_stop()
            return
        em = self.em
        self.coldBlock = False
        if self.activeCount is not None:
            self.finishCountPlan()
        if self.activeChain is not None:
            self.settleDirectChain(address)
        if self.pending is not None or self.pendingBranch is not None:
            self.settle(address)
        if self.skipTo and self.chainState is not None:
            self.chainState.prefixEnd = 0
        self.coveredEnd = self.skipFrom = self.skipTo = 0
        self.blocks += 1
        if em.restartCCInProgress:
            self.replayBlocks += 1
            if self.replayBlocks & 0xfff == 0:
                self.progress.checkpoint(em, address, self.progressClock())
        if self.retired or self.exactObserverMode:
            return
        nativeCode = getattr(uc, 'beastCodeContext', None)
        if nativeCode is not None or self.wow64Precise:
            wide = nativeCode is not None and nativeCode.current(uc, em)
            if self.inSlice and wide != self.wow64Precise:
                # Swap ranges outside Unicorn. Do not retire or count the
                # first instruction at the destination during this handoff.
                self.request = address, 'wow64', wide
                uc.emu_stop()
                return
            if wide:
                return
        if self.inSlice and not em.restartCCInProgress:
            # A declined loop stays declined until the visit table is cleared.
            if (address == self.loopHead or em.programCounter >= self.progressCounter
                    or self.loopVisits.get(address, False) is not None):
                if self.watchCountedLoop(uc, address):
                    return
        if self.pendingChainHead is not None:
            head, fallthrough = self.pendingChainHead
            self.pendingChainHead = None
            if address != head:
                self.chainFallsThrough[head] = address == fallthrough
        chain = self.directChains.get(address)
        if chain:
            if isinstance(chain, bytes):
                if self.inSlice and not em.restartCCInProgress and size == len(chain):
                    if address not in self.chainFallsThrough:
                        self.pendingChainHead = address, address + size
                    elif self.findDirectChain(uc, address, chain, conditionalHead=True):
                        return
            elif self.startDirectChain(uc, address, size, chain):
                return
        end = address + max(size, 1)
        route = self.blockRoutes.get(address)
        if route is not None and route[0] == end and self.inSlice:
            self.routeHits += 1
            nativePlan = route[2]
            if (nativePlan is None and self.countEnabled and
                    route[1] is None and 0 < size <= self.countByteLimit and address >> 12 == (end - 1) >> 12 and
                    (not em.restartCCInProgress or not em.StopExecutingAfterTraversed)):
                key = address, end
                nativePlan = self.countPlans.get(key)
                if nativePlan is None and key in self.coveredBlocks and self.ordinaryTransferRange(uc, address, end):
                    raw = bytes(mem_read_fast(uc, address, size))
                    self.prepareCountPlan(address, end, raw)
                    nativePlan = self.countPlans.get(key)
                self.blockRoutes[address] = end, None, nativePlan or False
            if nativePlan and ((pair := self.pairPlans.get(address)) is not None and
                    self.startCountPair(uc, address, nativePlan, pair) or self.startCountPlan(uc, address, nativePlan)):
                self.coveredEnd = end
                return
            if route[1] is not None:
                if self.startCoveredRun(uc, address, end, route[1]):
                    self.coveredEnd = end
                else:
                    self.request = address, 'restore', address
                    uc.emu_stop()
            elif not stopProcess and not stopProcessCC:
                head = self.shortHeads.get((address, end))
                # Leave room for the existing hot-prefix hooks to take over on repeat visits.
                if (head is not None and self.blockObservers is not None and len(self.blockObservers) == 1
                        and self.blockObserver in self.blockObservers
                        and (not head[3] or (not em.restartCCInProgress
                             and (len(self.hotPrefixes) >= 12 or len(head[0]) - len(head[3]) < 2)))
                        and self.startCoveredRun(uc, address, end, head)):
                    self.coveredEnd = end
                    if not head[3]:
                        self.chainState.prefixStart = address
                        self.chainState.prefixEnd = head[1]
                        if head[1] in self.branchSites:
                            self.shortBranchHeads += 1
                        else:
                            self.shortHeadHits += 1
                else:
                    self.prepareCoveredBlock(uc, address, end)
            return
        plan = self.ordinaryPlans.get(address)
        if plan is not None and size == plan[0] - address and self.inSlice and mem_read_fast(uc, address, len(plan[1])) == plan[1]:
            self.routeHits += 1
            self.enterOrdinaryPlan(uc, address, size, plan)
            return
        if self.prefixAddresses and (address >> 12 in self.prefixPages or address >> 12 != (end - 1) >> 12) and self.enterPrefix(uc, address, end):
            return
        if address >= self.blockRegionEnd or end <= self.blockRegionStart:
            return
        index = self.right(self.mutable, (address, self.blockRegionEnd)) - 1
        limit = self.mutable[index] if index >= 0 and address < self.mutable[index][1] else None
        if limit is None or end > limit[1]:
            index = max(0, index if limit is not None else index + 1)
            for position in range(index, len(self.mutable)):
                lo, hi = self.mutable[position]
                if lo >= end:
                    break
                start = max(lo, address)
                finish = min(hi, end)
                if start < finish and not any(a <= start and finish <= b for a, b in self.preciseRanges):
                    self.requireInstructions(uc, address, start, finish, lo, hi)
                    return
            return
        lo, hi = limit
        end = min(address + max(1, size), hi)
        index = self.right(self.preciseRanges, (address, hi)) - 1
        if index >= 0 and self.preciseRanges[index][0] <= address < self.preciseRanges[index][1]:
            if stopProcess or stopProcessCC:
                return
            if end > self.preciseRanges[index][1]:
                self.requireInstructions(uc, address, address, end, lo, hi)
            elif self.inSlice:
                if (not em.codeCoverage and not em.restartCCInProgress and
                        self.data is None and self.profileLoopReasons is None and
                        0 < size <= 64 and self.deferShortBlock(address)):
                    self.coldBlock = True
                    return
                self.prepareCoveredBlock(uc, address, end)
                if len(self.blockRoutes) < 4096:
                    self.blockRoutes[address] = end, None, self.countPlans.get((address, end))
            return
        nextRange = self.preciseRanges[index + 1] if index + 1 < len(self.preciseRanges) else None
        cutoff = min(end, nextRange[0]) if nextRange is not None else end
        if size <= 0 or size > 2048 or end != address + size or address >> 12 != (end - 1) >> 12 or not self.inSlice:
            self.requireInstructions(uc, address, address, end, lo, hi)
            return
        raw = bytes(mem_read_fast(uc, address, cutoff - address))
        if cutoff == end and self.findDirectChain(uc, address, raw):
            return
        offsets, length, target, condition, reads, single = self.coverageLayout(raw)
        single = single and cutoff == end and (length == size or target is not None or raw[0] in (0xe9, 0xeb) or 0x70 <= raw[0] <= 0x7f or (len(raw) == 6 and raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f))
        starts = tuple(address + item for item in offsets)
        first = address + length
        target = address + target if target is not None and cutoff == end else None
        branchStarts = starts + (first,) if target is not None else starts
        plan = (end, raw, lo, hi, nextRange, starts, first, target, condition, single, branchStarts)
        if len(self.ordinaryPlans) < 4096 or address in self.ordinaryPlans:
            if address not in self.ordinaryPlans:
                page = address >> 12
                members = self.ordinaryPlanPages.get(page)
                if members is None:
                    members = self.ordinaryPlanPages[page] = set()
                members.add(address)
            self.ordinaryPlans[address] = plan
        self.enterOrdinaryPlan(uc, address, size, plan)

    def settle(self, address, partial=False):
        global programCounter, lastAddress, finalAddress, usesCrtFromDll, showInstructions, bad_instruct_count
        starts = self.pending
        self.pending = None
        branch = self.pendingBranch
        if not partial:
            self.pendingBranch = None
        if starts:
            count = self.left(starts, address) if address < self.pendingEnd else len(starts)
            if partial:
                self.pending = starts[count:] or None
            if count:
                visited = starts if count == len(starts) else starts[:count]
                if self.em.codeCoverage:
                    self.recordCoverage(starts, count, self.pendingEnd)
                self.thread.sliceInstructions += count
                programCounter += count
                self.em.programCounter += count
                lastAddress = finalAddress = visited[-1]
                usesCrtFromDll = showInstructions = False
                bad_instruct_count = 0
                self.batched += count
                self.fastRuns += 1
                if self.em.restartCCInProgress:
                    self.replayBatched += count
        if not partial and branch is not None and address in (branch[1], branch[2]):
            pc, end, target, condition, uc = branch
            self.thread.sliceInstructions += 1
            programCounter += 1
            self.em.programCounter += 1
            lastAddress = finalAddress = pc
            usesCrtFromDll = showInstructions = False
            bad_instruct_count = 0
            self.em.includeJmpInCC = False
            if self.em.codeCoverage:
                if pc not in traversedAdds:
                    saveConditionalCoverage(uc, pc, end - pc, target, getJmpFlag(condition), condition)
                self.recordCoverage((pc,), 1, end)
            self.batched += 1
            if self.em.restartCCInProgress:
                self.replayBatched += 1


    def runDirect(self, uc, nativeStart, begin, until, timeout, count):
        if not timeout and not count:
            return self.run(uc, begin, until, getattr(self.em.process, 'initialThread', None))
        self.retired = True
        try:
            self.setRanges(uc)
            uc.ctl_flush_tb()
            return nativeStart(begin, until, timeout, count)
        finally:
            self.retired = False
            if not getattr(uc, 'beastHostFaulted', False):
                self.setRanges(uc)
                uc.ctl_flush_tb()

    def run(self, uc, begin, until, thread):
        if self.inSlice:
            raise RuntimeError('Nested hybrid execution slice')
        if self.refreshObserverBlocks:
            self.setRanges(uc)
            uc.ctl_flush_tb()
            self.refreshObserverBlocks = False
        earlierBlockObserver = False
        if self.blockObservers and len(self.blockObservers) > 1:
            for handle, (kind, _, lo, hi) in uc.beastLoopObservers.items():
                if handle == self.blockObserver:
                    break
                if kind & UC_HOOK_BLOCK and self.observesCodeRange(lo, hi):
                    earlierBlockObserver = True
                    self.prepareCodeObserver(uc, lo, hi)
                    break
        if self.exactObserverMode and not self.dllMappingChanged and not earlierBlockObserver:
            owned = set(self.handles) | set(self.rangeHandles)
            stillWatched = any(handle not in owned and kind & UC_HOOK_CODE and
                               self.observesCodeRange(lo, hi)
                               for handle, (kind, _, lo, hi) in uc.beastLoopObservers.items())
            if not stillWatched:
                self.exactObserverMode = False
                self.setRanges(uc)
                uc.ctl_flush_tb()
        self.inSlice = True
        self.thread = thread
        self.until = until
        try:
            while True:
                self.request = None
                startTime = self.progressClock()
                try:
                    uc.emu_start(begin, until)
                finally:
                    now = self.progressClock()
                    self.ordinaryTime += now - startTime
                    if self.profileCurrent is not None:
                        self.finishProfileBlock(now)
                if self.request is None:
                    return
                begin, lo, hi = self.request
                if lo == 'wow64':
                    self.wow64Precise = hi
                    self.setRanges(uc)
                    uc.ctl_flush_tb()
                    continue
                if lo == 'refresh-observer':
                    self.setRanges(uc)
                    uc.ctl_flush_tb()
                    self.refreshObserverBlocks = False
                    continue
                if lo == 'counted-loop':
                    if not self.runCountedLoop(uc, begin, hi):
                        return
                    continue
                try:
                    if lo in ('prefix', 'restore'):
                        if lo == 'prefix':
                            self.prefixBlockEnds[begin] = self.coveredEnd
                            self.hotPrefixes[begin] = hi
                            starts, end, raw, anchors = hi
                            self.prefixEnds[begin] = max(stop for pc, stop in zip(starts, starts[1:] + (end,)) if pc not in anchors)
                        else:
                            self.coveredBlocks.pop((hi, self.prefixBlockEnds.pop(hi)), None)
                            del self.hotPrefixes[hi]
                            del self.prefixEnds[hi]
                        self.prefixAddresses = tuple(sorted(self.hotPrefixes))
                        self.prefixPages = frozenset(pc >> 12 for pc in self.prefixAddresses)
                        self.prefixChanges += 1
                        if self.prefixChanges == 64:
                            for pc, (limit, prefix, counted) in self.blockRoutes.items():
                                head = self.coveredCandidates.get(pc)
                                branch = self.branchSites.get(head[1]) if head and not head[3] else None
                                if prefix is None and counted is False and branch and not branch[4] and branch[1] in self.directConditions and branch[2] < pc:
                                    self.blockRoutes[pc] = limit, None, None
                        self.setRanges(uc)
                        uc.ctl_flush_tb()
                    else:
                        self.addPreciseRange(uc, lo, hi)
                except UcError:
                    self.retired = True
                    self.setRanges(uc)
                    uc.ctl_flush_tb()
                    print('* Restored instruction coverage after a range update failed.')
        finally:
            if not getattr(uc, 'beastHostFaulted', False):
                if self.activeCount is not None:
                    self.finishCountPlan()
                if self.chainState is not None:
                    self.chainState.prefixEnd = 0
                    if self.countEnabled:
                        self.chainState.mixedMask = 0
                if self.activeChain is not None:
                    self.settleDirectChain(uc.reg_read(self.ip))
                if self.pending is not None or self.pendingBranch is not None:
                    self.settle(uc.reg_read(self.ip))
            self.request = self.thread = None
            self.coldBlock = False
            if self.fallbackRoute is not None:
                self.fallbackRoute.end = 0
            self.inSlice = False

    def prepareCodeObserver(self, uc, begin, end):
        # Put the ordinary instruction hook ahead of a later user hook. Rebuilding
        # a precise range after the user hook would reverse their callback order.
        if self.exactObserverMode or self.retired or not self.observesCodeRange(begin, end):
            return
        if self.inSlice:
            pc = uc.reg_read(self.ip)
            if self.activeCount is not None:
                self.finishCountPlan()
            if self.activeChain is not None:
                self.settleDirectChain(pc)
            if self.pending is not None or self.pendingBranch is not None:
                self.settle(pc)
        self.exactObserverMode = True
        if self.chainState is not None:
            self.chainState.prefixEnd = 0
            if self.countEnabled:
                self.chainState.mixedMask = 0
        self.coveredEnd = self.skipFrom = self.skipTo = 0
        if self.fallbackRoute is not None:
            self.fallbackRoute.end = 0
        if self.inSlice:
            self.refreshObserverBlocks = True
            self.observerRangeStart = len(self.rangeHandles)
            for lo, hi in self.mutable:
                self.addRange(uc, self.rangeHandles, lo, hi - 1, self.observeInstruction, self.data)
        else:
            self.setRanges(uc)
            uc.ctl_flush_tb()

    def prepareCountPlan(self, address, end, raw):
        candidate = self.coveredCandidates.get(address)
        starts = ()
        stop = address
        if len(raw) > 64:
            # A negative entry avoids repeatedly decoding an ineligible large block.
            self.countPlans[address, end] = False
        if self.mixedEnabled and self.prepareMixedBlock(address, end, raw):
            return
        if len(raw) > 64:
            return
        if candidate:
            entries, stop, candidateBytes, memory = candidate
            if memory or stop > end or candidateBytes != raw[:stop - address]:
                # Keep the existing mixed plan intact through its memory anchors.
                return
            starts = entries
        branch = self.branchSites.get(stop)
        target = None
        if branch and not branch[4] and branch[2] > stop and branch[0] == raw[stop - address:]:
            target = branch[2]
            starts += (stop,)
            stop = end
        # A register prefix ending at a call, return, or back edge already uses
        # the native prefix filter. Arming a second counter costs another handoff.
        if stop != end or not starts or starts[0] != address:
            return
        raw = raw[:stop-address]
        native = self.chainGate.countPlan(starts, stop)
        site = self.chainGate.countSite(address, raw, UC_X86_REG_EFLAGS, UC_X86_REG_DR7, native)
        self.countPlans[address, end] = (starts, stop, raw, target, site, native, False)

    def branchNeedsLoopCheck(self, address, target):
        # Back edges update loop counters. A forward edge can only remove its
        # own pending entry or leave a tracked loop that contains the branch.
        if target <= address:
            return True
        states = self.em.loopStates
        if not states:
            return False
        if (address, target) in states:
            return True
        for state in states.values():
            if state['start'] <= address <= state['end'] < target:
                return True
        return False

    def rememberCountPair(self, plan):
        starts, end, raw, target, site, native, mixed = plan
        address = starts[0]
        if target is None or target == address or native.contents.stores or len(raw) > 64 or not getattr(self.chainGate, 'pairReady', False):
            return
        if len(self.pairSeeds) >= 2048:
            self.pairSeeds.clear()
            self.pairPlans.clear()
        self.pairSeeds[address] = plan
        partner = self.pairSeeds.get(target)
        if partner is None or partner[3] != address:
            return
        first, second = (plan, partner) if target > address else (partner, plan)
        if (first[1] >= second[0][0] or first[0][0] >> 12 != (second[1] - 1) >> 12
                or len(first[0]) + len(second[0]) > 64 or not second[5].contents.branchCondition):
            return
        branch = self.branchSites.get(first[0][-1])
        if branch and branch[1] in self.directConditions:
            self.pairPlans[first[0][0]] = first, second, self.chainGate.countPair(first, second)

    def startCountPair(self, uc, address, plan, pair):
        em = self.em
        first, second, combined = pair
        tail = second[0][0]
        route = self.blockRoutes.get(tail)
        if (plan is first and route is not None and route[2] is second and route[0] == second[1]
                and not em.restartCCInProgress and self.profileLoopReasons is None and self.pendingChainHead is None
                and not self.directChains.get(tail) and self.loopVisits.get(tail, False) is None and tail != self.loopHead
                and getattr(uc, 'beastStandardMemory', False) and not uc.beastHostRanges and not uc.beastUnobservedMemory
                and self.blockObserver == self.chainGate.blockHandle and em.programCounter + len(first[0]) < self.progressCounter
                and not address <= self.until < second[1] and not (self.fixed and not self.fixed.isdisjoint(combined[0]))
                and not self.branchNeedsLoopCheck(first[0][-1], tail)
                and tail != 0x5000 and tail not in runtimeThunkNames and not self.refreshObserverBlocks):
            if self.startCountPlan(uc, address, combined, pair):
                return True
            if self.nativeLoopStep.active:
                self.nativeLoopStep.publish()
        return False

    def startCountPlan(self, uc, address, plan, pair=None):
        em = self.em
        starts, end, raw, target, site, native, mixed = plan
        observers = self.blockObservers
        if em.codeCoverage:
            # Exact hooks own first visits, queued snapshots, and replay rejoins.
            # Check this on each entry because either coverage set can change.
            if ((em.restartCCInProgress and em.StopExecutingAfterTraversed) or
                    not traversedAdds.issuperset(starts) or
                    (coverageLiveAdds and not coverageLiveAdds.isdisjoint(starts))):
                return False
        elif em.restartCCInProgress:
            return False
        # Reuse SectionUc's ordinary-page verdict, not a cached admission decision.
        # Host/device mapping changes invalidate that page set before it is reused.
        if (getattr(em, 'handling_exception', False) or
                (observers is None or len(observers) != 1 or self.blockObserver not in observers) or
                not (self.ordinaryPages is not None and 0 <= address < end <= 1 << em.arch
                     and address >> 12 == (end - 1) >> 12 and address >> 12 in self.ordinaryPages
                     or self.ordinaryTransferRange(uc, address, end)) or
                (self.fixed and not self.fixed.isdisjoint(starts))):
            return False
        callTarget = getattr(site, 'directCallTarget', None)
        if callTarget is not None and (em.codeCoverage or callTarget in (0x1000, 0x5000, EXTRA_ADDR, ourAutomaticEnd)
                or callTarget in em.codeReturnDispatch[em.arch] or callTarget in runtimeThunkNames
                or (callTarget & ~0xffff) in maps.hookPages):
            return False
        guardedBranch = target is not None and target <= starts[-1]
        if guardedBranch and em.restartCCInProgress:
            return False
        loopAllowed = guardedBranch and self.nativeLoopStep.arm(em, native.loopKey)
        preciseBranch = target is not None and (
            target == 0x5000 or target in runtimeThunkNames or
            (target & ~0xffff) in maps.hookPages or
            (guardedBranch and not loopAllowed and (starts[-1], target) in em.loopStates) or
            (not guardedBranch and em.loopStates and (em.restartCCInProgress or self.branchNeedsLoopCheck(starts[-1], target)))
        )
        if preciseBranch and not mixed:
            return False
        if not self.canBatch(uc, self.thread, starts, end, debugRegistersClear=True, nativeBudget=True):
            return False
        budget = len(starts)
        if preciseBranch:
            budget -= 1
        if address <= self.until < end:
            budget = min(budget, self.left(starts, self.until))
        if em.maxCounter > 0:
            remaining = em.maxCounter - em.programCounter
            if remaining < budget:
                budget = remaining
        if getattr(em.process, 'callbackTasks', None) is not None:
            pos = self.thread.sliceInstructions
            sliceLimit = getattr(em, 'threadTimeSlice', 1024)
            nextCheck = ((sliceLimit if pos < sliceLimit else pos) + 1023) & ~1023
            remaining = nextCheck - pos
            if remaining < budget:
                budget = remaining
        if budget <= 0 or (pair is not None and (not loopAllowed or budget != len(starts))):
            return False
        if self.beginPreparedCount is not None:
            if not self.beginPreparedCount(uc._uch, site, budget):
                return False
        else:
            beginCount = self.beginWideCount if len(raw) > 64 else self.beginCount
            if not beginCount(uc._uch, self.chainGate.statePointer, native, site, raw, budget):
                return False
        self.activeCount = plan
        self.activePair = pair
        repeatLimit = getattr(self, 'repeatLimit', 0)
        if (repeatLimit > 1 and loopAllowed and mixed and target == address and budget == len(starts)
                and (len(raw) == end - address or (pair is not None and self.repeatPairReady and not em.codeCoverage)) and self.loopVisits.get(address, False) is None
                and address != self.loopHead and self.profileLoopReasons is None
                and getattr(uc, 'beastStandardMemory', False) and not getattr(uc, 'beastHostRanges', ())):
            repeatBudget = min(repeatLimit * len(starts), max(0, self.progressCounter - em.programCounter))
            if em.maxCounter > 0:
                repeatBudget = min(repeatBudget, max(0, em.maxCounter - em.programCounter))
            pos = self.thread.sliceInstructions
            sliceLimit = getattr(em, 'threadTimeSlice', 1024)
            nextCheck = ((sliceLimit if pos < sliceLimit else pos) + 1023) & ~1023
            repeatBudget = min(repeatBudget, max(0, nextCheck - pos))
            schedulerLimit = getattr(self.thread, 'schedulerSliceLimit', 0)
            if schedulerLimit:
                repeatBudget = min(repeatBudget, schedulerLimit - pos)
            if address <= self.until < end:
                repeatBudget = 0
            if pair is not None:
                repeatBudget -= repeatBudget % len(starts)
            if repeatBudget > len(starts):
                self.chainState.repeatBudget = repeatBudget
                self.repeatActive = True
        if mixed:
            self.countPublished = 0
            uc.beastMixedController = self
            self.mixedBlocksRun += 1
        return True

    def finishCountPlan(self, keep=False):
        global programCounter, lastAddress, finalAddress, usesCrtFromDll, showInstructions, bad_instruct_count
        starts, end, raw, target, site, native, mixed = self.activeCount
        state = self.chainState
        consumed = state.consumed
        pair = self.activePair
        if pair is not None:
            keep = False
            split = len(pair[0][0])
            laps = state.repeatConsumed // len(starts) if self.repeatActive else 0
            if laps:
                self.blocks += laps * 2
                self.mixedBlocksRun += laps * 2
                self.pairedBlocks += laps
                self.repeatBlocksTotal = getattr(self, 'repeatBlocksTotal', 0) + laps
            if consumed >= split or laps:
                self.em.includeJmpInCC = False
            if state.repeatBlocks:
                self.coveredEnd = pair[1][1]
                self.blocks += 1
                self.mixedBlocksRun += 1
                self.pairedBlocks += 1
                state.repeatBlocks = 0
            self.activePair = None
        repeating = getattr(self, 'repeatActive', False)
        if repeating:
            consumed += state.repeatConsumed
            state.repeatBudget = 0
        if keep and target is not None and target <= starts[-1]:
            state.allowance = min(state.allowance, len(starts) - 1)
        count = consumed - self.countPublished if mixed else consumed
        if not keep:
            if repeating:
                self.repeatBlocksTotal = getattr(self, 'repeatBlocksTotal', 0) + state.repeatBlocks
                self.blocks += state.repeatBlocks
                state.repeatBlocks = 0
                self.repeatActive = False
            state.countPlan = None
            self.activeCount = None
            if mixed:
                self.cpu.beastMixedController = None
        if mixed:
            self.countPublished = consumed
            self.mixedInstructions += count
        if count:
            programCounter += count
            self.em.programCounter += count
            self.thread.sliceInstructions += count
            lastIndex = (consumed - 1) % len(starts) if repeating else consumed - 1
            lastAddress = finalAddress = starts[lastIndex]
            usesCrtFromDll = showInstructions = False
            bad_instruct_count = 0
            if lastIndex + 1 == len(starts):
                if target is not None:
                    self.em.includeJmpInCC = False
                elif getattr(site, 'directCallTarget', None) is not None:
                    self.internalCalls += 1
            if self.em.restartCCInProgress:
                self.replayBatched += count
            self.nativeCounted += count
            self.countHandoffs += 1
            self.batched += count
            self.fastRuns += 1
        if self.nativeLoopStep is not None and self.nativeLoopStep.active:
            self.nativeLoopStep.publish()

    def countSingleAccess(self, uc, address, size, single):
        global programCounter, lastAddress, finalAddress, usesCrtFromDll, showInstructions, bad_instruct_count
        starts, raw, site = single
        end = address + size
        if (not self.inSlice or self.retired or self.em.codeCoverage or self.em.restartCCInProgress or
                self.exactObserverMode or getattr(self.em, 'handling_exception', False) or
                size != len(raw) or end > self.coveredEnd or address in self.fixed or
                not self.ordinaryTransferRange(uc, address, end) or
                not self.canBatch(uc, self.thread, starts, end, debugRegistersClear=True) or
                not self.checkMixed(uc._uch, site, raw)):
            return False
        # Publish this one instruction before Unicorn performs the data access.
        # Memory callbacks, including faults, see the same PC and counters as hook_code.
        programCounter += 1
        self.em.programCounter += 1
        self.thread.sliceInstructions += 1
        lastAddress = finalAddress = address
        usesCrtFromDll = showInstructions = False
        bad_instruct_count = 0
        self.singleAccessCounts += 1
        return True

    def writeHookPage(self, address, last):
        return (address & ~0xffff) in maps.hookPages or (last & ~0xffff) in maps.hookPages

    def prepareMixedBlock(self, address, end, raw):
        # Compile through ordinary loads, stores and a final forward branch.
        # The native hook rechecks the live bytes after a store.
        starts = []
        stop = address
        stores = 0
        hasMemory = False
        target = callTarget = None
        for offset, width, name, operands in self.decodeBlock(raw):
            if len(starts) == 64:
                break
            pc = address + offset
            if pc != stop:
                break
            data = raw[offset:offset + width]
            access = self.instructionAccess(name, operands, True, data)
            if access is None and name == 'call' and width == 5 and data[0] == 0xe8 and pc + width == end:
                dest = (end + int.from_bytes(data[1:], 'little', signed=True)) & ((1 << self.em.arch) - 1)
                if self.imageStart <= dest < self.imageEnd and not self.em.codeCoverage:
                    callTarget = dest
                    access = 2
            if access is None:
                branch = self.branchSites.get(pc)
                if not (branch and not branch[4] and (branch[2] > pc or branch[1] in self.directConditions) and
                        branch[0] == data and pc + width == end):
                    break
                target = branch[2]
            starts.append(pc)
            stop = pc + width
            if access:
                hasMemory = True
                if access == 2:
                    stores |= 1 << (len(starts) - 1)
        if len(starts) < 2:
            return False
        if not hasMemory:
            if target is None or target >= address or self.prefixChanges < 64 or not self.em.breakOutOfLoops or self.em.loopBreakHotkey:
                return False
            if any(owner < end and address < self.prefixEnds[owner] for owner in self.prefixAddresses):
                return False
        starts = tuple(starts)
        raw = raw[:stop-address]
        native = self.chainGate.countPlan(starts, stop, stores, raw)
        site = self.chainGate.countSite(address, raw, UC_X86_REG_EFLAGS, UC_X86_REG_DR7, native)
        site.directCallTarget = callTarget
        if target is not None and target <= starts[-1]:
            branch = self.branchSites[starts[-1]]
            native.contents.branchCondition = (branch[0][0 if len(branch[0]) == 2 else 1] & 15) + 1
            native.contents.flagsReg = UC_X86_REG_EFLAGS
            native.contents.readFlags = self.chainGate.readRegisters
            native.contents.loopStep = self.nativeLoopStep.address
            native.loopKey = (starts[-1], target)
        plan = starts, stop, raw, target, site, native, True
        self.countPlans[address, end] = plan
        if stop == end:
            self.rememberCountPair(plan)
        return True

    def deferShortBlock(self, address):
        # The visit table is only a planning hint. When a block qualifies,
        # decode its current bytes and run the normal observer and budget checks.
        page = address >> 12
        visits = self.coldPages.get(page)
        if visits is None:
            if len(self.coldPages) >= 128:
                del self.coldPages[next(iter(self.coldPages))]
            visits = self.coldPages[page] = bytearray(4096)
        offset = address & 4095
        count = visits[offset]
        # Stay on the existing path until new short blocks arrive in a stream.
        # A gap in block entries means BEAST has been running previously seen code.
        if self.blocks - self.lastDiscovery > 3 or count >= 3:
            self.discoveryStreak = 0
        self.lastDiscovery = self.blocks
        if count == 0:
            self.discoveryStreak = min(self.discoveryStreak + 1, 16)
            if self.discoveryStreak < 16:
                visits[offset] = 3
                return False
        if count < 2:
            visits[offset] = count + 1
            self.coldVisits += 1
            return True
        if count == 2:
            visits[offset] = 3
            self.coldPromotions += 1
        return False


class ChildHybridHooks(HybridCoverageHooks):
    """Reuse the PE block engine inside a scheduled child thread's time slice."""
    managedChild = True

    def __init__(self, execution, precise):
        super().__init__()
        self.execution = execution
        self.precise = precise
        self.scheduler = execution.schedulerProcess.em
        self.counterOffset = None

    def canBatch(self, uc, thread, starts, end, operandRegisters=None, debugRegistersClear=False, nativeBudget=False):
        if (self.counterOffset is None or self.scheduler.processExecutionPending
                or getattr(self.em.process, 'debugEventPending', False)
                or getattr(self.em.process, 'guestDebugger', None) is not None
                or self.execution.returnAddress in starts
                or getattr(self.execution, 'startupFailureAddress', None) in starts):
            return False
        return super().canBatch(uc, thread, starts, end, operandRegisters, debugRegistersClear, nativeBudget)

    def ordinary(self, uc, address, size, data):
        # The native block engine accounts through the current thread's timer.
        # Publish it before limits, batch cancellation or an API can inspect it.
        thread = self.execution.thread
        if self.counterOffset is not None:
            thread.instructions = self.counterOffset + self.em.programCounter
        self.precise(uc, address, size, self.execution)
        # A modeled API can consume extra virtual instructions without
        # advancing the scheduler by the same amount.
        if self.counterOffset is not None:
            left = thread.instructionLimit - thread.instructions
            if left < thread.schedulerSliceLimit:
                thread.schedulerSliceLimit = min(thread.schedulerSliceLimit,
                                                 max(1, thread.sliceInstructions + left))

    def run(self, uc, begin, until, thread):
        if self.inSlice:
            raise RuntimeError('Nested child block execution')
        previous = getattr(thread, 'schedulerSliceLimit', None)
        quantum = getattr(self.scheduler, 'threadTimeSlice', 1024)
        # Never run a batch past a context switch or an individual thread cap.
        # The ordinary hook owns the final boundary and stop reason.
        remaining = max(0, thread.instructionLimit - thread.instructions)
        thread.schedulerSliceLimit = min(previous or quantum, quantum,
                                         max(1, thread.sliceInstructions + remaining))
        self.counterOffset = thread.instructions - self.em.programCounter
        try:
            return super().run(uc, begin, until, thread)
        finally:
            thread.instructions = self.counterOffset + self.em.programCounter
            self.counterOffset = None
            thread.schedulerSliceLimit = previous


def saveConditionalCoverage(uc, address, size, jumpAddr, jmpFlag, mnemonic):
    global coverage_num
    if jumpAddr == address + size:
        return  # Both outcomes reach the same instruction.
    eflags = uc.reg_read(UC_X86_REG_EFLAGS)
    if boolFollowJump(jmpFlag, mnemonic, eflags, uc, em.arch):
        if jumpAddr != -1 and jumpAddr not in coverageAdds and jumpAddr not in traversedAdds:
            cvg1 = Coverage(uc, jumpAddr)
            cvg1.createdFrom = address
            cvg1.createdWhy = "jump-target"
            cvg1.createdMnemonic = mnemonic
            coverage_num += 1
            coverage_objects.append(cvg1)
            if em.verboseCoverageLogging:
                print(cya + "\t[*] " + cya + "Creating code coverage object:" + res2, cvg1.coverage_num, gre + "   Address:" + res2, hex(jumpAddr))
    else:
        if address + size not in coverageAdds and address + size not in traversedAdds:
            cvg2 = Coverage(uc, address + size)
            cvg2.createdFrom = address
            cvg2.createdWhy = "fallthrough"
            cvg2.createdMnemonic = mnemonic
            coverage_num += 1
            coverage_objects.append(cvg2)
            if em.verboseCoverageLogging:
                print(cya + "\t[*] " + cya + "Creating code coverage object:" + res2, cvg2.coverage_num, gre + "   Address:" + res2, hex(address + size))


def test_i386PEBlock(mode, code, fullPath, PE_path, ourEntryPoint, em: EMU):
    uc = test_i386PE(mode, code, fullPath, PE_path, ourEntryPoint, em, block=True)
    hooks = uc.beastHybridHooks
    hooks.beforeReplay(uc)
    if isinstance(hooks, HybridCoverageHooks):
        if peDiagnostics.current() is not None:
            print(f"* primary blocks={hooks.blocks}; primary batched instructions={hooks.primaryBatched}; native instruction callbacks avoided={hooks.primaryBatched - hooks.primaryCoveredCallbacks}; newly visited in batches={hooks.newCoverage}; pending alternatives reached in batches={hooks.prunedCoverage}; precise range updates={hooks.rangeRequests}")
        return uc
    if not em.codeCoverage:
        firstBlock = hex(hooks.blockStartAddress) if hooks.blockStartAddress is not None else 'none'
        print(f"* Block observation began at {firstBlock}. Primary block counts below start there.")
    if peDiagnostics.current() is not None:
        print(f"* primary blocks={hooks.blocks}; batched instructions={hooks.batched}; batches={hooks.fastRuns}; hook rebuilds={hooks.rebuilds}; return-site visits={hooks.returnVisits}")
        print(f"* primary blocks={hooks.blocks}; batched instructions={hooks.batched}; "
              f"batches={hooks.fastRuns}; hook rebuilds={hooks.rebuilds}; return-site visits={hooks.returnVisits}; "
              f"branch arms prepared={hooks.plannedArms}; newly visited in batches={hooks.newCoverage}; "
              f"pending alternatives reached in batches={hooks.prunedCoverage}")    
    return uc



@apiTraceBoundary
def test_i386PE(mode, code, fullPath, PE_path, ourEntryPoint, em: EMU, block=False):
    # print ("test_i386PE", hex(ourEntryPoint), em.arch, mode)

    assert (em.arch in [32,64]), "Invalid system architecture size"

    st.clearProcessStates()

    global artifacts2
    global outFile
    global stackFile
    global cs
    global codeLen
    global address_range
    global finalAddress
    arch = 0

    em.loopStates.clear()  # have at start of new emulation - also add for new complete code coverage maybe??
    em.resetLoopBreakHotkey()
    cpu_model = UC_CPU_X86_HASWELL # to bypass cpuid brand checking anti-analysis
    # mu = Uc(UC_ARCH_X86, mode, cpu_model)
    engineClass = sectionMemory.CoverageSectionUc if em.codeCoverage else sectionMemory.SectionUc
    mu = sectionMemory.peEngine(engineClass, mode, cpu_model, em)
    mu.beastObserveMixed = block
    mu.beastStandardMemory = True
    registerPrimaryProcess(mu, em)

    startLoc = CODE_ADDR + em.entryOffset

    # Keep the CPU descriptor page outside an ordinary x86 PE's user address space.
    GDT_ADDR = 0xffff0000 if mode == UC_MODE_32 and not maps.largeAddressAware else 0x4b590000
    mu.reg_write(UC_X86_REG_GDTR, UcRegMMR(
        limit = 0x007f,
        base = GDT_ADDR
    ).value)

    # Bypass IDT location checks
    #IDT_ADDR = 0xFFFF3000 if mode == UC_MODE_32 else 0xFFFF000000003000
    IDT_ADDR = 0x3000
    mu.reg_write(UC_X86_REG_IDTR, UcRegMMR(
        limit = 0x0fff,
        base = IDT_ADDR  # this is an impossible address on real windows, but we dont map high enough to get into the kernel space
    ).value)

    mu.mem_map(GDT_ADDR, 0x1000) # Allocate a full page for the GDT

    # Popualte the GDT with data-segments
    writeSegmentDescriptor(mu, GDT_ADDR, 1, buildDataSegment())
    writeSegmentDescriptor(mu, GDT_ADDR, 8, buildDataSegment(privilege_level=0)) # Kernel mode segment

    # Populate the GDT with 32-bit and 64-bit code segments
    writeSegmentDescriptor(mu, GDT_ADDR, 4, buildCodeSegment(is64=False))
    writeSegmentDescriptor(mu, GDT_ADDR, 6, buildCodeSegment(is64=True))

    mu.mem_map(SYSRET_ADDR, 0x1000)
    if mode == UC_MODE_32:
        mu.mem_write(SYSRET_ADDR, b'\x0F\x07\x90') # sysret + nop
    elif mode == UC_MODE_64:
        mu.mem_write(SYSRET_ADDR, b'\x48\x0F\x07\x90') # sysretq + nop

    enterUsermode(mu, em) # Set the code protection level to 3 (usermode)

    if em.arch == 32:
        mu.reg_write(UC_X86_REG_CS, segmentSelector(index=4, priv_level=3)) # 0x23
    else:
        mu.reg_write(UC_X86_REG_CS, segmentSelector(index=6, priv_level=3)) # 0x33

    mu.reg_write(UC_X86_REG_SS, segmentSelector(index=1, priv_level=3)) # 0xB
    mu.reg_write(UC_X86_REG_DS, segmentSelector(index=1, priv_level=3)) # 0xB

    mu.reg_write(UC_X86_REG_TR, UcRegMMR(
        selector = segmentSelector(index=8, priv_level=0)
    ).value)

    try:
        codeLen = len(code)
        try:
            # mu.mem_map(0x00000000, 0x23050000)
            mu.mem_map(0x00001000, 0x2304F000)
            mu.beastPrimaryBacking = (0x1000, 0x23050000)

            # if mode == UC_MODE_64:
            #	 mu.mem_map(0xFFFF000000000000, 0xFFFF00000000FFFF)
            # else:
            #	 mu.mem_map(0xFFFF0000, 0xFFFFFFFF)
        except:
            print("memory loading error")

        try:
            mu.mem_map(STACK_ADDR-STACK_SIZE, STACK_SIZE, perms=UC_PROT_READ|UC_PROT_WRITE)
        except:
            print("Error creating stack")
        try:
            for vec in range(32):
                mu.mem_write(IDT_ADDR + vec * 16, buildIdtGateDescriptor(offset=EXTRA_ADDR))
        except Exception as e:
            print(f"Failed to initialize IDT: {traceback.format_exc()}")
        try:
            shared_data = KUSER_SHARED_DATA.create_page_buffer()
            shared_data.set_static_fields(em)
            mu.mmio_map(0x7FFE0000, 4096, read_kuser_shared_data, shared_data, None, None)
        except Exception as e:
            breakpoint()
            print(f"KUSER_SHARED_DATA loading error: {traceback.format_exc()}")
        primaryInfo = peDict["main"]
        primaryBase = int(primaryInfo.emBase)
        primarySize, _ = maps.computeImageSpan(primaryInfo)
        primaryName = primaryInfo.modName
        primaryMap = maps.getByName(primaryName)
        if primaryMap is None:
            conflict = maps.firstConflict(primaryBase, primarySize)
            if conflict is None:
                maps.add(primaryName, primaryBase, primarySize)
            elif conflict["name"] != "main" or conflict["base"] != primaryBase or conflict["size"] < primarySize:
                raise RuntimeError(f"primary image overlaps {conflict['name']}")
        elif primaryMap["base"] != primaryBase or primaryMap["size"] < primarySize:
            raise RuntimeError("primary image reservation does not match the PE")            
        mods = loadDlls(mu, fullPath, PE_path)
        exp.initSEH(mu)
        mu.mem_write(CODE_ADDR, code)
        mu.mem_write(EXTRA_ADDR, b'\xC3')
        mu.reg_write(UC_X86_REG_ESP, STACK_ADDR - 0x600)
        mu.reg_write(UC_X86_REG_EBP, STACK_ADDR)
        em.stack_bottom   = STACK_ADDR - STACK_SIZE 
        
        em.sehop_enforce  = True				  
        addImgsToEmulation(peDict, mu)

        if mode == UC_MODE_32:
            print(cya + "\n\t[*]" + res2 + " Emulating x86 PE file")
            cs = Cs(CS_ARCH_X86, CS_MODE_32)
            wa = allocateWinStructs32(mu, mods)
            em.process.winStructs = wa
            mu.msr_write(0xC000_0100, wa.tib_addr) # IA32_FS_BASE
        elif mode == UC_MODE_64:
            print(cya + "\n\t[*]" + res2 + " Emulating x86_64 PE file")
            cs = Cs(CS_ARCH_X86, CS_MODE_64)
            wa = allocateWinStructs64(mu, mods)
            em.process.winStructs = wa
            mu.msr_write(0xC000_0101, wa.tib_addr) # IA32_GS_BASE

        

        # initialize stack
        stackTop = STACK_ADDR - 0x600
        em.stack_top = stackTop
        # stackTopEBP = STACK_ADDR

        if mode == UC_MODE_32:
            mu.reg_write(UC_X86_REG_ESP, stackTop)
            mu.reg_write(UC_X86_REG_EBP, STACK_ADDR)
        elif mode == UC_MODE_64:
            stackTop &= ~0xF
            stackTop -= 0x20	# shadow space
            em.stack_top	  = stackTop
            # stackTopEBP &= ~0xF
            # stackTopEBP -= 0x20	# shadow space
            mu.reg_write(UC_X86_REG_RSP, stackTop)
            mu.reg_write(UC_X86_REG_RBP, STACK_ADDR)

        PrimaryStartupFrame.install(mu, em, stackTop, peDict, ENTRY_ADDR)
        if mode == UC_MODE_64:
            emuSimVals.availMem = 0x444444444000

        
        PAGE_SIZE = 0x1000
        initial_guard = (stackTop - PAGE_SIZE) & ~(PAGE_SIZE - 1)
        if not maps.perms.setStackGuardPage(mu, initial_guard, True):
            print(f"[STACK] WARNING: no mapped stack page at 0x{initial_guard:x}")
        em.guard_page_addr = initial_guard
        exp.installSEHTerminator(mu, em, STACK_ADDR)
        exp.log(f"[DEBUG] right after installSEHTerminator: em.stack_top={hex(em.stack_top)} em.stack_bottom={hex(em.stack_bottom)}")
        term_addr = em.sehop_terminator
        raw = bytes(mu.mem_read(term_addr, 8))
        exp.log(f"[DEBUG] terminator raw bytes @ 0x{term_addr:x} immediately after install: {raw.hex()}")
        # addImgsToEmulation(peDict,mu)
        
        mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_READ_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_FETCH_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem_access, user_data=em,
                    ordinaryWriteMap=maps if block else None)
        
        mu.beastGuardReadHook = mu.hook_add(UC_HOOK_MEM_READ, hook_mem_access, user_data=em)

        instructionHook = peDiagnostics.callback('ordinary instruction handler', hook_code)
        if block:
            controller = HybridCoverageHooks()
            controller.install(mu, em, instructionHook, None)
        else:
            mu.hook_add(UC_HOOK_CODE, instructionHook)
        em.peCounterAvailable = not block or getattr(controller, 'providesInstructionCount', False)
        if getattr(em, 'peRunMetadata', None) is not None:
            em.peRunMetadata['executionMode'] = 'hybrid' if block else 'instruction'
            em.peRunMetadata['coverageEnabled'] = bool(em.codeCoverage)
            em.peRunMetadata['batchedInstructionCount'] = 0


        mu.hook_add(UC_HOOK_INSN, hook_cpuid, None, aux1 = UC_X86_INS_CPUID)
        hook_timing(mu, hook_rdtsc,  em, insn=UC_X86_INS_RDTSC)
        hook_timing(mu, hook_rdtscp, em, insn=UC_X86_INS_RDTSCP)

        mu.hook_add(UC_HOOK_INTR, exp.hook_interrupt, user_data=em)
        if len(coverage_objects) > 0:
            startLoc = coverage_objects[0].address
            coverage_objects[0].dump_saved_info(mu)
            coverage_objects[0].inProgress = True
        else:
            startLoc = CODE_ADDR + em.entryOffset
    except Exception as e:
        if getattr(em, 'peRunMetadata', None) is not None:
            em.peRunMetadata['setupError'] = f'{type(e).__name__}: {e}'
        if block:
            controller = getattr(mu, 'beastHybridHooks', None)
            if controller is not None:
                controller.close(mu)
            raise
        print(e)
        print(traceback.format_exc())

    initCount = initializeMainLoadConfigSlots(mu, peDict["main"], maps,em)
    # print("[LOADCFG INIT]", peDict["main"].peName, "initialized slots:", initCount)
    # print (peDict["main"].runtimePointers)
    count = buildRuntimePointerTargets(mu, peDict["main"], maps, em)
    registerPrimaryProcess(mu, em) 
    #runProcessExecutionProbe(mu, em, r"C:\beast\test_binaries\beast_process_execution_probe_x64.exe")
    # print("[RUNTIME TARGETS] total initialized:", count)
    # verifyRuntimePointerTargets(mu, peDict["main"], em)
    # dumpRuntimePointerSlots(mu, peDict["main"], 20)

    maps.buildMainImageHash()
    # text = disasmToText(mu, 0x401662, num_bytes=0x40, em=em)
    # print(text)
    # text = disasmToText(mu, 0x401662, end_va=0x4016ca,  em=em)
    # print(text)
    


    # testingInfo(mu)

    # text = disasmToText(mu, 0x401662, end_va=0x4016ca, is64=False)
    # print(text)
    # if mode == UC_MODE_32:
    #     disasmInteractive(mu, ourEntryPoint, False,30,100)
    # elif mode == UC_MODE_64:
    #     disasmInteractive(mu, ourEntryPoint, True,30,100)

    # --- Emulation loop with SEH dispatch ---
    # Start the emulation
    # mu.emu_start(startLoc, (CODE_ADDR + em.entryOffset) + len(code))

    #CHANGE IF YOU WANT TO START SOMEWHERE ELSE
    # print(hex(ourEntryPoint))

    mu.ctl_exits_enabled(True) # this prevents unicorn from adding an automatic exit for the end address

    currentStart = ourEntryPoint
    peDiagnostics.phase("primary execution", em)
    pePrimaryStart = _peWallClock()
    stopReason = None

    em.stack_overflow = False
    em.unhandled_terminate = False
    while True:
        try:
            # Resume from SEH handler if one fired on the previous iteration
            exstack = exp.exceptionStack
            if exstack and exstack[-1].prev_pc != 0:
                currentStart = exstack[-1].prev_pc
                exstack[-1].prev_pc = 0
                stopProcess   = False
                stopProcessCC = False
                if exstack[-1].redirect_eip != 0:
                    currentStart = exstack[-1].redirect_eip
                    exstack[-1].redirect_eip = 0
                if mode == UC_MODE_32:
                    eip = mu.reg_read(UC_X86_REG_EIP)
                    readable = bytes(mu.mem_read(eip, 4))
                    # print(readable)
                else:
                    rip = mu.reg_read(UC_X86_REG_RIP)
                    currentStart = rip
                    print(f"[RESTART64] starting from RIP=0x{rip:016X}")
                    readable = bytes(mu.mem_read(rip, 8))
                    # print(readable)
                # mu.emu_start(currentStart, CODE_ADDR + len(code))
                runProcessEmulation(mu, em, currentStart, CODE_ADDR + len(code))

                if em.unhandled_terminate:
                    print("[SEH] unhandled terminate occurred.")
                    break
                print(f"[SEH] resuming emulation from 0x{currentStart:x}")
                continue


            # fake_start=0x00401000
            # fake_end=0x00401053

            # mu.emu_start(ourEntryPoint, fake_end)

            # mu.emu_start(currentStart, 0)
            runProcessEmulation(mu, em, currentStart, 0)

            from .processExecution import processStopMessage
            if not getattr(mu, 'beastPrimaryLimitReached', False):
                message = processStopMessage(em)
                stopReason = message.removeprefix('[Process] ')

            break  # completed normally

        except UcError as e:
            stopReason = f'Emulation error ({e})'
            if isinstance(e, exp.WindowsException) or e.errno == UC_ERR_EXCEPTION:
                if mode == UC_MODE_32:
                    eip = mu.reg_read(UC_X86_REG_EIP)
                    except_address = eip
                    msg = f'WindowsException[0x{e.errno:x}]' if isinstance(e, exp.WindowsException) else 'UC_ERR_EXCEPTION'
                    print(f"[SEH] {msg} at 0x{eip:x} - attempting dispatch")
                    try:
                        instr = bytes(mu.mem_read(eip, 1))
                    except:
                        instr = b''
                    exc_info	   = None
                    if isinstance(e, exp.WindowsException):
                        except_code	= e.errno
                        if e.fault_address is not None:
                            except_address = e.fault_address
                        exc_info	   = getattr(e, 'exception_information', None)
                    elif instr == b'\xcc':		# INT3
                        except_code = exp.STATUS_BREAKPOINT
                    else:
                        except_code = exp.STATUS_ILLEGAL_INSTRUCTION

                    handled = exp.dispatchVEH(
                        mu, em,
                        except_code=except_code,
                        except_address=except_address, exception_information=exc_info
                    )
                    if em.unhandled_terminate:
                        print("[SEH] unhandled terminate occurred. Exception Info:", e)
                        break
                    if handled:
                        currentStart = mu.reg_read(UC_X86_REG_EIP)
                        print(f"[SEH] restarting from 0x{currentStart:x}")
                        continue
                    else:
                        outFile.write("[SEH] no UnhandledExceptionFilter registered - stopping")
                        if Configuration().emulation_verbose_mode:
                            print("[SEH] no UnhandledExceptionFilter registered - stopping")
                        em.unhandled_terminate=True
                        mu.emu_stop()
                        break
                else:
                    rip = mu.reg_read(UC_X86_REG_RIP)
                    except_address = rip
                    msg = f'WindowsException[0x{e.errno:x}]' if isinstance(e, exp.WindowsException) else 'UC_ERR_EXCEPTION'
                    print(f"[SEH] {msg} at 0x{rip:x} - attempting dispatch")
                    try:
                        instr = bytes(mu.mem_read(rip, 1))
                    except:
                        instr = b''
                    exc_info	   = None
                    if isinstance(e, exp.WindowsException):
                        except_code	= e.errno
                        if e.fault_address is not None:
                            except_address = e.fault_address
                        exc_info	   = getattr(e, 'exception_information', None)
                    elif instr == b'\xcc':		# INT3
                        except_code = exp.STATUS_BREAKPOINT
                    else:
                        except_code = exp.STATUS_ILLEGAL_INSTRUCTION

                    handled = exp.dispatchVEH(
                        mu, em,
                        except_code=except_code,
                        except_address=except_address,
                        exception_information = exc_info,
                    )
                    if em.unhandled_terminate:
                        print("[SEH] unhandled terminate occurred. Exception Info:", e)
                        break
                    if handled:
                        currentStart = mu.reg_read(UC_X86_REG_RIP)
                        print(f"[SEH64] restarting from 0x{currentStart:x}")
                        continue
                    else:
                        outFile.write("[SEH] no valid exception handlers or invalid exception handler - stopping")
                        print("[SEH] no valid exception handlers or invalid exception handler - stopping")
                        mu.emu_stop()
                        break
            elif e.errno in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                  UC_ERR_READ_PROT, UC_ERR_WRITE_PROT, UC_ERR_FETCH_PROT):
                is64 = (em.arch == 64)
                instr = mu.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)

                fault = getattr(em, 'last_mem_fault', None)
                if fault:
                    instr = fault.get('ip', instr)
                    is_write   = fault['access'] in (UC_MEM_WRITE_UNMAPPED, UC_MEM_WRITE_PROT)
                    fault_addr = fault['address']
                    em.last_mem_fault = None
                else:
                    is_write   = e.errno in (UC_ERR_WRITE_UNMAPPED, UC_ERR_WRITE_PROT)
                    fault_addr = 0
                    print(f"[MEM] WARNING: no stashed fault info, address unknown")
                
                parameters = [1 if is_write else 0, fault_addr]
                if not fault:
                    parameters = peDiagnostics.UnknownFaultAddress(parameters)
                handled = exp.dispatchVEH(mu, em,
                                      except_code=0xC0000005,
                                      except_address=instr,
                                      exception_information=parameters,
                                      resume_eip=instr)
                if em.unhandled_terminate:
                    print("[SEH] unhandled terminate occurred. Exception Info:", e)
                    break

                if handled:
                    currentStart = mu.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)
                    print(f"[SEH] restarting from 0x{currentStart:x}")
                    continue
                else:
                    print("[SEH] no valid exception handlers or invalid exception handler - stopping")
                    mu.emu_stop()
                    break
            else:
                print("Emulation error: ", e)
                print("Last address:", hex(finalAddress))
                print("Args: ", e.args)
                print()
                print(traceback.format_exc())
                #breakpoint()
                break
    pePrimarySeconds = _peWallClock() - pePrimaryStart
    metadata = getattr(em, 'peRunMetadata', None)
    if metadata is not None:
        if 'stopReason' not in metadata:
            from .processExecution import processStopMessage
            if em.unhandled_terminate or stopReason is None:
                stopReason = processStopMessage(em).removeprefix('[Process] ')
            recordPeStop(mu, em, stopReason, count=em.programCounter)
        hooks = getattr(mu, 'beastHybridHooks', None)
        metadata['primaryBatchedInstructionCount'] = getattr(hooks, 'batched', 0)
        metadata['batchedInstructionCount'] = metadata['primaryBatchedInstructionCount']
    peDiagnostics.phase("primary finalization", em)
    mu.beastPrimaryWallSeconds = pePrimarySeconds
    if peDiagnostics.current() is not None:
        print(f"* Primary execution (coverage {'on' if em.codeCoverage else 'off'}): {pePrimarySeconds:.3f} s")
    if hasattr(mu, 'coverageMapScans'):
        if peDiagnostics.current() is not None:
            print(f"* Primary: partial window reads={mu.coveragePartialReads}; full region scans={mu.coverageMapScans}")
    findArtifacts()
    return mu


@apiTraceBoundary
def test_i386PE_org(mode, code, fullPath, PE_path, ourEntryPoint, em: EMU):
    # print ("test_i386PE", hex(ourEntryPoint), em.arch, mode)

    assert (em.arch in [32,64]), "Invalid system architecture size"

    st.clearProcessStates()

    global artifacts2
    global outFile
    global stackFile
    global cs
    global codeLen
    global address_range
    global finalAddress
    arch = 0

    em.loopStates.clear()  # have at start of new emulation - also add for new complete code coverage maybe??
    em.resetLoopBreakHotkey()
    cpu_model = UC_CPU_X86_HASWELL # to bypass cpuid brand checking anti-analysis
    # mu = Uc(UC_ARCH_X86, mode, cpu_model)
    mu = sectionMemory.SectionUc(UC_ARCH_X86, mode, cpu_model)
    registerPrimaryProcess(mu, em)

    startLoc = CODE_ADDR + em.entryOffset

    # Bypass GDT location checks
    # NOTE: The GDT is currently uninitialized
    GDT_ADDR = 0x4b590000
    mu.reg_write(UC_X86_REG_GDTR, UcRegMMR(
        limit = 0x007f,
        base = GDT_ADDR
    ).value)

    # Bypass IDT location checks
    #IDT_ADDR = 0xFFFF3000 if mode == UC_MODE_32 else 0xFFFF000000003000
    IDT_ADDR = 0x3000
    mu.reg_write(UC_X86_REG_IDTR, UcRegMMR(
        limit = 0x0fff,
        base = IDT_ADDR  # this is an impossible address on real windows, but we dont map high enough to get into the kernel space
    ).value)

    mu.mem_map(GDT_ADDR, 0x1000) # Allocate a full page for the GDT

    # Popualte the GDT with data-segments
    writeSegmentDescriptor(mu, GDT_ADDR, 1, buildDataSegment())
    writeSegmentDescriptor(mu, GDT_ADDR, 8, buildDataSegment(privilege_level=0)) # Kernel mode segment

    # Populate the GDT with 32-bit and 64-bit code segments
    writeSegmentDescriptor(mu, GDT_ADDR, 4, buildCodeSegment(is64=False))
    writeSegmentDescriptor(mu, GDT_ADDR, 6, buildCodeSegment(is64=True))

    mu.mem_map(SYSRET_ADDR, 0x1000)
    if mode == UC_MODE_32:
        mu.mem_write(SYSRET_ADDR, b'\x0F\x07\x90') # sysret + nop
    elif mode == UC_MODE_64:
        mu.mem_write(SYSRET_ADDR, b'\x48\x0F\x07\x90') # sysretq + nop

    enterUsermode(mu, em) # Set the code protection level to 3 (usermode)

    if em.arch == 32:
        mu.reg_write(UC_X86_REG_CS, segmentSelector(index=4, priv_level=3)) # 0x23
    else:
        mu.reg_write(UC_X86_REG_CS, segmentSelector(index=6, priv_level=3)) # 0x33

    mu.reg_write(UC_X86_REG_SS, segmentSelector(index=1, priv_level=3)) # 0xB
    mu.reg_write(UC_X86_REG_DS, segmentSelector(index=1, priv_level=3)) # 0xB

    mu.reg_write(UC_X86_REG_TR, UcRegMMR(
        selector = segmentSelector(index=8, priv_level=0)
    ).value)

    try:
        codeLen = len(code)
        try:
            # mu.mem_map(0x00000000, 0x23050000)
            mu.mem_map(0x00001000, 0x2304F000)
            mu.beastPrimaryBacking = (0x1000, 0x23050000)

            # if mode == UC_MODE_64:
            #    mu.mem_map(0xFFFF000000000000, 0xFFFF00000000FFFF)
            # else:
            #    mu.mem_map(0xFFFF0000, 0xFFFFFFFF)
        except:
            print("memory loading error")

        try:
            mu.mem_map(STACK_ADDR-STACK_SIZE, STACK_SIZE, perms=UC_PROT_READ|UC_PROT_WRITE)
        except:
            print("Error creating stack")
        try:
            for vec in range(32):
                mu.mem_write(IDT_ADDR + vec * 16, buildIdtGateDescriptor(offset=EXTRA_ADDR))
        except Exception as e:
            print(f"Failed to initialize IDT: {traceback.format_exc()}")
        try:
            shared_data = KUSER_SHARED_DATA.create_page_buffer()
            shared_data.set_static_fields(em)
            mu.mmio_map(0x7FFE0000, 4096, read_kuser_shared_data, shared_data, None, None)
        except Exception as e:
            breakpoint()
            print(f"KUSER_SHARED_DATA loading error: {traceback.format_exc()}")
        primaryInfo = peDict["main"]
        primaryBase = int(primaryInfo.emBase)
        primarySize, _ = maps.computeImageSpan(primaryInfo)
        primaryName = primaryInfo.modName
        primaryMap = maps.getByName(primaryName)
        if primaryMap is None:
            conflict = maps.firstConflict(primaryBase, primarySize)
            if conflict is None:
                maps.add(primaryName, primaryBase, primarySize)
            elif conflict["name"] != "main" or conflict["base"] != primaryBase or conflict["size"] < primarySize:
                raise RuntimeError(f"primary image overlaps {conflict['name']}")
        elif primaryMap["base"] != primaryBase or primaryMap["size"] < primarySize:
            raise RuntimeError("primary image reservation does not match the PE")            
        mods = loadDlls(mu, fullPath, PE_path)
        exp.initSEH(mu)
        mu.mem_write(CODE_ADDR, code)
        mu.mem_write(EXTRA_ADDR, b'\xC3')
        mu.reg_write(UC_X86_REG_ESP, STACK_ADDR - 0x600)
        mu.reg_write(UC_X86_REG_EBP, STACK_ADDR)
        em.stack_bottom   = STACK_ADDR - STACK_SIZE 
        
        em.sehop_enforce  = True                  
        addImgsToEmulation(peDict, mu)

        if mode == UC_MODE_32:
            print(cya + "\n\t[*]" + res2 + " Emulating x86 PE file")
            cs = Cs(CS_ARCH_X86, CS_MODE_32)
            wa = allocateWinStructs32(mu, mods)
            em.process.winStructs = wa
            mu.msr_write(0xC000_0100, wa.tib_addr) # IA32_FS_BASE
        elif mode == UC_MODE_64:
            print(cya + "\n\t[*]" + res2 + " Emulating x86_64 PE file")
            cs = Cs(CS_ARCH_X86, CS_MODE_64)
            wa = allocateWinStructs64(mu, mods)
            em.process.winStructs = wa
            mu.msr_write(0xC000_0101, wa.tib_addr) # IA32_GS_BASE

        

        # initialize stack
        stackTop = STACK_ADDR - 0x600
        em.stack_top = stackTop
        # stackTopEBP = STACK_ADDR

        if mode == UC_MODE_32:
            mu.reg_write(UC_X86_REG_ESP, stackTop)
            mu.reg_write(UC_X86_REG_EBP, STACK_ADDR)
        elif mode == UC_MODE_64:
            stackTop &= ~0xF
            stackTop -= 0x20    # shadow space
            em.stack_top      = stackTop
            # stackTopEBP &= ~0xF
            # stackTopEBP -= 0x20   # shadow space
            mu.reg_write(UC_X86_REG_RSP, stackTop)
            mu.reg_write(UC_X86_REG_RBP, STACK_ADDR)

        PrimaryStartupFrame.install(mu, em, stackTop, peDict, ENTRY_ADDR)
        if mode == UC_MODE_64:
            emuSimVals.availMem = 0x444444444000

        
        PAGE_SIZE = 0x1000
        initial_guard = (stackTop - PAGE_SIZE) & ~(PAGE_SIZE - 1)
        if not maps.perms.setStackGuardPage(mu, initial_guard, True):
            print(f"[STACK] WARNING: no mapped stack page at 0x{initial_guard:x}")
        em.guard_page_addr = initial_guard
        exp.installSEHTerminator(mu, em, STACK_ADDR)
        exp.log(f"[DEBUG] right after installSEHTerminator: em.stack_top={hex(em.stack_top)} em.stack_bottom={hex(em.stack_bottom)}")
        term_addr = em.sehop_terminator
        raw = bytes(mu.mem_read(term_addr, 8))
        exp.log(f"[DEBUG] terminator raw bytes @ 0x{term_addr:x} immediately after install: {raw.hex()}")
        # addImgsToEmulation(peDict,mu)
        
        mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_READ_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_FETCH_PROT, exp.hook_invalid_mem, user_data=em)
        mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem_access, user_data=em)
        mu.hook_add(UC_HOOK_MEM_READ, hook_mem_access, user_data=em)
        #mu.hook_add(UC_HOOK_MEM_FETCH, check_guard_pages) # TODO: Consider only adding guard page hooks to guarded pages for performance
        mu.hook_add(UC_HOOK_CODE, hook_code)
        # mu.hook_add(UC_HOOK_CODE, hook_trace_range, begin=0x140014E1, end=0x14001500) # remove later

        mu.hook_add(UC_HOOK_INSN, hook_cpuid, None, aux1 = UC_X86_INS_CPUID)
        hook_timing(mu, hook_rdtsc,  em, insn=UC_X86_INS_RDTSC)
        hook_timing(mu, hook_rdtscp, em, insn=UC_X86_INS_RDTSCP)

        mu.hook_add(UC_HOOK_INTR, exp.hook_interrupt, user_data=em)
        if len(coverage_objects) > 0:
            startLoc = coverage_objects[0].address
            coverage_objects[0].dump_saved_info(mu)
            coverage_objects[0].inProgress = True
        else:
            startLoc = CODE_ADDR + em.entryOffset
    except Exception as e:
        print(e)
        print(traceback.format_exc())

    initCount = initializeMainLoadConfigSlots(mu, peDict["main"], maps,em)
    # print("[LOADCFG INIT]", peDict["main"].peName, "initialized slots:", initCount)
    # print (peDict["main"].runtimePointers)
    count = buildRuntimePointerTargets(mu, peDict["main"], maps, em)
    registerPrimaryProcess(mu, em) 
    #runProcessExecutionProbe(mu, em, r"C:\beast\test_binaries\beast_process_execution_probe_x64.exe")
    # print("[RUNTIME TARGETS] total initialized:", count)
    # verifyRuntimePointerTargets(mu, peDict["main"], em)
    # dumpRuntimePointerSlots(mu, peDict["main"], 20)

    maps.buildMainImageHash()
    # text = disasmToText(mu, 0x401662, num_bytes=0x40, em=em)
    # print(text)
    # text = disasmToText(mu, 0x401662, end_va=0x4016ca,  em=em)
    # print(text)
    


    # testingInfo(mu)

    # text = disasmToText(mu, 0x401662, end_va=0x4016ca, is64=False)
    # print(text)
    # if mode == UC_MODE_32:
    #     disasmInteractive(mu, ourEntryPoint, False,30,100)
    # elif mode == UC_MODE_64:
    #     disasmInteractive(mu, ourEntryPoint, True,30,100)

    # --- Emulation loop with SEH dispatch ---
    # Start the emulation
    # mu.emu_start(startLoc, (CODE_ADDR + em.entryOffset) + len(code))

    #CHANGE IF YOU WANT TO START SOMEWHERE ELSE
    # print(hex(ourEntryPoint))

    mu.ctl_exits_enabled(True) # this prevents unicorn from adding an automatic exit for the end address

    currentStart = ourEntryPoint
    em.stack_overflow = False
    em.unhandled_terminate = False
    while True:
        try:
            # Resume from SEH handler if one fired on the previous iteration
            exstack = exp.exceptionStack
            if exstack and exstack[-1].prev_pc != 0:
                currentStart = exstack[-1].prev_pc
                exstack[-1].prev_pc = 0
                stopProcess   = False
                stopProcessCC = False
                if exstack[-1].redirect_eip != 0:
                    currentStart = exstack[-1].redirect_eip
                    exstack[-1].redirect_eip = 0
                if mode == UC_MODE_32:
                    eip = mu.reg_read(UC_X86_REG_EIP)
                    readable = bytes(mu.mem_read(eip, 4))
                    # print(readable)
                else:
                    rip = mu.reg_read(UC_X86_REG_RIP)
                    currentStart = rip
                    print(f"[RESTART64] starting from RIP=0x{rip:016X}")
                    readable = bytes(mu.mem_read(rip, 8))
                    # print(readable)
                # mu.emu_start(currentStart, CODE_ADDR + len(code))
                runProcessEmulation(mu, em, currentStart, CODE_ADDR + len(code))

                if em.unhandled_terminate:
                    print("[SEH] unhandled terminate occurred.")
                    break
                print(f"[SEH] resuming emulation from 0x{currentStart:x}")
                continue


            # fake_start=0x00401000
            # fake_end=0x00401053

            # mu.emu_start(ourEntryPoint, fake_end)

            # mu.emu_start(currentStart, 0)
            runProcessEmulation(mu, em, currentStart, 0)

            break  # completed normally

        except UcError as e:
            if isinstance(e, exp.WindowsException) or e.errno == UC_ERR_EXCEPTION:
                if mode == UC_MODE_32:
                    eip = mu.reg_read(UC_X86_REG_EIP)
                    except_address = eip
                    msg = f'WindowsException[0x{e.errno:x}]' if isinstance(e, exp.WindowsException) else 'UC_ERR_EXCEPTION'
                    print(f"[SEH] {msg} at 0x{eip:x} - attempting dispatch")
                    try:
                        instr = bytes(mu.mem_read(eip, 1))
                    except:
                        instr = b''
                    exc_info       = None
                    if isinstance(e, exp.WindowsException):
                        except_code = e.errno
                        if e.fault_address is not None:
                            except_address = e.fault_address
                        exc_info       = getattr(e, 'exception_information', None)
                    elif instr == b'\xcc':      # INT3
                        except_code = exp.STATUS_BREAKPOINT
                    else:
                        except_code = exp.STATUS_ILLEGAL_INSTRUCTION

                    handled = exp.dispatchVEH(
                        mu, em,
                        except_code=except_code,
                        except_address=except_address, exception_information=exc_info
                    )
                    if em.unhandled_terminate:
                        print("[SEH] unhandled terminate occurred. Exception Info:", e)
                        break
                    if handled:
                        currentStart = mu.reg_read(UC_X86_REG_EIP)
                        print(f"[SEH] restarting from 0x{currentStart:x}")
                        continue
                    else:
                        outFile.write("[SEH] no UnhandledExceptionFilter registered - stopping")
                        if Configuration().emulation_verbose_mode:
                            print("[SEH] no UnhandledExceptionFilter registered - stopping")
                        em.unhandled_terminate=True
                        mu.emu_stop()
                        break
                else:
                    rip = mu.reg_read(UC_X86_REG_RIP)
                    except_address = rip
                    msg = f'WindowsException[0x{e.errno:x}]' if isinstance(e, exp.WindowsException) else 'UC_ERR_EXCEPTION'
                    print(f"[SEH] {msg} at 0x{rip:x} - attempting dispatch")
                    try:
                        instr = bytes(mu.mem_read(rip, 1))
                    except:
                        instr = b''
                    exc_info       = None
                    if isinstance(e, exp.WindowsException):
                        except_code = e.errno
                        if e.fault_address is not None:
                            except_address = e.fault_address
                        exc_info       = getattr(e, 'exception_information', None)
                    elif instr == b'\xcc':      # INT3
                        except_code = exp.STATUS_BREAKPOINT
                    else:
                        except_code = exp.STATUS_ILLEGAL_INSTRUCTION

                    handled = exp.dispatchVEH(
                        mu, em,
                        except_code=except_code,
                        except_address=except_address,
                        exception_information = exc_info,
                    )
                    if em.unhandled_terminate:
                        print("[SEH] unhandled terminate occurred. Exception Info:", e)
                        break
                    if handled:
                        currentStart = mu.reg_read(UC_X86_REG_RIP)
                        print(f"[SEH64] restarting from 0x{currentStart:x}")
                        continue
                    else:
                        outFile.write("[SEH] no valid exception handlers or invalid exception handler - stopping")
                        print("[SEH] no valid exception handlers or invalid exception handler - stopping")
                        mu.emu_stop()
                        break
            elif e.errno in (UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
                  UC_ERR_READ_PROT, UC_ERR_WRITE_PROT, UC_ERR_FETCH_PROT):
                is64 = (em.arch == 64)
                instr = mu.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)

                fault = getattr(em, 'last_mem_fault', None)
                if fault:
                    instr = fault.get('ip', instr)
                    is_write   = fault['access'] in (UC_MEM_WRITE_UNMAPPED, UC_MEM_WRITE_PROT)
                    fault_addr = fault['address']
                    em.last_mem_fault = None
                else:
                    is_write   = e.errno in (UC_ERR_WRITE_UNMAPPED, UC_ERR_WRITE_PROT)
                    fault_addr = 0
                    print(f"[MEM] WARNING: no stashed fault info, address unknown")
                
                parameters = [1 if is_write else 0, fault_addr]
                if not fault:
                    parameters = peDiagnostics.UnknownFaultAddress(parameters)
                handled = exp.dispatchVEH(mu, em,
                                      except_code=0xC0000005,
                                      except_address=instr,
                                      exception_information=parameters,
                                      resume_eip=instr)
                if em.unhandled_terminate:
                    print("[SEH] unhandled terminate occurred. Exception Info:", e)
                    break

                if handled:
                    currentStart = mu.reg_read(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP)
                    print(f"[SEH] restarting from 0x{currentStart:x}")
                    continue
                else:
                    print("[SEH] no valid exception handlers or invalid exception handler - stopping")
                    mu.emu_stop()
                    break
            else:
                print("Emulation error: ", e)
                print("Last address:", hex(finalAddress))
                print("Args: ", e.args)
                print()
                print(traceback.format_exc())
                #breakpoint()
                break

    findArtifacts()
    return mu

def showTravAdds():
    print ("TraversedAdds at restart:")
    myOut=""
    for each in traversedAdds:
        myOut+=hex(each) + gre+", "+whi
    print (myOut)

def runCoverageRestarts(mu, mode, data, em, maxRestarts):
    runs = 0
    originalLimit = em.maxCounter
    allowance = getattr(em, 'maxCoverageInstr', 0)
    if allowance:
        em.maxCounter = em.programCounter + allowance
    try:
        while coverage_objects and em.codeCoverage:
            before = programCounter
            didRestart = restartEmu(mu, mode, data)
            if didRestart:
                peDiagnostics.replayCount("restarts with guest progress" if programCounter != before else "restarts with no guest progress")
            if allowance and em.programCounter >= em.maxCounter:
                print(f"Coverage replay instruction limit reached ({allowance}).")
                coverage_objects.clear()
                coverageLiveAdds.clear()
                break
            if didRestart:
                runs += 1
            if runs >= maxRestarts:
                break
    finally:
        em.maxCounter = originalLimit

@apiTraceBoundary
def restartEmu(mu, mode, code):
    global cs
    global codeLen
    global stopProcessCC
    global stopProcess
    global lastAddress
    global restartAddress
    global restartCount
    global programCounter
    restartCount=programCounter
    stopProcessCC=False
    stopProcess=False
    codeLen = len(code)
    if getattr(mu, 'mfcGuestFrames', None):
        mu.mfcGuestFrames.clear()
    em.restartCCInProgress = True
    em.restartSeen=set()
    em.loopStates.clear()
    # showTravAdds()
    hybridReplay32 = em.arch == 32 and getattr(mu, 'beastHybridHooks', None) is not None
    if not hybridReplay32:
        em.showCCDebugInfo=True
    #attempt at pruning stale objects here...
    pruned = 0
    # print ("restartemu: size of coverage_objects", len(coverage_objects))


    while len(coverage_objects) > 0:
        startLoc = coverage_objects[0].address

        if startLoc == -1 or startLoc in deletedCoverageAdds or startLoc in traversedAdds:
            if em.verboseCoverageLogging:
                why = "-1"
                if startLoc in deletedCoverageAdds:
                    why = "deleted"
                elif startLoc in traversedAdds:
                    why = "traversed"
                print(cya + "\t[*] RestartEmu: Pruning stale coverage object " + hex(startLoc) + " reason: " + why + " queue: " + str(len(coverage_objects)) + res)
                print(cya + "\t[*] Pruned coverage object " + str(coverage_objects[0].coverage_num) + " addr " + hex(startLoc) +
                  " from " + hex(getattr(coverage_objects[0], "createdFrom", 0)) +
                  " why " + str(getattr(coverage_objects[0], "createdWhy", "")) +
                  " mnemonic " + str(getattr(coverage_objects[0], "createdMnemonic", "")) + res)
            coverage_objects[0].delete(0)
            # print ("done pruned")
            pruned += 1
        else:
            # print ("None pruned restartemu")
            saved = coverage_objects[0]
            missing = saved.missingRestoreWindow(mu)
            if missing is None:
                break
            peDiagnostics.replayCount("unrestorable snapshots skipped")
            label, address, length, hole = missing
            failures = getattr(mu, 'beastRestoreFailures', None)
            if failures is None:
                failures = mu.beastRestoreFailures = {}
            failures[missing] = failures.get(missing, 0) + 1
            if peDiagnostics.current() is not None:
                owner = next((site for lo, hi, site in reversed(getattr(mu, 'beastUnmappedWindows', ())) if lo <= hole < hi), 'unknown')
                message = f"* snapshot={saved.coverage_num} branch={getattr(saved, 'createdFrom', 0):#x} destination={startLoc:#x} {label}={address:#x} bytes={length} firstUnmapped={hole:#x} lastUnmap={owner}"
                if em.verboseCoverageLogging or (failures[missing] == 1 and len(failures) <= 3):
                    print(message)
                outFile.write(message + "\n")
            coverageLiveAdds.discard(startLoc)
            coverageAdds.discard(startLoc)
            coverage_objects.removePosition(coverage_objects.positionAt(0))

    if em.verboseCoverageLogging and pruned > 0:
        print(cya + "\t[*] Pruned " + str(pruned) + " stale coverage objects before restart" + res)

    peDiagnostics.replayCount("stale snapshots pruned", pruned)
    if len(coverage_objects) == 0:
        return False
    try:
        curCoverageObject=coverage_objects[0]
        startLoc = coverage_objects[0].address
        coverage_objects[0].dump_saved_info(mu)
        mu.reg_write(UC_X86_REG_EFLAGS, curCoverageObject.regs['eflags'])
        old_num= coverage_objects[0].coverage_num
        coverage_objects[0].delete(0)
        restartAddress=startLoc


    except Exception as e:
        message = f"Coverage restore failed at destination {startLoc:#x}"
        recordPeStop(mu, em, f'{message}: {e}', 'Coverage replay', count=programCounter)
        raise RuntimeError(message) from e

    try:
        if mode == UC_MODE_32:
            if em.verboseCoverageLogging:
                print(gre + "\t[!]"+res2+" Complete code coverage: "+gre+"restarting emulation"+res2+" at " + gre + hex(startLoc) + res2 + "."  , "counter: ", hex(programCounter))
            # if em.verbose:
            outFile.write("***** Complete code coverage: restarting emulation at " + hex(startLoc) + ".\n")
            if em.timeless_debugging_stack:
                stackFile.write("\n***** Complete code coverage: restarting emulation at " + hex(startLoc) + ". " + str(old_num)+ "\n")
            if hybridReplay32:
                cs = getattr(mu, 'beastReplayDecoder32', None)
                if cs is None:
                    cs = mu.beastReplayDecoder32 = Cs(CS_ARCH_X86, CS_MODE_32)
            else:
                cs = Cs(CS_ARCH_X86, CS_MODE_32)

        elif mode == UC_MODE_64:
            if em.verboseCoverageLogging:
                print(gre + "\t[!]"+res2+" Complete code coverage: "+gre+"restarting emulation"+res2+" at " + gre + hex(startLoc) + res2 + ".")
            # if em.verbose:
            outFile.write("\n***** Complete code coverage: restarting emulation at " + hex(startLoc) + ".\n")
            if em.timeless_debugging_stack:
                stackFile.write("\n***** Complete code coverage: restarting emulation at " + hex(startLoc) + ".\n")

            controller = getattr(mu, 'beastHybridHooks', None)
            cs = controller.decoder if isinstance(controller, HybridCoverageHooks) else Cs(CS_ARCH_X86, CS_MODE_64)
        # Start the emulation
        controller = getattr(mu, 'beastHybridHooks', None)
        until = startLoc + 0x88888888
        ip = UC_X86_REG_RIP if em.arch == 64 else UC_X86_REG_EIP
        originalStack = exp.exceptionStack[:]
        exp.exceptionStack.clear()
        markerDepth = len(getattr(em, 'dispatcher_marker_stack', ()))
        initialState = {name: getattr(em, name, None) for name in ('unhandled_terminate', 'handling_exception', 'esp_override', 'last_mem_fault', 'pendingGuardException', 'replayHandlerRefs')}
        em.unhandled_terminate = em.handling_exception = False
        em.esp_override = em.last_mem_fault = em.pendingGuardException = None
        em.replayHandlerRefs = {}
        previousFault = None
        previousReplayThread = getattr(em, 'completedDllReplayThread', None)
        thread = getattr(em.process, 'initialThread', None)
        previousCoverageThread = getattr(em, 'coverageReplayThread', None)
        resumeExited = thread is not None and thread.state == 'completed' and getattr(em.process, 'exited', False) and not getattr(getattr(em.process, 'loader', None), 'startupMainDll', False)
        if resumeExited:
            savedThread = (thread.state, thread.sliceInstructions, thread.pendingWait, thread.waitRequest, thread.pendingSuspend, thread.suspendCount)
            savedScheduler = (em.processExecutionYielded, em.processExecutionPending)
        try:
            em.coverageReplayThread = thread
            if resumeExited:
                thread.state = 'running'
                thread.sliceInstructions = 0
                em.process.exited = False
                em.processExecutionYielded = em.processExecutionPending = False
            loader = getattr(em.process, 'loader', None)
            em.completedDllReplayThread = None
            if (getattr(thread, 'state', None) == 'completed' and getattr(loader, 'startupMainDll', False)
                    and loader.initializationState == 'initialized'):
                em.completedDllReplayThread = thread
            while True:
                replayCountBefore = programCounter
                try:
                    if curCoverageObject.scheduleManagedReplay:
                        runProcessEmulation(mu, em, startLoc, until)
                    elif isinstance(controller, HybridCoverageHooks):
                        controller.run(mu, startLoc, until, em.process.initialThread)
                    else:
                        mu.emu_start(startLoc, until)
                    break
                except unicorn.UcError as error:
                    marker = (programCounter, mu.reg_read(ip), error.errno)
                    if marker == previousFault or not exp.dispatchReplayFault(mu, em, error) or em.unhandled_terminate:
                        raise
                    previousFault = marker
                    startLoc = mu.reg_read(ip)
                except Exception as error:
                    peDiagnostics.PeHostFailure.captureGuest(error, mu, em, thread, startLoc, programCounter != replayCountBefore)
                    raise
        finally:
            em.completedDllReplayThread = previousReplayThread
            em.coverageReplayThread = previousCoverageThread
            if resumeExited:
                thread.state, thread.sliceInstructions, thread.pendingWait, thread.waitRequest, thread.pendingSuspend, thread.suspendCount = savedThread
                em.processExecutionYielded, em.processExecutionPending = savedScheduler
                em.process.exited = True
            if getattr(mu, 'beastHostFaulted', False):
                if getattr(em, 'dispatcher_marker_stack', None):
                    del em.dispatcher_marker_stack[markerDepth:]
            else:
                while len(getattr(em, 'dispatcher_marker_stack', ())) > markerDepth:
                    exp.popDispatcherMarker(mu, em, None)
            for handle, (entry, count) in em.replayHandlerRefs.items():
                if exp.HandlesDict.get(handle) is entry:
                    entry.data["refCount"] = count
                    if exp.removableHandle(entry):
                        entry.forceHandleRelease()
                        if handle in em.vehHandlers:
                            em.vehHandlers.remove(handle)
                        if handle in em.vchHandlers:
                            em.vchHandlers.remove(handle)
            exp.exceptionStack[:] = originalStack
            for name, value in initialState.items():
                setattr(em, name, value)
        if em.verboseCoverageLogging:
            print("\n")
        return True
    # except UcError as e:
    except unicorn.UcError as e:
        print(e)
        restartCovObjects[restartAddress]=restartCoverage(mu,restartAddress,lastAddress, e, None, curCoverageObject)    # def __init__(self, restartAddress,lastAddress,UcError, otherError,covObj):
        # if em.verbose:
        outFile.write("***** Unicorn Emulation error around " + hex(lastAddress) + ": " + str(e) + "\n\n")
        return True
    except Exception:
        outFile.write("***** Emulation error around " + hex(lastAddress) + ":" + traceback.format_exc() + "\n\n")
        raise



n2=None

def printUncoveredRanges(missingRanges):
    if not missingRanges:
        print("No uncovered ranges.")
        return

    totalMissing = 0
    for start, end, size in missingRanges:
        totalMissing += size

    out=("\n========== UNCOVERED MAIN IMAGE RANGES ==========\n")
    out+=(f"Total Ranges : {len(missingRanges)}")
    out+=(f"\nTotal Bytes  : {totalMissing} (0x{totalMissing:X})")
    out+=("--------------------------------------------------\n")

    for start, end, size in missingRanges:
        out+=(
            f"\n0x{start:08X} - 0x{end:08X} "
            f"| size: {size:6d} (0x{size:X})"
        )

    out+=("\n==================================================\n\n")
    return out
def getMissingNonLibraryRanges(libraryStats):
    try:
        if not isinstance(libraryStats, dict):
            return []

        missingRanges = libraryStats.get("missingRanges", []) or []
        libraryRows = libraryStats.get("libraryRows", []) or []

        nonLibraryRanges = []

        for item in missingRanges:
            missingStart = int(item[0])
            missingEnd = int(item[1])

            if missingEnd < missingStart:
                continue

            overlapRanges = []

            for row in libraryRows:
                overlapStart = int(row.get("overlapStart", 0))
                overlapEnd = int(row.get("overlapEnd", -1))

                if overlapEnd < missingStart:
                    continue

                if overlapStart > missingEnd:
                    continue

                overlapStart = max(missingStart, overlapStart)
                overlapEnd = min(missingEnd, overlapEnd)

                if overlapStart <= overlapEnd:
                    overlapRanges.append((overlapStart, overlapEnd))

            if not overlapRanges:
                nonLibraryRanges.append((missingStart, missingEnd, (missingEnd - missingStart) + 1))
                continue

            overlapRanges.sort()

            mergedOverlaps = []
            curStart, curEnd = overlapRanges[0]

            i = 1
            while i < len(overlapRanges):
                start, end = overlapRanges[i]

                if start <= curEnd + 1:
                    if end > curEnd:
                        curEnd = end
                else:
                    mergedOverlaps.append((curStart, curEnd))
                    curStart, curEnd = start, end

                i += 1

            mergedOverlaps.append((curStart, curEnd))

            cursor = missingStart

            for libStart, libEnd in mergedOverlaps:
                if cursor < libStart:
                    start = cursor
                    end = libStart - 1
                    nonLibraryRanges.append((start, end, (end - start) + 1))

                if libEnd + 1 > cursor:
                    cursor = libEnd + 1

            if cursor <= missingEnd:
                nonLibraryRanges.append((cursor, missingEnd, (missingEnd - cursor) + 1))

        totalNonLibraryMissing = 0
        for start, end, size in nonLibraryRanges:
            totalNonLibraryMissing += int(size)

        libraryStats["nonLibraryMissingRanges"] = nonLibraryRanges
        libraryStats["nonLibraryMissingBytes"] = totalNonLibraryMissing

        return nonLibraryRanges

    except Exception as e:
        import traceback
        print(e)
        print(traceback.format_exc())
        return []


def printUncoveredNonLibraryRanges(missingRanges):
    if not missingRanges:
        out = "\n========== UNCOVERED MAIN IMAGE RANGES NOT ACCOUNTED FOR BY LIBRARY CODE ==========\n"
        out += "Total Ranges : 0\n"
        out += "Total Bytes  : 0 (0x0)\n"
        out += "--------------------------------------------------\n"
        out += "No uncovered non-library ranges.\n"
        out += "==================================================\n\n"
        return out

    totalMissing = 0

    for start, end, size in missingRanges:
        totalMissing += int(size)

    out = "\n========== UNCOVERED MAIN IMAGE RANGES NOT ACCOUNTED FOR BY LIBRARY CODE ==========\n"
    out += f"Total Ranges : {len(missingRanges)}"
    out += f"\nTotal Bytes  : {totalMissing} (0x{totalMissing:X})"
    out += "\n--------------------------------------------------\n"

    for start, end, size in missingRanges:
        out += (
            f"\n0x{start:08X} - 0x{end:08X} "
            f"| size: {size:6d} (0x{size:X})"
        )

    out += "\n==================================================\n\n"

    return out


def reportMissingNonLibraryCodeRanges(libraryStats):
    try:
        nonLibraryMissingRanges = getMissingNonLibraryRanges(libraryStats)
        return printUncoveredNonLibraryRanges(nonLibraryMissingRanges)
    except Exception as e:
        import traceback
        return "[MISSING NON-LIBRARY CODE REPORT ERROR]\n" + str(e) + "\n" + traceback.format_exc()


def calcCoverage(zeroRanges, int3Ranges, nopRanges, ud2Ranges, trapRanges):
    try:
        execCovered = set()
        dataCovered = set()
        execSectionBytes = set()

        main = peDict.get("main")
        if not main:
            # return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()
            return calcCoverageZeroReturn()

        mainBase = int(getattr(main, "emBase", 0) or 0)
        if not mainBase:
            # return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()
            return calcCoverageZeroReturn()

        mainMap = maps.getByBase(mainBase)
        if mainMap:
            imageStart = int(mainMap["base"])
            imageEnd = int(mainMap["end"])
        else:
            imageStart = mainBase
            try:
                imageEnd = mainBase + int(main.pe.OPTIONAL_HEADER.SizeOfImage or 0)
            except Exception:
                imageEnd = mainBase

        # Build the universe of bytes that belong to executable sections only
        for sec in main.sections:
            # if not sec.get("is_executable", False):
                # continue

            startAddr = mainBase + int(sec.get("rva", 0) or 0)
            if not maps.perms.isExecutable(startAddr):
                continue
            secSize = max(int(sec.get("vsize", 0) or 0), int(sec.get("raw_size", 0) or 0))
            if secSize <= 0:
                continue

            endAddr = startAddr + secSize

            if startAddr < imageStart:
                startAddr = imageStart
            if endAddr > imageEnd:
                endAddr = imageEnd

            address = startAddr
            while address < endAddr:
                execSectionBytes.add(address)
                address += 1

        # 1) Executed bytes actually traversed anywhere in the main image
        #   (even if they are in non-executable sections)
        for address in traversedAdds:
            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if maps.isInMainImageHash(byteAddr):
                    execCovered.add(byteAddr)
                i += 1

        # Coverage universe:
        # executable-section bytes + actually executed bytes outside those sections
        totalConsideredBytesSet = execSectionBytes | execCovered
        totalConsideredBytes = len(totalConsideredBytesSet)

        if totalConsideredBytes <= 0:
            # return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()
            return calcCoverageZeroReturn()

        # 2) Data bytes from mem reads/writes:
        #   only consider them if they are inside executable sections
        #   and not already executed
        for address in bAddRead:
            if address in execSectionBytes:
                if address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if address in execSectionBytes:
                if address not in execCovered:
                    dataCovered.add(address)

        totalCovered = execCovered | dataCovered

        # 3) Zero-padding bytes:
        #   only consider them if they are inside executable sections
        #   and not already executed / already counted
        for startAddr, endAddr, runLen in (zeroRanges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 4) Int3-padding bytes
        for startAddr, endAddr, runLen in (int3Ranges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 5) NOP / multi-NOP padding bytes
        for startAddr, endAddr, runLen in (nopRanges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 6) UD2 bytes
        for startAddr, endAddr, runLen in (ud2Ranges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 7) Trap-style bytes (F4 / F1)
        for startAddr, endAddr, runLen in (trapRanges or []):
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in execCovered and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / totalConsideredBytes
        pctData = (dataBytes * 100.0) / totalConsideredBytes
        pctTotal = (totalBytes * 100.0) / totalConsideredBytes

        # print("totalConsideredBytes:", totalConsideredBytes)
        # print("execSectionBytes:", len(execSectionBytes))
        # print("execBytes:", execBytes)
        # print("dataBytes:", dataBytes)
        # print("totalBytes:", totalBytes)
        # print("libraryBytes:", libraryStats.get("libraryBytes", 0))
        # print("accountedBytes:", libraryStats.get("accountedBytes", totalBytes))
        # print("missingBytesBeforeLibrary:", libraryStats.get("missingBytesBeforeLibrary", 0))
        # print("missingBytes:", libraryStats.get("missingBytes", 0))
        # print("pctExec:", pctExec)
        # print("pctData:", pctData)
        # print("pctTotal:", pctTotal)
        # print("pctLibrary:", libraryStats.get("pctLibrary", 0.0))
        # print("pctAccounted:", libraryStats.get("pctAccounted", pctTotal))
        # print("pctMissingBeforeLibrary:", libraryStats.get("pctMissingBeforeLibrary", 0.0))
        # print("pctMissing:", libraryStats.get("pctMissing", 0.0))
        # print("patLibraryMatches:", libraryStats.get("patLibraryMatches", 0))
        # print("libraryOverlapRows:", len(libraryStats.get("libraryRows", []) or []))

        missingRanges = getUncoveredMainImageRanges(totalCovered)
        libraryStats = calcMissingLibraryCoverageStatsFromRanges(missingRanges, totalBytes, totalConsideredBytes)
        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered, libraryStats

    except Exception as e:		
        print(e)
        print(traceback.format_exc())
        return calcCoverageZeroReturn()
        
def calcCoverageOLD4(zeroRanges, int3Ranges):
    print("calcCoverage")
    global traversedAdds
    global traversedAddsDict
    global bAddRead
    global bAddWrite
    global maps
    global peDict

    try:
        execCovered = set()
        dataCovered = set()
        execSectionBytes = set()

        main = peDict.get("main")
        if not main:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        mainBase = int(getattr(main, "emBase", 0) or 0)
        if not mainBase:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        mainMap = maps.getByBase(mainBase)
        if mainMap:
            imageStart = int(mainMap["base"])
            imageEnd = int(mainMap["end"])
        else:
            imageStart = mainBase
            try:
                imageEnd = mainBase + int(main.pe.OPTIONAL_HEADER.SizeOfImage or 0)
            except Exception:
                imageEnd = mainBase

        # Build the universe of bytes that belong to executable sections only
        for sec in main.sections:
            # if not sec.get("is_executable", False):
            #	 continue

            startAddr = mainBase + int(sec.get("rva", 0) or 0)
            if not maps.perms.isExecutable(startAddr):
                continue
            secSize = max(int(sec.get("vsize", 0) or 0), int(sec.get("raw_size", 0) or 0))
            if secSize <= 0:
                continue

            endAddr = startAddr + secSize

            if startAddr < imageStart:
                startAddr = imageStart
            if endAddr > imageEnd:
                endAddr = imageEnd

            address = startAddr
            while address < endAddr:
                execSectionBytes.add(address)
                address += 1

        totalExecutableBytes = len(execSectionBytes)
        if totalExecutableBytes <= 0:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        # 1) Executable bytes actually traversed, but only inside executable sections
        for address in traversedAdds:
            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if byteAddr in execSectionBytes:
                    execCovered.add(byteAddr)
                i += 1

        # 2) Data bytes from mem reads/writes, but only if they are inside executable sections
        #	and not already executed
        for address in bAddRead:
            if address in execSectionBytes:
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if address in execSectionBytes:
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        totalCovered = execCovered | dataCovered

        # 3) Zero-padding bytes inside executable sections:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        for startAddr, endAddr, runLen in zeroRanges:
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in traversedAdds and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 4) Int3-padding bytes inside executable sections:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        for startAddr, endAddr, runLen in int3Ranges:
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if address in execSectionBytes:
                    if address not in traversedAdds and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / totalExecutableBytes
        pctData = (dataBytes * 100.0) / totalExecutableBytes
        pctTotal = (totalBytes * 100.0) / totalExecutableBytes

        print("totalExecutableBytes:", totalExecutableBytes)
        print("execBytes:", execBytes)
        print("dataBytes:", dataBytes)
        print("totalBytes:", totalBytes)
        print("pctExec:", pctExec)
        print("pctData:", pctData)
        print("pctTotal:", pctTotal)

        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

def calcCoverageOLD3(zeroRanges, int3Ranges):
    print("calcCoverage")
    global traversedAdds
    global traversedAddsDict
    global bAddRead
    global bAddWrite
    global codeLen
    global maps

    try:
        if not isinstance(codeLen, int) or codeLen <= 0:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        execCovered = set()
        dataCovered = set()

        # 1) Executable bytes in the main image only
        for address in traversedAdds:
            if not maps.isInMainImageHash(address):
                continue

            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if maps.isInMainImageHash(byteAddr):
                    execCovered.add(byteAddr)
                i += 1

        # 2) Data bytes from mem reads/writes in the main image only,
        #	and not already executed
        for address in bAddRead:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        totalCovered = execCovered | dataCovered

        # 3) Zero-padding bytes:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        for startAddr, endAddr, runLen in zeroRanges:
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if maps.isInMainImageHash(address):
                    if address not in traversedAdds and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        # 4) Int3-padding bytes:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        for startAddr, endAddr, runLen in int3Ranges:
            if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                continue
            if endAddr < startAddr:
                continue

            address = startAddr
            while address <= endAddr:
                if maps.isInMainImageHash(address):
                    if address not in traversedAdds and address not in totalCovered:
                        dataCovered.add(address)
                        totalCovered.add(address)
                address += 1

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / codeLen
        pctData = (dataBytes * 100.0) / codeLen
        pctTotal = (totalBytes * 100.0) / codeLen

        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

def calcCoverageOLD2(zeroRanges=None):
    print("calcCoverage")
    global traversedAdds
    global traversedAddsDict
    global bAddRead
    global bAddWrite
    global codeLen
    global maps

    try:
        if not isinstance(codeLen, int) or codeLen <= 0:
            return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

        execCovered = set()
        dataCovered = set()

        # 1) Executable bytes in the main image only
        for address in traversedAdds:
            if not maps.isInMainImageHash(address):
                continue

            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if maps.isInMainImageHash(byteAddr):
                    execCovered.add(byteAddr)
                i += 1

        # 2) Data bytes from mem reads/writes in the main image only,
        #	and not already executed
        for address in bAddRead:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        totalCovered = execCovered | dataCovered

        # 3) Zero-padding bytes:
        #	if already exec/data, keep that classification
        #	if neither, classify as data
        if zeroRanges:
            for startAddr, endAddr, runLen in zeroRanges:
                if not isinstance(startAddr, int) or not isinstance(endAddr, int):
                    continue
                if endAddr < startAddr:
                    continue

                address = startAddr
                while address <= endAddr:
                    if maps.isInMainImageHash(address):
                        if address not in traversedAdds and address not in totalCovered:
                            dataCovered.add(address)
                            totalCovered.add(address)
                    address += 1

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / codeLen
        pctData = (dataBytes * 100.0) / codeLen
        pctTotal = (totalBytes * 100.0) / codeLen

        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set()

def calcCoverageOLD():
    print("calcCoverage")
    global traversedAdds
    global traversedAddsDict
    global bAddRead
    global bAddWrite
    global codeLen
    global maps

    try:
        if not isinstance(codeLen, int) or codeLen <= 0:
            return 0, 0, 0, 0.0, 0.0, 0.0

        execCovered = set()
        dataCovered = set()

        # 1) Executable bytes in the main image only
        for address in traversedAdds:
            if not maps.isInMainImageHash(address):
                continue

            size = traversedAddsDict.get(address, 1)
            if not isinstance(size, int) or size <= 0:
                continue

            if size > 15:
                size = 15

            i = 0
            while i < size:
                byteAddr = address + i
                if maps.isInMainImageHash(byteAddr):
                    execCovered.add(byteAddr)
                i += 1

        # 2) Data bytes in the main image only, and not already executed
        for address in bAddRead:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        for address in bAddWrite:
            if maps.isInMainImageHash(address):
                if address not in traversedAdds and address not in execCovered:
                    dataCovered.add(address)

        # 3) Union of executable + data
        totalCovered = execCovered | dataCovered

        execBytes = len(execCovered)
        dataBytes = len(dataCovered)
        totalBytes = len(totalCovered)

        pctExec = (execBytes * 100.0) / codeLen
        pctData = (dataBytes * 100.0) / codeLen
        pctTotal = (totalBytes * 100.0) / codeLen

        return execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered
    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(),set()

_NOP_PADDING_PATTERNS = (
    b"\x66\x0F\x1F\x84\x00\x00\x00\x00\x00",
    b"\x0F\x1F\x84\x00\x00\x00\x00\x00",
    b"\x0F\x1F\x80\x00\x00\x00\x00",
    b"\x66\x0F\x1F\x44\x00\x00",
    b"\x0F\x1F\x44\x00\x00",
    b"\x0F\x1F\x40\x00",
    b"\x0F\x1F\x00",
    b"\x66\x90",
    b"\x90",
)

def countOtherPaddingRuns(buf: bytes, baseAddress: int = 0, minNopLen: int = 1, minUd2Len: int = 2, minTrapLen: int = 2):
    baseAddress = int(baseAddress)

    if isinstance(buf, memoryview):
        buf = buf.tobytes()
    elif isinstance(buf, bytearray):
        buf = bytes(buf)

    totalNopBytes = 0
    nopRanges = []

    totalUd2Bytes = 0
    ud2Ranges = []

    totalTrapBytes = 0
    trapRanges = []

    n = len(buf)

    # 1) NOP / multi-byte NOP padding
    i = 0
    while i < n:
        start = i
        matchedAny = False

        while i < n:
            matchLen = 0

            for pat in _NOP_PADDING_PATTERNS:
                if buf.startswith(pat, i):
                    matchLen = len(pat)
                    break

            if matchLen == 0:
                break

            matchedAny = True
            i += matchLen

        if matchedAny:
            runLen = i - start
            if runLen >= minNopLen:
                startAddr = baseAddress + start
                endAddr = baseAddress + i - 1
                nopRanges.append((startAddr, endAddr, runLen))
                totalNopBytes += runLen
        else:
            i += 1

    # 2) UD2 runs (0F 0B)
    i = 0
    while i < (n - 1):
        if buf[i:i+2] == b"\x0F\x0B":
            start = i
            i += 2

            while i < (n - 1) and buf[i:i+2] == b"\x0F\x0B":
                i += 2

            runLen = i - start
            if runLen >= minUd2Len:
                startAddr = baseAddress + start
                endAddr = baseAddress + i - 1
                ud2Ranges.append((startAddr, endAddr, runLen))
                totalUd2Bytes += runLen
        else:
            i += 1

    # 3) F4 / F1 runs
    i = 0
    while i < n:
        if buf[i] == 0xF4 or buf[i] == 0xF1:
            start = i
            i += 1

            while i < n and (buf[i] == 0xF4 or buf[i] == 0xF1):
                i += 1

            runLen = i - start
            if runLen >= minTrapLen:
                startAddr = baseAddress + start
                endAddr = baseAddress + i - 1
                trapRanges.append((startAddr, endAddr, runLen))
                totalTrapBytes += runLen
        else:
            i += 1

    return totalNopBytes, nopRanges, totalUd2Bytes, ud2Ranges, totalTrapBytes, trapRanges

def getUncoveredMainImageRanges(totalCovered):
    global maps
    global peDict

    try:
        main = peDict.get("main")
        if not main:
            return []

        emBase = int(getattr(main, "emBase", 0) or 0)
        if not emBase:
            return []

        e = maps.getByBase(emBase)
        if not e:
            return []

        execRanges = []

        for sec in main.sections:
            # if not sec.get("is_executable", False):
                # continue

            start = emBase + int(sec.get("rva", 0) or 0)
            if not maps.perms.isExecutable(start):
                continue
            size = max(int(sec.get("vsize", 0) or 0), int(sec.get("raw_size", 0) or 0))
            end = start + size

            if start < int(e["base"]):
                start = int(e["base"])
            if end > int(e["end"]):
                end = int(e["end"])

            if start < end:
                execRanges.append((start, end))

        if not execRanges:
            return []

        execRanges.sort()

        mergedExecRanges = []
        curStart, curEnd = execRanges[0]

        i = 1
        while i < len(execRanges):
            start, end = execRanges[i]

            if start <= curEnd:
                if end > curEnd:
                    curEnd = end
            else:
                mergedExecRanges.append((curStart, curEnd))
                curStart, curEnd = start, end

            i += 1

        mergedExecRanges.append((curStart, curEnd))

        missingRanges = []

        for start, end in mergedExecRanges:
            inGap = False
            gapStart = 0

            address = start
            while address < end:
                if address not in totalCovered:
                    if not inGap:
                        inGap = True
                        gapStart = address
                else:
                    if inGap:
                        gapEnd = address - 1
                        missingRanges.append((gapStart, gapEnd, (gapEnd - gapStart) + 1))
                        inGap = False
                address += 1

            if inGap:
                gapEnd = end - 1
                missingRanges.append((gapStart, gapEnd, (gapEnd - gapStart) + 1))

        return missingRanges

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return []

def getUncoveredMainImageRangesOld(totalCovered):
    global maps
    global peDict

    try:
        main = peDict.get("main")
        emBase = int(getattr(main, "emBase", 0))
        VirtualAdd = int(getattr(main, "VirtualAdd", 0))

        e = maps.getByBase(emBase)


        start = int(e["base"] + VirtualAdd)
        end = int(e["end"])  # exclusive

        missingRanges = []

        inGap = False
        gapStart = 0

        address = start
        while address < end:
            if address not in totalCovered:
                if not inGap:
                    inGap = True
                    gapStart = address
            else:
                if inGap:
                    gapEnd = address - 1
                    missingRanges.append(
                        (gapStart, gapEnd, (gapEnd - gapStart) + 1)
                    )
                    inGap = False
            address += 1

        if inGap:
            gapEnd = end - 1
            missingRanges.append(
                (gapStart, gapEnd, (gapEnd - gapStart) + 1)
            )

        return missingRanges

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return []
    
def printBytesWithOffsets(buf: bytes, baseAddress: int = 0, maxBytes: int = 100):
    baseAddress = int(baseAddress)

    if isinstance(buf, memoryview):
        buf = buf.tobytes()
    elif isinstance(buf, bytearray):
        buf = bytes(buf)

    limit = len(buf)
    if maxBytes < limit:
        limit = maxBytes

    i = 0
    while i < limit:
        relOffset = i
        absAddr = baseAddress + i
        byteVal = buf[i]
        print(f"{relOffset:08X}  0x{absAddr:08X}  {byteVal:02X}")
        i += 1




def patMatchDisplayNameSafe(m):
    try:
        if "bsp" in globals() and hasattr(bsp, "matchDisplayName"):
            return str(bsp.matchDisplayName(m))
    except Exception:
        pass

    try:
        if getattr(m, "aliases", None):
            return str(getattr(m, "name", "?")) + " aliases=" + ",".join(list(getattr(m, "aliases", []) or [])[:4])
        return str(getattr(m, "name", "?"))
    except Exception:
        return "?"


def getPatLibraryIdMap(main):
    try:
        idMap = getattr(main, "patLibraryIdByRva", None)
        if idMap is not None and len(idMap) > 0:
            return idMap
    except Exception:
        pass

    try:
        if "bsp" in globals() and hasattr(bsp, "buildPatLookups"):
            bsp.buildPatLookups(main)
            idMap = getattr(main, "patLibraryIdByRva", None)
            if idMap is not None and len(idMap) > 0:
                return idMap
    except Exception as e:
        print("getPatLibraryIdMap failed", e)

    return None



def patMatchDisplayNameForCoverage(m):
    try:
        if "bsp" in globals() and hasattr(bsp, "matchDisplayName"):
            return str(bsp.matchDisplayName(m))
    except Exception:
        pass

    try:
        return str(getattr(m, "name", "?"))
    except Exception:
        return "?"

def pctPart(part, whole):
    try:
        whole = int(whole)
        if whole <= 0:
            return 0.0
        return (float(int(part or 0)) / float(whole)) * 100.0
    except Exception:
        return 0.0


def emptyLibraryStats(totalBytes=0, totalConsideredBytes=0):
    totalBytes = int(totalBytes or 0)
    totalConsideredBytes = int(totalConsideredBytes or 0)
    missingBytes = max(0, totalConsideredBytes - totalBytes)

    return {
        "missingRanges": [],
        "libraryRows": [],
        "libraryBytes": 0,
        "pctLibrary": 0.0,
        "accountedBytes": totalBytes,
        "pctAccounted": pctPart(totalBytes, totalConsideredBytes),
        "missingBytesBeforeLibrary": missingBytes,
        "pctMissingBeforeLibrary": pctPart(missingBytes, totalConsideredBytes),
        "missingBytes": missingBytes,
        "pctMissing": pctPart(missingBytes, totalConsideredBytes),
        "uniqueLibraryMatches": 0,
        "patLibraryMatches": 0,
    }


def calcCoverageZeroReturn():
    return 0, 0, 0, 0.0, 0.0, 0.0, set(), set(), set(), emptyLibraryStats(0, 0)


def patMatchDisplayNameForCoverage(m):
    try:
        if "bsp" in globals() and hasattr(bsp, "matchDisplayName"):
            return str(bsp.matchDisplayName(m))
    except Exception:
        pass

    try:
        name = str(getattr(m, "name", "?"))
        aliases = list(getattr(m, "aliases", []) or [])
        if aliases:
            return name + " aliases=" + ",".join(aliases[:4])
        return name
    except Exception:
        return "?"


def calcMissingLibraryCoverageStatsFromRanges(missingRanges, totalBytes, totalConsideredBytes):
    global peDict

    stats = emptyLibraryStats(totalBytes, totalConsideredBytes)
    stats["missingRanges"] = list(missingRanges or [])

    try:
        main = peDict.get("main")
        if not main:
            return stats

        emBase = int(getattr(main, "emBase", 0) or 0)
        if not emBase:
            return stats

        matches = getattr(main, "patLibraryMatchesFinal", []) or []
        stats["patLibraryMatches"] = len(matches)

        if not matches:
            return stats

        libraryRows = []
        libraryByteSet = set()
        uniqueMatches = set()
        seenRows = set()

        for item in stats["missingRanges"]:
            missingStart = int(item[0])
            missingEnd = int(item[1])
            missingSize = int(item[2]) if len(item) > 2 else (missingEnd - missingStart) + 1

            if missingEnd < missingStart:
                continue

            for m in matches:
                libSize = int(getattr(m, "size", 0) or 0)
                if libSize <= 0:
                    continue

                libStart = int(getattr(m, "emuVa", 0) or 0)
                if not libStart:
                    libStart = emBase + int(getattr(m, "rva", 0) or 0)

                libEnd = libStart + libSize - 1

                if libEnd < missingStart:
                    continue

                if libStart > missingEnd:
                    continue

                overlapStart = max(missingStart, libStart)
                overlapEnd = min(missingEnd, libEnd)

                if overlapEnd < overlapStart:
                    continue

                overlapSize = (overlapEnd - overlapStart) + 1
                name = patMatchDisplayNameForCoverage(m)

                rowKey = (missingStart, missingEnd, overlapStart, overlapEnd, libStart, libEnd, name)
                if rowKey in seenRows:
                    continue

                seenRows.add(rowKey)

                addr = overlapStart
                while addr <= overlapEnd:
                    libraryByteSet.add(addr)
                    addr += 1

                uniqueMatches.add((int(getattr(m, "rva", 0) or 0), libSize, str(getattr(m, "name", ""))))

                libraryRows.append({
                    "missingStart": missingStart,
                    "missingEnd": missingEnd,
                    "missingSize": missingSize,
                    "overlapStart": overlapStart,
                    "overlapEnd": overlapEnd,
                    "overlapSize": overlapSize,
                    "libraryStart": libStart,
                    "libraryEnd": libEnd,
                    "librarySize": libSize,
                    "name": name,
                })

        libraryBytes = len(libraryByteSet)
        accountedBytes = int(totalBytes or 0) + int(libraryBytes)
        missingBytesBeforeLibrary = max(0, int(totalConsideredBytes or 0) - int(totalBytes or 0))
        missingBytes = max(0, int(totalConsideredBytes or 0) - accountedBytes)

        stats["libraryRows"] = libraryRows
        stats["libraryBytes"] = int(libraryBytes)
        stats["pctLibrary"] = pctPart(libraryBytes, totalConsideredBytes)
        stats["accountedBytes"] = int(accountedBytes)
        stats["pctAccounted"] = pctPart(accountedBytes, totalConsideredBytes)
        stats["missingBytesBeforeLibrary"] = int(missingBytesBeforeLibrary)
        stats["pctMissingBeforeLibrary"] = pctPart(missingBytesBeforeLibrary, totalConsideredBytes)
        stats["missingBytes"] = int(missingBytes)
        stats["pctMissing"] = pctPart(missingBytes, totalConsideredBytes)
        stats["uniqueLibraryMatches"] = len(uniqueMatches)

        return stats

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return stats
def calcMissingLibraryCoverageStats(totalCovered, totalBytes, totalConsideredBytes):
    global peDict

    stats = emptyLibraryStats(totalBytes, totalConsideredBytes)

    try:
        main = peDict.get("main")
        if not main:
            return stats

        emBase = int(getattr(main, "emBase", 0) or 0)
        if not emBase:
            return stats

        matches = getattr(main, "patLibraryMatchesFinal", []) or []
        if not matches:
            return stats

        idMap = getPatLibraryIdMapForCoverage(main)
        if idMap is None or len(idMap) == 0:
            return stats

        missingRanges = libraryStats.get("missingRanges", [])
        if not missingRanges:
            missingRanges = getUncoveredMainImageRanges(totalCovered)

        libraryBytes = 0
        libraryRows = []
        uniqueMatches = set()

        for item in missingRanges:
            missingStart = int(item[0])
            missingEnd = int(item[1])
            missingSize = int(item[2]) if len(item) > 2 else (missingEnd - missingStart) + 1

            if missingEnd < missingStart:
                continue

            curId = 0
            curStart = 0
            addr = missingStart

            while addr <= missingEnd:
                rva = addr - emBase
                matchId = 0

                if rva >= 0 and rva < len(idMap):
                    matchId = int(idMap[rva])

                if matchId != curId:
                    if curId != 0 and curId - 1 < len(matches):
                        runEnd = addr - 1
                        m = matches[curId - 1]
                        overlapSize = (runEnd - curStart) + 1
                        libStart = int(getattr(m, "emuVa", 0) or (emBase + int(getattr(m, "rva", 0) or 0)))
                        libSize = int(getattr(m, "size", 0) or 0)
                        libEnd = libStart + libSize - 1 if libSize else libStart
                        libraryBytes += overlapSize
                        uniqueMatches.add((int(getattr(m, "rva", 0) or 0), int(getattr(m, "size", 0) or 0), str(getattr(m, "name", ""))))
                        libraryRows.append({"missingStart": missingStart, "missingEnd": missingEnd, "missingSize": missingSize, "overlapStart": curStart, "overlapEnd": runEnd, "overlapSize": overlapSize, "libraryStart": libStart, "libraryEnd": libEnd, "librarySize": libSize, "name": patMatchDisplayNameForCoverage(m)})

                    curId = matchId
                    curStart = addr

                addr += 1

            if curId != 0 and curId - 1 < len(matches):
                runEnd = missingEnd
                m = matches[curId - 1]
                overlapSize = (runEnd - curStart) + 1
                libStart = int(getattr(m, "emuVa", 0) or (emBase + int(getattr(m, "rva", 0) or 0)))
                libSize = int(getattr(m, "size", 0) or 0)
                libEnd = libStart + libSize - 1 if libSize else libStart
                libraryBytes += overlapSize
                uniqueMatches.add((int(getattr(m, "rva", 0) or 0), int(getattr(m, "size", 0) or 0), str(getattr(m, "name", ""))))
                libraryRows.append({"missingStart": missingStart, "missingEnd": missingEnd, "missingSize": missingSize, "overlapStart": curStart, "overlapEnd": runEnd, "overlapSize": overlapSize, "libraryStart": libStart, "libraryEnd": libEnd, "librarySize": libSize, "name": patMatchDisplayNameForCoverage(m)})

        accountedBytes = int(totalBytes or 0) + int(libraryBytes)
        missingBytesBeforeLibrary = max(0, int(totalConsideredBytes or 0) - int(totalBytes or 0))
        missingBytes = max(0, int(totalConsideredBytes or 0) - accountedBytes)

        stats["missingRanges"] = missingRanges
        stats["libraryRows"] = libraryRows
        stats["libraryBytes"] = int(libraryBytes)
        stats["pctLibrary"] = pctPart(libraryBytes, totalConsideredBytes)
        stats["accountedBytes"] = int(accountedBytes)
        stats["pctAccounted"] = pctPart(accountedBytes, totalConsideredBytes)
        stats["missingBytesBeforeLibrary"] = int(missingBytesBeforeLibrary)
        stats["pctMissingBeforeLibrary"] = pctPart(missingBytesBeforeLibrary, totalConsideredBytes)
        stats["missingBytes"] = int(missingBytes)
        stats["pctMissing"] = pctPart(missingBytes, totalConsideredBytes)
        stats["uniqueLibraryMatches"] = len(uniqueMatches)

        return stats

    except Exception as e:
        print(e)
        print(traceback.format_exc())
        return stats

def reportMissingLibraryCodeRanges(libraryStats, maxNameLen=180):
    try:
        if libraryStats is None:
            libraryStats = emptyLibraryStats(0, 0)

        if not isinstance(libraryStats, dict):
            out = "\n========== MISSING CODE ACCOUNTED FOR BY LIBRARY CODE ==========\n"
            out += "ERROR: expected libraryStats dict, got " + str(type(libraryStats)) + "\n"
            return out

        out = "\n========== MISSING CODE ACCOUNTED FOR BY LIBRARY CODE ==========\n"
        out += "missing ranges checked: " + str(len(libraryStats.get("missingRanges", []) or [])) + "\n"
        out += "pat library matches available: " + str(libraryStats.get("patLibraryMatches", 0)) + "\n"
        out += "library-overlap rows: " + str(len(libraryStats.get("libraryRows", []) or [])) + "\n"
        out += "unique library matches: " + str(libraryStats.get("uniqueLibraryMatches", 0)) + "\n"
        out += "libraryBytes: " + str(libraryStats.get("libraryBytes", 0)) + "\n"
        out += "pctLibrary: " + str(libraryStats.get("pctLibrary", 0.0)) + "\n"
        out += "--------------------------------------------------\n"

        for row in libraryStats.get("libraryRows", []) or []:
            name = str(row.get("name", "?"))
            if maxNameLen and len(name) > int(maxNameLen):
                name = name[:int(maxNameLen)] + "...[truncated]"

            out += "missing=0x{:08X}-0x{:08X} size=0x{:X} | overlap=0x{:08X}-0x{:08X} size=0x{:X} | library=0x{:08X}-0x{:08X} size=0x{:X} | {}\n".format(
                int(row.get("missingStart", 0)),
                int(row.get("missingEnd", 0)),
                int(row.get("missingSize", 0)),
                int(row.get("overlapStart", 0)),
                int(row.get("overlapEnd", 0)),
                int(row.get("overlapSize", 0)),
                int(row.get("libraryStart", 0)),
                int(row.get("libraryEnd", 0)),
                int(row.get("librarySize", 0)),
                name
            )

        if not libraryStats.get("libraryRows", []):
            out += "no missing ranges overlapped identified library code\n"

        return out

    except Exception as e:
        import traceback
        return "[MISSING LIBRARY CODE REPORT ERROR]\n" + str(e) + "\n" + traceback.format_exc()

def missingLibraryMatchName(m):
    try:
        bsp = globals().get("bsp", None)
        if bsp is not None and hasattr(bsp, "matchDisplayName"):
            return str(bsp.matchDisplayName(m))
    except Exception:
        pass

    try:
        name = str(getattr(m, "name", "?"))
        aliases = list(getattr(m, "aliases", []) or [])
        if aliases:
            return "{} aliases={}".format(name, ",".join(aliases[:4]))
        return name
    except Exception:
        return "?"


def loadSigs():

    # patRoot = r"C:\sigdb\sigdb-source-main\pe\x86\32\VisualStudio2022"
    # patRoot = r"C:\sigdb\sigdb-source-main\pe\x86\32"
    patRoot = r"C:\sigdb\sigdb-source-main\pe\x86\32\VisualStudio2017"
    patSigs = bsp.timedCall("PAT load/cache", bsp.loadPatDb, patRoot)
    return patSigs
   
def runSigs(patSigs, peDict):
    # patSigs = bsp.loadPatDb(patRoot)
    # bsp.scanPeInfo(peDict["main"], patSigs)
    bsp.timedCall("PAT scan main", bsp.scanPeInfo, peDict["main"], patSigs)
    # bsp.dumpCollapsedPatLibraryMatches(peDict["main"], 200)
    # exit()
    bsp.dumpPatLibraryMatches(peDict["main"], 20)

    m = bsp.getLibraryMatchByEmuVaStart(peDict["main"], 0x411c66)
    print(bsp.matchDisplayName(m))


    m = bsp.getLibraryMatchByEmuVaStart(peDict["main"], 0x411c67)
    print(bsp.matchDisplayName(m))

    m = bsp.getLibraryMatchByEmuVa(peDict["main"], 0x411c70)
    print(bsp.matchDisplayName(m))


    m = bsp.getLibraryMatchByRvaStart(peDict["main"], 0x11c66)
    m = bsp.getLibraryMatchByRva(peDict["main"], 0x11c70)
    if bsp.isLibraryEmuVa(peDict["main"], 0x411c70):
        print("library code")
    # exit()

from beast.beast.DLLs.emu_helpers import binaryArtifacts

def startEmuPE(data, vb, fullPath, PE_path, n, sBy, em, *, deferSummary=False):
    if isinstance(outFile, BeastLogFile):
        outFile.configure(em)
    em.peRunMetadata = {'executionMode': 'unavailable', 'coverageEnabled': bool(em.codeCoverage)}
    from .processExecution import PrimaryImageImportError
    em.peRunPhase = 'setup'
    em.peCounterAvailable = False
    startInstructions = em.timer.clockState.executedInstructions
    started = _peWallClock()
    try:
        return _runEmuPE(data, vb, fullPath, PE_path, n, sBy, em)
    except (UcError, PrimaryImageImportError):
        raise
    except Exception as error:
        peDiagnostics.PeHostFailure.record(error, em)
        raise
    finally:
        em.peRunMetadata.setdefault('elapsedSeconds', _peWallClock() - started)
        count = em.timer.clockState.executedInstructions - startInstructions if em.peCounterAvailable else None
        em.peRunMetadata['instructionCount'] = count
        if count is not None and count != programCounter:
            em.peRunMetadata['primaryProcessInstructionCount'] = programCounter
        if not deferSummary:
            children = {}
            for pid, process in st.processes.items():
                if getattr(process, 'em', None) is em or getattr(process, 'execution', None) is None:
                    continue
                status = BeastResults.childExecutionStatus(process)
                if status.get('unhandledException') or status.get('threadStops'):
                    children[f'{process.processInfo.getName()} (PID {pid})'] = {'metadata': status}
            print(BeastResults.screenSummary(em.peRunMetadata, children))


@binaryArtifacts.withArtifactCapture
@peDiagnostics.forRun
def _runEmuPE(data, vb, fullPath, PE_path, n, sBy, em):
    em.syscallDiagnostics = {}
    em.syscallProfileInfo = {}
    global traversedAdds
    global traversedAddsTotalSizepu
    global traversedAddsDict

    resetNoisyApiCounts(em)
    CallJournal.prune(em, loggedList, logged_syscalls)
    art.process_activity = None
    art.network_activity.web.clear()
    art.network_activity.events.clear()
    art.identity_activity.groups.clear()
    art.desktop_activity.groups.clear()
    em.serviceActivityRows = art.service_activity = []
    em.timer.clockState.serviceActivitySequence = 0
    em.timer.clockState.firmwareStore = None
    em.timer.clockState.wallAdjustment = None
    if hasattr(em.timer.clockState, "coverageTimers"):
        em.timer.clockState.coverageTimers.clear()
    em.childTraceEnabled = bool(getattr(em, 'verboseChildLogs', False) and em.verbose)
    em.childTraceFiles = 0

    # print ("startEmuPE")
   
    showAnalytics = False
    showAnalyticsAdvanced = False
    advancedAnalytics = em.codeCoverage and showAnalytics and showAnalyticsAdvanced
    fRaw.giveSize(data)
    peStarted = _peWallClock()

    global verbose
    global programCounter
    global showInstructions
    global n2

    n2=n
    programCounter=0
    verbose = vb
    calculateAddressesSkipCCC()

    # our new signature loading content:
    em.runSigsBefore=False
    if em.runSigsBefore:
        if not em.ranSigsLoad:
            patSigs=loadSigs()
            em.ranSigsLoad=True
        runSigs(patSigs, peDict)
        em.ranSigsBefore  =True  

    if peDict["main"].magic == 0x10B:
        em.arch=32
    elif peDict["main"].magic == 0x20B:
        em.arch=64

    maps.peName=peDict["main"].peName
    main = peDict.get("main")
    imageBase = int(getattr(main, "emBase", 0))
    VirtualAdd = int(getattr(main, "VirtualAdd", 0))

    if advancedAnalytics:
        totalNopBytes, nopRanges, totalUd2Bytes, ud2Ranges, totalTrapBytes, trapRanges = countOtherPaddingRuns(data, imageBase+VirtualAdd)
        print (totalNopBytes)
        print (totalUd2Bytes)
        print (totalTrapBytes)

    # main.showSections()
    # totalPaddingZeros, zeroRanges = countZeroBytesInRuns2(data, imageBase,minRunLen=2)

    # totalInt3Bytes, int3Ranges = countInt3BytesInRuns(data, imageBase+VirtualAdd, 2)

    # t=0
    # print (totalInt3Bytes, len(int3Ranges))
    # print (cya,"zeroRanges",res)
    # for x in int3Ranges:
    #    # print (x)
    #    a,b,c=x

    #    print (hex(a), hex(b), c)
        
    #    t+=1
    #    if t>20:
    #        break

    name="api-ms-win-core-synch-l1-2-0"

    applyLoadConfigPolicies(peDict["main"], em)
    ourEntryPoint=findEmuStart(genPeInfo, peDict,False)
    if not ourEntryPoint:
        descriptor = managedDefaultEntry(main)
        if descriptor:
            offset = getattr(em, 'entryOffset', 0)
            if offset:
                ourEntryPoint = main.emBase + offset
            elif 'nativeRva' in descriptor:
                ourEntryPoint = main.emBase + descriptor['nativeRva']
            else:
                main.managedEntry = descriptor
    peRunner = test_i386PEBlock if getattr(em, 'hybridExecution', False) else test_i386PE
    if em.arch == 32:
        mu = peRunner(UC_MODE_32, data,fullPath, PE_path,ourEntryPoint,em)
    elif em.arch == 64:
        mu = peRunner(UC_MODE_64, data,fullPath, PE_path,ourEntryPoint,em)
    # print (red,"done startEmuPE",res)
    peDiagnostics.phase("coverage preparation and replay", em)
    peReplayStart = _peWallClock()
    if peDiagnostics.current() is not None:
        print(f"* From PE start through primary return: {peReplayStart - peStarted:.3f} s")    
    # maps.perms.show()


    #print ("ending here")
    #exit()
    if em.codeCoverage and coverage_objects:
        print(cya + "\n\t[*]" + res2 + "Restarting emulation - CPU counter: " + str(programCounter))

    pruned = 0
    hybridReplay32 = em.arch == 32 and getattr(mu, 'beastHybridHooks', None) is not None
    if not hybridReplay32:
        em.showCCDebugInfo=True

    usedCoverage=False
    while len(coverage_objects) > 0:
        usedCoverage=True
        startLoc = coverage_objects[0].address

        if startLoc == -1 or startLoc in deletedCoverageAdds or startLoc in traversedAdds:
            if em.verboseCoverageLogging:
                why = "-1"
                if startLoc in deletedCoverageAdds:
                    why = "deleted"
                elif startLoc in traversedAdds:
                    why = "traversed"
                print(cya + "\t[*]startEmuPE:  Pruning stale coverage object " + hex(startLoc) + " reason: " + why + " queue: " + str(len(coverage_objects)) + res)
            coverage_objects[0].delete(0)
            pruned += 1
        else:
            # print ("None pruned")
            break

    if em.verboseCoverageLogging and pruned > 0:
        print(cya + "\t[*]startEmuPE: Pruned " + str(pruned) + " stale coverage objects before restart" + res)

    peRestartStart = _peWallClock()
    peHasReplay = bool(em.codeCoverage and coverage_objects)
    if peHasReplay:
        if peDiagnostics.current() is not None:
            print(f"* Before first coverage restart: {peRestartStart - peStarted:.3f} s from PE start; primary execution: {mu.beastPrimaryWallSeconds:.3f} s; queued={len(coverage_objects)}", flush=True)

    peDiagnostics.replayCount("stale snapshots pruned", pruned)
    if peHasReplay:
        try:
            runCoverageRestarts(mu, UC_MODE_32 if em.arch == 32 else UC_MODE_64, data, em, 10002)
        finally:
            hooks = getattr(mu, 'beastHybridHooks', None)
            em.peRunMetadata['batchedInstructionCount'] = getattr(hooks, 'batched', 0)
            em.peRunMetadata['replayBatchedInstructionCount'] = getattr(hooks, 'replayBatched', 0)

    failures = getattr(mu, 'beastRestoreFailures', None)
    if failures:
        if peDiagnostics.current() is not None:
            print(f"* {sum(failures.values())} snapshots could not be restored across {len(failures)} missing windows; details in the emulation log.")

    controller = getattr(mu, 'beastHybridHooks', None)
    if em.codeCoverage and isinstance(controller, HybridCoverageHooks):
        if peDiagnostics.current() is not None:
            print(f"* primary batched instructions={controller.batched - controller.replayBatched}; replay batched instructions={controller.replayBatched}; replay native instruction callbacks avoided={controller.replayBatched - (controller.coveredCallbacks - controller.primaryCoveredCallbacks)}; replay blocks={controller.replayBlocks}; precise range updates={controller.rangeRequests}")
            print(f"* replay previously visited instructions counted in C={controller.nativeCounted - controller.primaryCoverageCount}")
            print(f"* replay internal calls={controller.internalCalls - controller.primaryTransfers[0]}; internal returns={controller.internalReturns - controller.primaryTransfers[1]}")
            print(f"* replay direct chains={controller.chainRuns - controller.primaryChains[0]}; blocks in chains={controller.chainBlocks - controller.primaryChains[1]}; instructions in chains={controller.chainInstructions - controller.primaryChains[2]}; ordinary prefix callbacks skipped={controller.chainState.prefixSkipped - controller.primaryPrefixSkips if controller.chainState is not None else 0}")
    peDiagnostics.phase("reports and cleanup", em)
    peReportStart = _peWallClock()
    if em.codeCoverage:
        if peDiagnostics.current() is not None:
            print(f"* Coverage replay (including queue preparation): {peReportStart - peReplayStart:.3f} s; pending={len(coverage_objects)}")

    def finishPeTiming():
        finished = _peWallClock()
        em.peRunMetadata['elapsedSeconds'] = finished - peStarted
        if peDiagnostics.current() is None:
            return
        print(f"* Primary execution: {mu.beastPrimaryWallSeconds:.3f} s")
        if peHasReplay:
            print(f"* Before first coverage restart: {peRestartStart - peStarted:.3f} s from PE start; restart loop: {peReportStart - peRestartStart:.3f} s")
        else:
            print("* Coverage replay: not run")
        print(f"* Reports and cleanup: {finished - peReportStart:.3f} s")

    if binaryArtifacts.captureMemory:
        maps.finalizeSectionArtifacts(mu)
    maps.clearSectionViews(mu)  
    processProvenance.captureReport(mu)    
    closeWinsockHandles()
    st.wsaRefCount = 0

    # if em.codeCoverage:
    main = peDict.get("main")
    imageBase = int(getattr(main, "emBase", 0))

    VirtualAdd = int(getattr(main, "VirtualAdd", 0))
    if em.codeCoverage and showAnalytics:
        totalPaddingZeros, zeroRanges = countZeroBytesInRuns2(data, imageBase+VirtualAdd,minRunLen=3)
    if advancedAnalytics:
        totalInt3Bytes, int3Ranges = countInt3BytesInRuns(data, imageBase+VirtualAdd, 2)
    if peDiagnostics.current() is not None:
        print('*', 'verbose' if em.childTraceEnabled else 'off', '| new child trace files:', em.childTraceFiles)
    if binaryArtifacts.guestFiles is not None:
        binaryArtifacts.saveRunArtifacts(em, peDict['main'].peName)
    if not em.codeCoverage:
        finishPeTiming()

    if em.codeCoverage:
        if advancedAnalytics:
            # 1) Iterate runs without allocating a big list:
            zeroCmt="Detailed Zero Data\n\nZero Runs"
            for start, length in iter_zero_runs(data, min_len=5):
                zeroCmt+=f"zero run at offset {start:#x}, length={length}"+"\n"

            # 2) Just lengths:
            lengths = zero_run_lengths(data, min_len=1)
            # print ("lengths", lengths)
            zeroCmt+= "zero run lengths of min_len 1: " + str(lengths) + "\n"
            # 3) Stats:
            stats = str(zero_run_stats(data, min_len=1))
            print (type(stats))
            zeroCmt+="Zero run stats:\n"+stats+"\n"

            # 4) Distribution:
            hist = zero_run_histogram(data, min_len=1)

            print (zeroCmt)
            print("hist", hist)

            missingFile.write("\n***** Zero info " +"\n\n"+zeroCmt)

            # totalPaddingZeros = countZeroBytesInRuns(data, minRunLen=4)



        if fRaw.status():
            findDataBytesEmu(data)   # or a PE-specialized version (see steps below)

        initialAnalytics=""
        if em.verboseCoverageLogging:
            print ("em.codeCoverage",em.codeCoverage)

        print(cya + "\t[*]" + res2 + " CPU counter: " + str(programCounter))
        print(cya + "\t[*]" + res2 + " Emulation complete")


        # print ("traversedAdds", len(traversedAdds))
        # print ("data", len(data))
        # print (len(traversedAdds)/len(data))
        # w=0
       
        initialAnalytics += "traversedAddsTotalSize:"+ " " +  str(traversedAddsTotalSize) +"\n"

        initialAnalytics += "traversedAdds len: "+ " " +  str(len(traversedAdds)) +"\n"
        initialAnalytics += "total data size: " + " " + str(len(data)) +"\n"
        
        initialAnalytics += "total (traversedAddsTotalSize/len(data)): " + str(traversedAddsTotalSize/len(data)) +"\n"
        if showAnalytics:
            initialAnalytics += "with totalPaddingZeros (traversedAddsTotalSize+totalPaddingZeros)/len(data)): " + str((traversedAddsTotalSize+totalPaddingZeros)/len(data)) +"\n"

        initialAnalytics += "len(bAddWrite): "+ str(len(bAddWrite)) +"\n"
        initialAnalytics += "len(bAddRead): "+ str(len(bAddRead)) +"\n\n"
        missingFile.write("\n***** Initial Analytics " +"\n\n"+initialAnalytics)

  
        fRaw.merge2()
        fRaw.completed()
        fRaw.findAPIs()

        if advancedAnalytics:
            try:
                print ("fRaw.status()",fRaw.status())
                # don't seem to be getting any of these - I don't think this works for PE file - may want to revisit in the future.
                print(1,len(fRaw.bytesInst))
                t=0
                t2=0
                for x in fRaw.bytesInst:

                    if x == None:
                        if sBy.bytesType[t2]==False:
                            print (t2,"\t", sBy.bytesType[t2])
                    if x != None:
                        if x!="INST":
                            print (x,"\t",fRaw.startEnd[t2])
                            if t>200:
                                break
                            t=t+1
                    t2=t2+1
                print ("done")
            except Exception as e:
                print (e, traceback.format_exc())


        if showAnalytics:
            print(initialAnalytics)

        if advancedAnalytics:
            execBytes, dataBytes, totalBytes, pctExec, pctData, pctTotal, execCovered, dataCovered, totalCovered, libraryStats = calcCoverage(zeroRanges, int3Ranges, nopRanges, ud2Ranges, trapRanges)

            finalAnalytics = "\nexecBytes: " + str(execBytes) + "\n"
            finalAnalytics += "dataBytes: " + str(dataBytes) + "\n"
            finalAnalytics += "totalBytes: " + str(totalBytes) + "\n"
            finalAnalytics += "libraryBytes: " + str(libraryStats.get("libraryBytes", 0)) + "\n"
            finalAnalytics += "accountedBytes: " + str(libraryStats.get("accountedBytes", totalBytes)) + "\n"
            finalAnalytics += "missingBytesBeforeLibrary: " + str(libraryStats.get("missingBytesBeforeLibrary", 0)) + "\n"
            finalAnalytics += "missingBytes: " + str(libraryStats.get("missingBytes", 0)) + "\n"
            finalAnalytics += "pctExec: " + str(pctExec) + "\n"
            finalAnalytics += "pctData: " + str(pctData) + "\n"
            finalAnalytics += "pctTotal: " + str(pctTotal) + "\n"
            finalAnalytics += "pctLibrary: " + str(libraryStats.get("pctLibrary", 0.0)) + "\n"
            finalAnalytics += "pctAccounted: " + str(libraryStats.get("pctAccounted", pctTotal)) + "\n"
            finalAnalytics += "pctMissingBeforeLibrary: " + str(libraryStats.get("pctMissingBeforeLibrary", 0.0)) + "\n"
            finalAnalytics += "pctMissing: " + str(libraryStats.get("pctMissing", 0.0)) + "\n\n"

        
            missingRanges = libraryStats.get("missingRanges", [])
            unrecoveredRanges = printUncoveredRanges(missingRanges)
            missingLibraryReport = reportMissingLibraryCodeRanges(libraryStats)

            nonLibraryMissingRanges = getMissingNonLibraryRanges(libraryStats)
            nonLibraryUnrecoveredRanges = printUncoveredNonLibraryRanges(nonLibraryMissingRanges)

            print (finalAnalytics)

            missingFile.write("***** Final Analytics " +"\n\n"+finalAnalytics)

            missingFile.write("***** Unrecovered Ranges " +"\n\n"+str(unrecoveredRanges))

            missingFile.write("\n***** Missing Library Code Ranges " + "\n\n" + missingLibraryReport)

            missingFile.write("\n***** Missing Non-Library Code Ranges " + "\n\n" + str(nonLibraryUnrecoveredRanges))

            t=0
            if showAnalytics:
                print(unrecoveredRanges)
                print(missingLibraryReport)
                print(nonLibraryUnrecoveredRanges)
                # print (red,"zeroRanges",res, len(zeroRanges))
                # print (red,"missing ranges",res, len(missingRanges))

            zeroOut="zeroRanges" + str(len(zeroRanges))
            zeroRangesTxt=""
            for x in zeroRanges:
                # print (x)
                a,b,c=x

                zeroRangesTxt+= hex(a) + " " +  hex(b) + " " + hex(c)+"\n"
                        
                t+=1
                # if t>30:
                #    break
            # print (zeroRangesTxt)
            missingFile.write("\n***** Zero Ranges " +"\n\n"+zeroRangesTxt)

            # missingFile.write("***** zeroRanges Ranges " +"\n\n"+str(unrecoveredRanges))

            t=0

            missingROut="missing ranges: "  + str(len(missingRanges))+"\n"

            for x in missingRanges:
                # print (x)
                a,b,c=x 
                # if t < 40:
                missingROut+=str(t)+"\t"+hex(a) +" " + hex(b) + str(c) + "\n"
            
                t+=1
                # if t>40:
                #    # exit()
                #    break

            # missingFile.write("***** Missing Ranges  " +"\n\n"+missingROut)
            if showAnalytics:
                print(missingLibraryReport)
        printRestartedCovObjErrors()
        if em.verboseCoverageLogging:
            print ("printed restarted cov obj errors.")
        finishPeTiming()

        exit()

def startEmu(data, vb, arch=None):
    if isinstance(outFile, BeastLogFile):
        outFile.configure(em)
    em.syscallDiagnostics = {}
    em.syscallProfileInfo = {}
    resetNoisyApiCounts(em)
    CallJournal.prune(em, loggedList, logged_syscalls)
    global verbose
    global programCounter
    programCounter=0
    verbose = vb
    calculateAddressesSkipCCC()
    if arch is not None:
        if arch not in (32, 64):
            raise ValueError("Shellcode architecture must be 32 or 64")
        em.arch = arch
    
    # for item in peDict:
    #	 print ("***",item)
    if em.arch == 32:
        mu = test_i386(UC_MODE_32, data)
    elif em.arch == 64:
        mu2 = test_i386(UC_MODE_64, data)

    if em.codeCoverage and coverage_objects:
        runCoverageRestarts(mu if em.arch == 32 else mu2, UC_MODE_32 if em.arch == 32 else UC_MODE_64, data, em, 4)

    print(cya + "\t[*]" + res2 + " CPU counter: " + str(programCounter))
    print(cya + "\t[*]" + res2 + " Emulation complete")

    fRaw.merge2()
    fRaw.completed()
    fRaw.findAPIs()

    # outFile.close()

    # stackFile.close()


def emuInit():
    pass

def haha():
    fRaw.show()


# Compile once (important for speed if you call it many times)
_ZERO_RUN_RE = re.compile(b"\x00+")


def iter_zero_runs(buf: bytes, *, min_len: int = 1) -> Iterator[tuple[int, int]]:
    """
    Yield (start_index, run_length) for each contiguous run of 0x00 bytes in `buf`.

    - buf: bytes-like object containing raw data (e.g., an executable).
    - min_len: only yield runs with length >= min_len.

    This avoids Python-per-byte loops: scanning is done in C by the regex engine.
    """
    if min_len < 1:
        raise ValueError("min_len must be >= 1")

    for m in _ZERO_RUN_RE.finditer(buf):
        start, end = m.span()
        run_len = end - start
        if run_len >= min_len:
            yield start, run_len


def zero_run_lengths(buf: bytes, *, min_len: int = 1) -> list[int]:
    """Convenience: return just the lengths of each 0x00 run."""
    return [length for _, length in iter_zero_runs(buf, min_len=min_len)]


@dataclass(frozen=True)
class ZeroRunStats:
    runs: int
    total_zero_bytes_in_runs: int
    max_run: int


def zero_run_stats(buf: bytes, *, min_len: int = 1) -> ZeroRunStats:
    """
    Summary stats for 0x00 runs (optionally filtered by min_len).
    """
    runs = 0
    total = 0
    max_run = 0

    for _, n in iter_zero_runs(buf, min_len=min_len):
        runs += 1
        total += n
        if n > max_run:
            max_run = n

    return ZeroRunStats(runs=runs, total_zero_bytes_in_runs=total, max_run=max_run)


def zero_run_histogram(buf: bytes, *, min_len: int = 1) -> dict[int, int]:
    """
    Return {run_length: count_of_runs_with_that_length}.
    Useful if you want to see the distribution of padding sizes.
    """
    hist: dict[int, int] = {}
    for _, n in iter_zero_runs(buf, min_len=min_len):
        hist[n] = hist.get(n, 0) + 1
    return hist
import re


def binaryToStr(binary, mode = None):
    newop=""
    

    try:
        if mode ==None or mode ==1:
            for v in binary:
                newop += "\\x"+"{0:02x}".format(v) #   e.g \\xab\\xac\\xad\\xae
            return newop
        elif mode==2:
            for v in binary:
                newop += "{0:02x}".format(v)		#   e.g abacadae
                # print ("newop",newop)
            return newop
        elif mode==3:
            for v in binary:
                newop += "{0:02x} ".format(v)   #   e.g ab ac ad ae
                # print ("newop",newop)
                


            return newop
    except Exception as e:
        print ("*Not valid format")
        print(e)

def countZeroBytesInRuns2(buf: bytes, baseAddress: int = 0, minRunLen: int = 4):
    
    baseAddress = int(baseAddress)

    if isinstance(buf, memoryview):
        buf = buf.tobytes()
    elif isinstance(buf, bytearray):
        buf = bytes(buf)

    total = 0
    zeroRanges = []

    n = len(buf)
    i = 0

    while i < n:
        start = buf.find(b"\x00", i)
        if start == -1:
            break

        end = start + 1
        while end < n and buf[end] == 0:
            end += 1

        runLen = end - start

        if runLen >= minRunLen:
            startAddr = baseAddress + start
            endAddr = baseAddress + end - 1
            zeroRanges.append((startAddr, endAddr, runLen))
            total += runLen

        i = end

    return total, zeroRanges

def countInt3BytesInRuns(buf: bytes, baseAddress: int = 0, minRunLen: int = 2):

    baseAddress = int(baseAddress)

    if isinstance(buf, memoryview):
        buf = buf.tobytes()
    elif isinstance(buf, bytearray):
        buf = bytes(buf)

    total = 0
    int3Ranges = []

    n = len(buf)
    i = 0

    while i < n:
        start = buf.find(b"\xCC", i)
        if start == -1:
            break

        end = start + 1
        while end < n and buf[end] == 0xCC:
            end += 1

        runLen = end - start

        if runLen >= minRunLen:
            startAddr = baseAddress + start
            endAddr = baseAddress + end - 1
            int3Ranges.append((startAddr, endAddr, runLen))
            total += runLen

        i = end

    return total, int3Ranges

