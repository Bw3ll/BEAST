from unicorn import UcError, UC_ARCH_X86, UC_ERR_ARCH, UC_ERR_VERSION, UC_HOOK_MEM_WRITE, uc_version, version_bind
from unicorn.unicorn_py3.arch.intel import UcIntel


class SectionUc(UcIntel):
    def __new__(cls, arch, mode, cpu=None):
        if arch != UC_ARCH_X86:
            raise UcError(UC_ERR_ARCH)
        if uc_version()[:2] != version_bind()[:2]:
            raise UcError(UC_ERR_VERSION)
        return object.__new__(cls)

    def __init__(self, arch, mode, cpu=None):
        super().__init__(arch, mode, cpu)
        from unicorn import UC_MODE_32
        from unicorn.x86_const import UC_X86_REG_FPCW, UC_X86_REG_FPSW, UC_X86_REG_FPTAG, UC_X86_REG_MXCSR
        self.reg_write(UC_X86_REG_FPCW, 0x27F if mode & UC_MODE_32 else 0x37F)
        self.reg_write(UC_X86_REG_FPSW, 0)
        self.reg_write(UC_X86_REG_FPTAG, 0xFFFF)
        self.reg_write(UC_X86_REG_MXCSR, 0x1F80)
        self.beastSectionMaps = None
        self.beastSectionWriteHooks = {}


    def addSectionWriteHook(self, maps, address, size):
        if self.beastSectionMaps is not None and self.beastSectionMaps is not maps:
            raise RuntimeError('engine is already attached to a different section map')
        if address in self.beastSectionWriteHooks:
            raise RuntimeError('image view already has a write hook')
        handle = self.hook_add(UC_HOOK_MEM_WRITE, sectionGuestWrite, user_data=(address, address + size), begin=max(1, address - 0x1000), end=address + size - 1)
        self.beastSectionWriteHooks[address] = (size, handle)
        self.beastSectionMaps = maps

    def removeSectionWriteHook(self, address):
        size, handle = self.beastSectionWriteHooks[address]
        self.hook_del(handle)
        del self.beastSectionWriteHooks[address]
        if not self.beastSectionWriteHooks:
            self.beastSectionMaps = None

    def mem_write(self, address, data):
        provenanceSource = getattr(self, 'beastProvenanceWriteSource', None)
        self.beastProvenanceWriteSource = None
        result = super().mem_write(address, data)
        process = getattr(self, 'beastProcess', None)
        if data and process is not None and process.maps is not None:
            process.maps.recordApiWrite(self, address, len(data))
        if data and self.beastSectionMaps is not None:
            end = address + len(data)
            for base, (size, handle) in self.beastSectionWriteHooks.items():
                begin = max(address, base)
                overlapEnd = min(end, base + size)
                if begin < overlapEnd:
                    self.beastSectionMaps.recordImageWrite(self, begin, overlapEnd - begin, guest=False)
        provenanceWriter = getattr(self, 'beastProvenanceWriter', None)
        if data and provenanceWriter is not None:
            provenanceWriter(self, address, len(data), provenanceSource)
        return result



def sectionGuestWrite(uc, access, address, size, value, userData):
    if uc.beastSectionMaps is not None:
        begin = max(address, userData[0])
        end = min(address + size, userData[1])
        if begin < end:
            uc.beastSectionMaps.recordImageWrite(uc, begin, end - begin, guest=True)