from dataclasses import dataclass
from types import SimpleNamespace
from .handles import HandleOperationError

MIN_INT_ATOM = 0x0001
MAXINTATOM = 0xBFFF
MINSTRINGATOM = 0xC000
MAXSTRINGATOM = 0xFFFF

# Need to Add Integer Atom Handling
# dddd

@dataclass
class Atom:
    ID: int
    name: str
    refCount: int = 1
    flags: int = 0

    def incRefCount(self):
        if self.refCount >= 0xFFFF:
            raise HandleOperationError(0xC000009A, 'atom reference count is full', 8)
        self.refCount += 1

    def decRefCount(self):
        self.refCount -= 1

    def __hash__(self):
        return hash(self.ID)
        
class AtomTable:
    IdCounter = MINSTRINGATOM
    Atoms: 'set[Atom]' = set()

    savedState = None

    @classmethod
    def capture(cls):
        if not cls.Atoms:
            return cls.IdCounter, ()
        if cls.savedState is None:
            cls.savedState = (cls.IdCounter, tuple((a.ID,a.name,a.refCount,a.flags) for a in cls.Atoms))
        return cls.savedState

    @classmethod
    def restore(cls, state):
        if cls.savedState is state and cls.IdCounter == state[0] and len(cls.Atoms) == len(state[1]):
            return
        cls.IdCounter, entries = state
        cls.Atoms.clear()
        cls.Atoms.update(Atom(*entry) for entry in entries)
        cls.savedState = state

    @staticmethod
    def addExtended(uc, em, args, logged):
        from ... import processThreads
        name, size, output, flags = args
        if flags not in (0, 2):
            return 0xc000000d
        if name > 0xffff and name & 1:
            return 0x80000002
        if output:
            processThreads.checkThreadBuffer(uc, em, output, 2)
        text = readAtomString(uc, em, name, True, size)
        atom = AtomTable.add(text, flags=flags)
        logged[0] = repr(text)
        if output:
            uc.mem_write(output, atom.to_bytes(2, 'little'))
            logged[2] += ' -> ' + hex(atom)
        return 0

    @staticmethod
    def queryNative(uc, em, args, logged):
        import struct
        from ... import processThreads
        atom, kind, output, length, returned = args
        atom &= 0xffff
        if kind not in (0, 1):
            if returned and em.arch == 64:
                processThreads.checkThreadBuffer(uc, em, returned, 4)
                uc.mem_write(returned, bytes(4))
            return 0xc0000003
        fixed = 4 if kind else 6
        if length < fixed:
            return 0xc0000004
        if output & 3 or returned & 3:
            return 0x80000002
        processThreads.checkThreadBuffer(uc, em, output, length)
        if returned:
            processThreads.checkThreadBuffer(uc, em, returned, 4)
        used, status = fixed, 0
        if kind:
            ids = sorted(entry.ID for entry in AtomTable.Atoms)
            copied = ids[:(length-4)//2]
            data = struct.pack('<I', len(ids)) + b''.join(i.to_bytes(2, 'little') for i in copied)
            uc.mem_write(output, data)
            if len(copied) == len(ids):
                used = len(data)
            else:
                status = 0xc0000004
            logged[1] = 'AtomTableInformation'
            logged[2] += ' -> ' + str(len(ids)) + ' atoms'
        else:
            entry = next((entry for entry in AtomTable.Atoms if entry.ID == atom), None)
            if MIN_INT_ATOM <= atom <= MAXINTATOM:
                name, refs, flags = '#' + str(atom), 1, 1
            elif entry is not None:
                name, refs, flags = entry.name, entry.refCount, entry.flags
            else:
                name, status = '', 0xc0000008
            if not status and length < 10:
                status = 0xc0000023
            if not status:
                encoded = name.encode('utf-16-le', errors='surrogatepass')[:(length-8)&~1]
                data = struct.pack('<HHH', refs, flags, len(encoded)) + encoded + bytes(2)
                uc.mem_write(output, data)
                used = len(data)
                logged[2] += f' -> {name!r}, references={refs}, flags={flags:#x}'
            logged[1] = 'AtomBasicInformation'
        if returned:
            uc.mem_write(returned, used.to_bytes(4, 'little'))
            logged[4] += ' -> ' + hex(used)
        return status

    def add(name, table=None, flags=0):
        table = table if table is not None else AtomTable
        integer = integerAtom(name)
        if integer is not None:
            return integer
        for atom in table.Atoms:
            if name.lower() == atom.name.lower():
                atom.incRefCount()
                table.savedState = None
                return atom.ID
        atom = Atom(AtomTable.getNewId(table), name, flags=flags)
        table.Atoms.add(atom)
        table.savedState = None
        return atom.ID

    def delete(id, table=None):
        table = table if table is not None else AtomTable
        id &= 0xFFFF
        if MIN_INT_ATOM <= id <= MAXINTATOM:
            return id
        for atom in table.Atoms:
            if id == atom.ID:
                atom.decRefCount()
                table.savedState = None
                if atom.refCount < 1:
                    table.Atoms.remove(atom)
                return id
        raise HandleOperationError(0xC0000008, 'atom was not found', 6)

    def find(name, table=None):
        table = table if table is not None else AtomTable
        integer = integerAtom(name)
        if integer is not None:
            return integer
        for atom in table.Atoms:
            if name.lower() == atom.name.lower():
                return atom.ID
        return 0

    def name(id, table=None):
        table = table if table is not None else AtomTable
        id &= 0xFFFF
        if MIN_INT_ATOM <= id <= MAXINTATOM:
            return '#' + str(id)
        for atom in table.Atoms:
            if id == atom.ID:
                return atom.name
        raise HandleOperationError(0xC0000008, 'atom was not found', 6)

    def incIdCounter(table=None):
        table = table if table is not None else AtomTable
        table.IdCounter = MINSTRINGATOM if table.IdCounter >= MAXSTRINGATOM else max(MINSTRINGATOM, table.IdCounter + 1)

    def decIdCounter(table=None):
        table = table if table is not None else AtomTable
        table.IdCounter = MAXSTRINGATOM if table.IdCounter <= MINSTRINGATOM else min(MAXSTRINGATOM, table.IdCounter - 1)

    def getNewId(table=None):
        table = table if table is not None else AtomTable
        used = {atom.ID for atom in table.Atoms}
        for index in range(MAXSTRINGATOM - MINSTRINGATOM + 1):
            id = min(MAXSTRINGATOM, max(MINSTRINGATOM, table.IdCounter))
            table.IdCounter = id
            AtomTable.incIdCounter(table)
            if id not in used:
                return id
        raise HandleOperationError(0xC000009A, 'atom table is full', 8)

def integerAtom(name):
    if isinstance(name, int):
        value = name
    elif name.startswith('#') and name[1:].isascii() and name[1:].isdigit():
        value = int(name[1:])
    else:
        if not name or len(name.encode('utf-16le', errors='surrogatepass')) > 510:
            raise HandleOperationError(0xC000000D, 'atom names must contain 1 to 255 UTF-16 code units', 87)
        return None
    if not MIN_INT_ATOM <= value <= MAXINTATOM:
        raise HandleOperationError(0xC000000D, 'integer atom is outside 1 through 0xBFFF', 87)
    return value

def getAtomTable(em, globalTable=False):
    if globalTable:
        return AtomTable
    from ... import state
    from .sim_values import emuSimVals
    process = getattr(em, 'process', None) or state.processes.get(emuSimVals.currentProcess)
    if process is None:
        raise HandleOperationError(0xC000000D, 'local atoms require a current process')
    if not hasattr(process, 'atomTable'):
        process.atomTable = SimpleNamespace(Atoms=set(), IdCounter=MINSTRINGATOM)
    return process.atomTable

def readAtomString(uc, em, address, wide, length=None):
    from ...processThreads import checkThreadBuffer
    if address <= 0xFFFF:
        integerAtom(address)
        return address
    width = 2 if wide else 1
    if length is not None:
        length &= 0xFFFFFFFF
        if not length or length > 510 or length % 2:
            raise HandleOperationError(0xC000000D, 'invalid atom string byte length', 87)
        checkThreadBuffer(uc, em, address, length, 1)
        data = bytes(uc.mem_read(address, length))
        name = data.decode('utf-16le', errors='surrogatepass').split('\0', 1)[0]
    else:
        data = bytearray()
        for index in range(256):
            checkThreadBuffer(uc, em, address + index * width, width, 1)
            value = bytes(uc.mem_read(address + index * width, width))
            if value == bytes(width):
                break
            data.extend(value)
        else:
            raise HandleOperationError(0xC000000D, 'atom name exceeds 255 characters', 87)
        name = data.decode('utf-16le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')
    integerAtom(name)
    return name

def writeAtomName(uc, em, id, address, capacity, wide, table):
    from ...processThreads import checkThreadBuffer
    capacity &= 0xFFFFFFFF
    if not 0 < capacity <= 0x7FFFFFFF or not address:
        raise HandleOperationError(0xC000000D, 'atom output buffer has no capacity', 87)
    name = AtomTable.name(id, table)
    width = 2 if wide else 1
    data = name.encode('utf-16le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')[:(capacity - 1) * width]
    checkThreadBuffer(uc, em, address, len(data) + width, 2)
    uc.mem_write(address, data + bytes(width))
    return len(data) // width, data.decode('utf-16le' if wide else 'cp1252', errors='surrogatepass' if wide else 'replace')
