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

    def add(name, table=None):
        table = table if table is not None else AtomTable
        integer = integerAtom(name)
        if integer is not None:
            return integer
        for atom in table.Atoms:
            if name.lower() == atom.name.lower():
                atom.incRefCount()
                return atom.ID
        atom = Atom(AtomTable.getNewId(table), name)
        table.Atoms.add(atom)
        return atom.ID

    def delete(id, table=None):
        table = table if table is not None else AtomTable
        id &= 0xFFFF
        if MIN_INT_ATOM <= id <= MAXINTATOM:
            return id
        for atom in table.Atoms:
            if id == atom.ID:
                atom.decRefCount()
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
