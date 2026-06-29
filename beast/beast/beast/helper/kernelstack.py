from unicorn import *
from ctypes import Structure, sizeof

class KERNELSTACK:
    ksp: int # Kernel stack pointer
    top: int # Highest address of stack
    bottom: int # Lowest address of stack

    def __init__(self, top_address: int):
        self.ksp = top_address
        self.top = top_address
        self.bottom = top_address

    def size(self) -> int:
        return self.top - self.bottom

    def allocate(self, uc: Uc, size: int):
        """Allocates extra space on the kernel stack"""
        uc.mem_map(self.bottom - size, size, UC_PROT_READ | UC_PROT_WRITE)
        self.bottom -= size

    def push(self, uc: Uc, struct: Structure) -> int:
        """Pushes a C structure onto the stack and returns it's address"""
        self.ksp -= sizeof(struct)
        if self.ksp < self.bottom:
            self.allocate(uc, 0x1000)
        
        uc.mem_write(self.ksp, bytes(struct))
        return self.ksp
    
    def pop(self, uc: Uc, type: type[Structure]) -> Structure:
        """Pops a C structure from the stack"""
        data = uc.mem_read(self.ksp, sizeof(type))
        new_ksp = self.ksp + sizeof(type)

        if new_ksp > self.top:
            raise MemoryError(f"Tried to pop {sizeof(type)} bytes from kernel stack but only {self.size()} remained")
        
        self.ksp = new_ksp
        return type.from_buffer_copy(data)
    
    def __iadd__(self, offset):
        self.ksp += offset
    
    def __isub__(self, offset):
        self.ksp -= offset