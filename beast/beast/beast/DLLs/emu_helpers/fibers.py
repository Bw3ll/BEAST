# Global FLS state
nextFlsIndex = 2				# monotonically increasing FLS index
flsSlots = {}					# index (int) -> FiberSlot
currentThreadId = 0x7D0			# "realistic" main thread id (matches your GetCurrentThreadID stub)


class FiberSlot:
	def __init__(self, index, callback=0):
		self.index = int(index)
		self.callback = int(callback) if callback else 0
		# threadId -> stored value (PVOID)
		self.values = {}

	def setValue(self, threadId, value):
		self.values[int(threadId)] = int(value)

	def getValue(self, threadId):
		# FLS semantics: initial value is 0 until explicitly set
		return self.values.get(int(threadId), 0)

	def clearValue(self, threadId):
		self.values.pop(int(threadId), None)

	def hasAnyValue(self):
		return bool(self.values)


def doFlsAlloc(callbackPtr, threadId=None):
	"""
	Simulate FlsAlloc:
	  - allocate a new slot index
	  - record the callback pointer (may be 0)
	  - initialize this thread's value to 0
	Returns: new FLS index (DWORD)
	"""
	global nextFlsIndex, flsSlots, currentThreadId

	if threadId is None:
		threadId = currentThreadId

	index = nextFlsIndex
	nextFlsIndex += 1

	slot = FiberSlot(index, callbackPtr)
	# initial per-thread value is 0 (as per MSDN "initialized to zero")
	slot.setValue(threadId, 0)
	flsSlots[index] = slot

	return index


def doFlsSetValue(index, value, threadId=None):
	"""
	Simulate FlsSetValue:
	  - store 'value' for this index and threadId
	Returns: True on success, False if index is invalid.
	"""
	if threadId is None:
		threadId = currentThreadId

	slot = flsSlots.get(int(index))
	if slot is None:
		return False

	slot.setValue(threadId, value)
	return True


def doFlsGetValue(index, threadId=None):
	"""
	Simulate FlsGetValue:
	  - return the stored value for this index and threadId
	  - if nothing was set, return 0
	  - if index is invalid, also return 0 (caller can decide how to react)
	"""
	if threadId is None:
		threadId = currentThreadId

	slot = flsSlots.get(int(index))
	if slot is None:
		return 0

	return slot.getValue(threadId)


def doFlsFree(index, threadId=None):
	"""
	Simulate FlsFree:
	  - clear this thread's value for the index
	  - if no threads have values left, drop the slot entirely
	Does NOT invoke callbacks yet; you can wire that later if you care.
	Returns: True on success, False if index invalid.
	"""
	if threadId is None:
		threadId = currentThreadId

	slot = flsSlots.get(int(index))
	if slot is None:
		return False

	slot.clearValue(threadId)
	if not slot.hasAnyValue():
		flsSlots.pop(int(index), None)

	return True
