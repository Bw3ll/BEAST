from .beast import *
from .beast_main import *


if 1==2:  #back up in case ther problems
	from .beast import *
	from .beast_main import *


	# beast/__init__.py

	from importlib import import_module

	_cachedBeastMain = None

	def _loadBeastMain():
		"""
		Locate the real BeastMain implementation by trying a few layouts.
		Adjust the candidate list if you ever move files around.
		"""
		candidates = (
			"beast_main",        # beast/beast_main.py
			"beast.beast_main",  # beast/beast/beast_main.py
		)

		lastErr = None

		for relName in candidates:
			try:
				mod = import_module("." + relName, __name__)
			except ImportError as e:
				lastErr = e
				continue

			try:
				return getattr(mod, "BeastMain")
			except AttributeError as e:
				lastErr = e
				continue

		raise ImportError(
			f"Cannot locate BeastMain in any of {candidates}; last error was: {lastErr}"
		)

	def BeastMain(*args, **kwargs):
		
		global _cachedBeastMain
		if _cachedBeastMain is None:
			_cachedBeastMain = _loadBeastMain()
		return _cachedBeastMain(*args, **kwargs)

	__all__ = ["BeastMain"]
