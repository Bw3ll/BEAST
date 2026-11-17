"""PE execution diagnostics controlled by the execution_diagnostics config option."""

from contextvars import ContextVar
from functools import wraps
from time import perf_counter


_active = ContextVar('beast_pe_diagnostics', default=None)
current = _active.get


def emit(template, *values):
    """Format and print an execution diagnostic only while diagnostics are active."""
    if current() is not None:
        for line in template.format(*values).splitlines():
            print('* ' + line)


class PhaseProfile:
    def __init__(self):
        self.phase = 'setup'
        self.started = perf_counter()
        self.elapsed = {}
        self.rows = {}
        self.stack = []
        self.replayCounts = {}

    def changePhase(self, phase):
        now = perf_counter()
        self.elapsed[self.phase] = self.elapsed.get(self.phase, 0.0) + now - self.started
        self.phase = phase
        self.started = now

    def call(self, category, callback, *args, **kwargs):
        key = self.phase, category
        row = self.rows.get(key)
        if row is None:
            self.rows[key] = row = [0, 0.0, 0.0]
        self.stack.append(0.0)
        start = perf_counter()
        try:
            return callback(*args, **kwargs)
        finally:
            duration = perf_counter() - start
            nested = self.stack.pop()
            row[0] += 1
            row[1] += duration - nested
            row[2] += duration
            if self.stack:
                self.stack[-1] += duration

    def report(self):
        self.changePhase('finished')
        for phase, elapsed in self.elapsed.items():
            emit('{} took {:.4f} s', phase, elapsed)
            accounted = 0.0
            for (rowPhase, name), (count, own, inclusive) in self.rows.items():
                if rowPhase == phase:
                    emit('{} took {:.4f} s across {:,} calls ({:.4f} s including nested work)', name, own, count, inclusive)
                    accounted += own
            if phase == 'primary execution' or accounted:
                emit('other {} work took {:.4f} s', phase, max(0.0, elapsed - accounted))
        for name, count in self.replayCounts.items():
            emit('{} = {:,}', name, count)


def forRun(function):
    @wraps(function)
    def run(data, vb, fullPath, PE_path, n, sBy, em):
        profile = PhaseProfile() if getattr(em, 'executionDiagnostics', False) else None
        token = _active.set(profile)
        try:
            return function(data, vb, fullPath, PE_path, n, sBy, em)
        finally:
            try:
                if profile is not None:
                    profile.report()
            finally:
                _active.reset(token)
    return run


def phase(name):
    profile = current()
    if profile is not None:
        profile.changePhase(name)


def replayCount(name, count=1):
    profile = current()
    if profile is not None and count:
        profile.replayCounts[name] = profile.replayCounts.get(name, 0) + count


def measured(name):
    def decorate(function):
        @wraps(function)
        def run(*args, **kwargs):
            profile = current()
            if profile is None:
                return function(*args, **kwargs)
            return profile.call(name, function, *args, **kwargs)
        return run
    return decorate


def callback(name, function):
    # Select the handler once when an engine registers its hook.
    if current() is None:
        return function
    return measured(name)(function)


@measured("short-block decode cache misses")
def decodeShortBlock(decoder, raw):
    return tuple(decoder.disasm_lite(raw, 0))
