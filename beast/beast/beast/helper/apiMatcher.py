from collections import deque


class PythonPeriods:
    def __init__(self, maximum):
        self.maximum = maximum
        self.matches = [0] * (maximum + 1)
        self.history = [0] * 128
        self.used = self.cursor = self.period = self.span = 0
        self.hidden = False

    def step(self, symbol, limit):
        cursor = self.cursor
        history = self.history
        maximum = self.maximum
        frozen = self.period and self.span >= 2 * maximum
        expected = self.period and history[(cursor - self.period) & 127] == symbol
        diverged = self.hidden and not expected
        same = frozen and expected
        history[cursor] = symbol
        self.cursor = (cursor + 1) & 127
        available = min(maximum, self.used)
        if self.used < 128:
            self.used += 1
        if same:
            self.span += 1
            self.hidden = self.span > max(2, limit) * self.period
            return self.period, self.span, not self.hidden
        period = longest = 0
        for distance in range(1, available + 1):
            matched = 0
            if frozen:
                while matched + distance < self.used and history[(cursor - matched) & 127] == history[(cursor - matched - distance) & 127]:
                    matched += 1
            elif symbol == history[(cursor - distance) & 127]:
                matched = self.matches[distance] + 1
            self.matches[distance] = matched
            if matched >= distance and matched + distance > longest:
                period, longest = distance, matched + distance
        self.period, self.span = period, longest
        self.hidden = bool(period and longest > max(2, limit) * period and not diverged)
        return period, longest, not self.hidden


class ApiSequenceMatcher:
    def __init__(self, maximum):
        if not 1 <= maximum <= 64:
            raise ValueError('Invalid API matcher settings')
        self.maximum = maximum
        self.symbols = {}
        self.history = deque(maxlen=maximum)
        self.reset()

    def reset(self):
        self.engine = PythonPeriods(self.maximum)
        self.history.clear()
        self.hidden = False
        self.pattern = ()
        self.start = self.position = self.cycles = self.count = 0

    def observe(self, key, limit):
        symbol = self.symbols.get(key)
        if symbol is None:
            symbol = self.symbols[key] = len(self.symbols) + 1
        self.history.append(key)
        self.count += 1
        period, span, keep = self.engine.step(symbol, limit)
        start = self.count - span
        if period:
            if self.start != start or len(self.pattern) != period:
                cycle = list(self.history)[-period:]
                offset = -span % period
                self.pattern = tuple(cycle[offset:] + cycle[:offset])
            self.cycles, self.position = divmod(span, period)
        else:
            self.pattern = ()
            self.cycles = self.position = 0
        self.start = start
        self.hidden = not keep
        return keep

    def willSuppress(self, key, limit):
        limit = max(2, limit)
        if not self.pattern or self.cycles < limit or self.pattern[self.position] != key:
            return False
        engine = self.engine
        if engine.span >= 2 * self.maximum:
            return True
        symbol = self.symbols[key]
        period, span = engine.period, engine.span + 1
        for distance in range(1, min(engine.used, self.maximum) + 1):
            if engine.history[(engine.cursor - distance) & 127] != symbol:
                continue
            matched = engine.matches[distance] + 1
            candidate = matched + distance
            if matched >= distance and (candidate > span or candidate == span and distance < period):
                period, span = distance, candidate
        return span > limit * period
