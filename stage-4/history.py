"""End-of-day summary checkpoints and scheduled deadline effects."""

from bisect import bisect_right
from heapq import heappop, heappush
from operator import itemgetter


FIELDS = ("open_exposures", "overdue", "exploited_open", "risk")


def metrics(day, criticality, advisory, exposure, acceptance):
    since = advisory["exploited_day"]
    flagged = since is not None and since <= day
    late = acceptance is None and day > exposure.fix_by
    risk = 0 if acceptance is not None else (
        criticality * advisory["severity"] * (10 if flagged else 1) * (5 if late else 1)
    )
    return 1, int(late), int(flagged), risk


class RiskHistory:
    def __init__(self):
        self.day = 0
        self.current = [0] * 4
        self.calendar = {}
        self.dates = []
        self.changes = []

    def snapshot(self):
        return dict(zip(FIELDS, self.current), day=self.day)

    def advance(self, day):
        if day == self.day:
            return
        self.changes.append((self.day, self.snapshot()))
        while self.dates and self.dates[0] <= day:
            due = heappop(self.dates)
            late, risk = self.calendar.pop(due)
            self.current[1] += late
            self.current[3] += risk
            if due < day and (late or risk):
                self.day = due
                self.changes.append((due, self.snapshot()))
        self.day = day

    def at(self, day):
        if day == self.day:
            return self.snapshot()
        index = bisect_right(self.changes, day, key=itemgetter(0)) - 1
        return dict(self.changes[index][1], day=day)

    def schedule(self, day, overdue, risk):
        if day not in self.calendar:
            heappush(self.dates, day)
            self.calendar[day] = [0, 0]
        delta = self.calendar[day]
        delta[0] += overdue
        delta[1] += risk

    def adjust(self, advisory, exposure, sign, criticality, acceptance):
        values = metrics(self.day, criticality, advisory, exposure, acceptance)
        for i, value in enumerate(values):
            self.current[i] += sign * value
        base = sign * criticality * advisory["severity"] * (10 if values[2] else 1)
        due = exposure.fix_by + 1
        if acceptance is not None:
            resume = acceptance + 1
            if due <= resume:
                self.schedule(resume, sign, 5 * base)
                return
            self.schedule(resume, 0, base)
        if due > self.day:
            self.schedule(due, sign, 4 * base)
