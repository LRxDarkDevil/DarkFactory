"""Compact historical counters and change points."""

from bisect import bisect_right
from heapq import heappop, heappush
from operator import itemgetter


def at(changes, day):
    return changes[bisect_right(changes, day, key=itemgetter(0)) - 1][1]


class RiskHistory:
    """Record end-of-day totals and the dates when open exposures become overdue."""

    def __init__(self):
        self.day = 0
        self.count = self.overdue = self.exploited_open = self.risk = 0
        self.buckets = {}
        self.calendar = {}
        self.dates = []
        self.changes = []

    def snapshot(self):
        return {"day": self.day, "open_exposures": self.count, "overdue": self.overdue,
                "exploited_open": self.exploited_open, "risk": self.risk}

    def advance(self, day):
        if day == self.day:
            return
        self.changes.append((self.day, self.snapshot()))
        while self.dates and self.dates[0] <= day:
            due = heappop(self.dates)
            count, risk = self.calendar.pop(due)
            self.overdue += count
            self.risk += risk
            if due < day and (count or risk):
                self.day = due
                self.changes.append((due, self.snapshot()))
        self.day = day

    def at(self, day):
        if day == self.day:
            return self.snapshot()
        return dict(at(self.changes, day), day=day)

    def deadlines(self, due, count, risk):
        if due not in self.calendar:
            heappush(self.dates, due)
            self.calendar[due] = [0, 0]
        delta = self.calendar[due]
        delta[0] += count
        delta[1] += risk

    def adjust(self, advisory, exposure, count, criticality):
        aid = advisory["advisory_id"]
        due = exposure.fix_by
        buckets = self.buckets.setdefault(aid, {})
        previous_count, previous_criticality = buckets.get(due, (0, 0))
        total = previous_count + count
        if total:
            buckets[due] = (total, previous_criticality + criticality)
        else:
            del buckets[due]

        self.count += count
        exploited = advisory["exploited_day"] is not None
        if exploited:
            self.exploited_open += count
        risk = criticality * advisory["severity"] * (10 if exploited else 1)
        if self.day > due:
            self.overdue += count
            self.risk += risk * 5
        else:
            self.risk += risk
            self.deadlines(due + 1, count, risk * 4)

    def exploit(self, advisory):
        for due, (count, criticality) in self.buckets.get(advisory["advisory_id"], {}).items():
            self.exploited_open += count
            extra_risk = criticality * advisory["severity"] * 9
            if self.day > due:
                self.risk += extra_risk * 5
            else:
                self.risk += extra_risk
                self.deadlines(due + 1, 0, extra_risk * 4)
