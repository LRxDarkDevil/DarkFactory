"""Estimate team availability from plan targets and dated scan evidence."""

from collections import defaultdict, deque

from package_versions import package_key, version_key


CONFIRMATION_WINDOW = 15


class FollowThrough:
    def __init__(self, deployments):
        self.team = {dep: row["team_id"] for dep, row in deployments.items()}
        self.unconfirmed = defaultdict(deque)
        self.totals = defaultdict(dict)

    def planned(self, day, upgrades):
        by_deployment = defaultdict(dict)
        for item in upgrades:
            dep = item["deployment_id"]
            package = package_key(item)
            by_deployment[dep][package] = version_key(package[0], item["version"])
        for dep, targets in by_deployment.items():
            pending = self.unconfirmed[dep]
            while pending and pending[0][0] < day - CONFIRMATION_WINDOW:
                pending.popleft()
            pending.append((day, targets))
            totals = self.totals[self.team[dep]].setdefault(day, [0, 0])
            totals[0] += len(targets)

    def observed(self, dep, effective_day, versions, received_day):
        pending = self.unconfirmed.get(dep)
        if not pending:
            return
        while pending and pending[0][0] < received_day - CONFIRMATION_WINDOW:
            pending.popleft()
        confirmed = set()
        for day, targets in reversed(pending):
            if day > effective_day:
                continue
            for package, target in tuple(targets.items()):
                version = versions.get(package)
                if version is not None and version >= target:
                    del targets[package]
                    if package not in confirmed:
                        self.totals[self.team[dep]][day][1] += 1
                        confirmed.add(package)

    def factor(self, team, day):
        facts = self.totals.get(team, {})
        for delay in range(1, 4):
            attempts, confirmations = facts.get(day - delay, (0, 0))
            if attempts < 3:
                continue
            # The signal expires quickly, so an interrupted team gets another chance.
            estimated = (confirmations + 5) * 1000 // (attempts + 6)
            discount = max(300, min(950, estimated))
            return (discount + (delay - 1) * 950) // delay
        return 950
