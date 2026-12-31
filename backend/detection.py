"""Signal detection, dependency traversal and incident prioritization."""

import heapq
from collections import defaultdict, deque
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest

from .models import Sample

# Analyst guidance is deliberately read-only.
RULES = {
    "decoy_folder": (
        "Decoy folder listed",
        "Medium",
        "Confirm who opened Access Keys. Check for indexing, an antivirus scan or a backup, then review nearby file reads.",
    ),
    "decoy_read": (
        "Decoy file read",
        "High",
        "Check the reading process, parent and nearby activity. Verify whether a person, security scanner or backup tool read this dummy file. Access alone cannot establish theft.",
    ),
    "binary_mismatch": (
        "Executable signature mismatch",
        "High",
        "Verify the file with its publisher and compare the local SHA-256 against a trusted release. Review Defender findings before running it again.",
    ),
    "binary_network": (
        "Program in a temporary location has TCP connections",
        "Medium",
        "Check the installer or download source and current network activity. A missing embedded signature alone does not establish risk.",
    ),
    "security_cluster": (
        "Related security signals",
        "High",
        "Compare timestamps, program identity and the original Windows records. Check for maintenance or a test before escalating.",
    ),
    "launch_change": (
        "Automatic launch changed",
        "Medium",
        "Compare this entry with recent software updates. Check the task or startup item and its publisher locally before making changes.",
    ),
    "launch_script": (
        "Automatic script changed",
        "High",
        "Verify the script owner, schedule and last approved change in Task Scheduler or Startup settings. Do not run an unfamiliar command to test it.",
    ),
    "process_chain": (
        "Unexpected command interpreter",
        "High",
        "Check the parent application and the document or page in use at this time. Verify the publisher and review nearby Defender events.",
    ),
    "process_burst": (
        "Repeated program launches",
        "Medium",
        "Look for a retry loop, overlapping tasks or a recent update. Compare launch times with the scheduler and system errors.",
    ),
    "process_shift": (
        "Program behavior changed",
        "Low",
        "Compare the parent program and local start time with scheduled work. Confirm recent changes before treating this as suspicious.",
    ),
    "defender_threat": (
        "Microsoft Defender detection",
        "High",
        "Review Protection history and the recorded action. Verify remediation before closing this incident.",
    ),
    "defender_health": (
        "Microsoft Defender protection issue",
        "High",
        "Check Windows Security for current protection status and failed actions. Verify recent policy changes.",
    ),
    "audit_cleared": (
        "Windows Security log cleared",
        "High",
        "Confirm authorized maintenance and compare other event sources for gaps in auditing.",
    ),
    "lockout": (
        "Windows account locked",
        "Medium",
        "Check recent failed sign-ins and verify whether a service or saved login has outdated credentials.",
    ),
    "windows_error": (
        "Windows system error",
        "Medium",
        "Use the event and record IDs in Event Viewer to check the provider, timing and affected services.",
    ),
    "windows_critical": (
        "Critical Windows system event",
        "High",
        "Check the System log for context, recent restarts and hardware or driver failures.",
    ),
    "automation_change": (
        "Scheduled task or service changed",
        "Low",
        "Check the registration in Task Scheduler or Services against recent installations and updates. Routine runs are informational.",
    ),
    "database": (
        "Database connection failure",
        "Critical",
        "Check database health and connection pool limits. Compare the first database error with downstream timeouts.",
    ),
    "outage": (
        "Host unreachable",
        "Critical",
        "Check the last heartbeat and local agent status. Compare with neighboring hosts before escalating.",
    ),
    "service": (
        "Service unavailable",
        "High",
        "Review service health checks, recent deployments and upstream dependencies.",
    ),
    "auth": (
        "Multiple failed login attempts",
        "High",
        "Review authentication logs and confirm account activity with the account owner. Check for subsequent successful sign-ins.",
    ),
    "cpu": (
        "High CPU usage",
        "High",
        "Compare process CPU time and request volume with the prior baseline. Check for a scheduled job or a recent deployment.",
    ),
    "memory": (
        "High memory usage",
        "Medium",
        "Compare working sets over time. Check for sustained growth and recent application changes.",
    ),
    "disk": (
        "Low disk space",
        "Medium",
        "Inspect volume usage, log rotation and recent changes to retention.",
    ),
    "network": (
        "Unusual network traffic",
        "Medium",
        "Compare traffic counters with scheduled transfers and application demand. Review the time of the deviation.",
    ),
    "anomaly": (
        "Unusual resource pattern",
        "Low",
        "Compare the sample with the normal range for this host and validate any scheduled work.",
    ),
    "login": (
        "Failed sign-in detected",
        "Low",
        "Verify the sign-in with the account owner and check for repeated failures.",
    ),
}
SEVERITIES = ["Critical", "High", "Medium", "Low"]


@dataclass
class Finding:
    kind: str
    host: str
    evidence: str
    affected: list[str] | None = None
    case: dict | None = None


def prioritize(findings):
    queue = [(SEVERITIES.index(RULES[f.kind][1]), i, f) for i, f in enumerate(findings)]
    heapq.heapify(queue)
    while queue:
        yield heapq.heappop(queue)[2]


def descendants(graph, root):
    """Edges point to prerequisites. Reverse once, then BFS from the failed node."""
    children = defaultdict(list)
    for name, dependencies in graph.items():
        for dependency in dependencies:
            children[dependency].append(name)
    seen = {root}
    pending = deque([root])
    result = []
    while pending:
        for name in children[pending.popleft()]:
            if name not in seen:
                seen.add(name)
                result.append(name)
                pending.append(name)
    return result


def correlate(graph, failures):
    # Choose the failed upstream host explaining most observed failures.
    # A tie (including a dependency cycle) goes to the earliest signal.
    remaining = {f.host: f for f in failures}
    coverage = {h: descendants(graph, h) for h in remaining}
    while remaining:
        root = max(remaining, key=lambda h: sum(c in remaining for c in coverage[h]))
        finding = remaining.pop(root)
        finding.affected = [c for c in coverage[root] if c in remaining]
        for host in finding.affected:
            remaining.pop(host)
        yield finding


class LoginWindow:
    def __init__(self):
        self.failures = defaultdict(lambda: deque(maxlen=1024))

    def record(self, key, now):
        attempts = self.failures[key]
        while attempts and attempts[0] <= now - 300:
            attempts.popleft()
        attempts.append(now)
        return len(attempts)

    def expire(self, now):
        for key in list(self.failures):
            if self.failures[key][-1] <= now - 300:
                del self.failures[key]


class Baseline:
    """Track normal channels even when another channel stays above its limit."""

    labels = ("CPU", "memory", "disk", "network")
    minimum = 32
    limit = 90

    def __init__(self):
        self.samples = deque(maxlen=120)
        self.model = None
        self.since_fit = 0
        self.features = ()
        self.trained_on = 0

    def status(self):
        return {
            "minimum": self.minimum,
            "samples": len(self.samples),
            "trained_on": self.trained_on,
            "features": [self.labels[i] for i in self.features],
        }

    def masked(self, sample):
        # The fourth value is Mbps, not a utilization percentage.
        return [None if i < 3 and v >= self.limit else v for i, v in enumerate(sample.vector())]

    def learn(self, sample):
        self.samples.append(self.masked(sample))
        self.since_fit += 1

    def assess(self, host: str, sample: Sample):
        vector = self.masked(sample)
        findings = []
        for i, value in enumerate(vector):
            if value is None:
                label = self.labels[i]
                observed = getattr(sample, label.lower())
                findings.append(
                    Finding(
                        label.lower(),
                        host,
                        f"{label.capitalize() if i else label} usage reached {observed:g}% (threshold {self.limit}%).",
                    )
                )
        outlier = self._score(host, vector)
        if outlier:
            findings.append(outlier)
        else:
            self.learn(sample)
        return findings

    def _score(self, host, vector):
        if len(self.samples) < self.minimum:
            return None
        history = np.asarray(self.samples, dtype=float)
        # Use only complete observations. Drop the least available channel until
        # at least 32 rows overlap. Network is always the last available column.
        columns = [i for i, value in enumerate(vector) if value is not None]
        while True:
            data = history[:, columns]
            missing = np.isnan(data)
            clean = data[~missing.any(axis=1)]
            if len(clean) >= self.minimum:
                break
            columns.pop(int(missing.sum(axis=0).argmax()))
        if self.model is None or self.since_fit >= 24 or self.features != tuple(columns):
            self.model = IsolationForest(n_estimators=48, random_state=7, contamination=0.02)
            self.model.fit(clean)
            self.features = tuple(columns)
            self.trained_on = len(clean)
            self.since_fit = 0
        current = np.array([vector[i] for i in columns])
        med = np.median(clean, axis=0)
        floor = np.array([2, 2, 2, 0.25])[columns]
        deviation = np.abs(current - med) / np.maximum(np.std(clean, axis=0), floor)
        if current[-1] > max(100, med[-1] * 5) and deviation[-1] > 6:
            return Finding(
                "network",
                host,
                f"Traffic reached {current[-1]:g} Mbps, over five times the median of {med[-1]:.1f} Mbps.",
            )
        if deviation.max() > 4 and self.model.predict([current])[0] == -1:
            feature = columns[int(deviation.argmax())]
            if feature == 3:
                return Finding(
                    "network",
                    host,
                    f"Isolation Forest flagged {current[-1]:g} Mbps against a median of {med[-1]:.1f} Mbps.",
                )
            return Finding(
                "anomaly",
                host,
                f"Isolation Forest flagged a deviation in {self.labels[feature]} across {len(clean)} baseline samples.",
            )
        return None
