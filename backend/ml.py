"""IsolationForest baseline detector and rule detectors for TraceProof."""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from typing import Any

from sklearn.ensemble import IsolationForest

MODEL_VERSION = "iforest-v1.0-seed42"
MODEL_SEED = 42
TRAINING_ROWS = 1500
CONTAMINATION = 0.02
FEATURE_NAMES = ["recent_failures", "hour_utc", "device_count"]
ADMIN_ROLES = {"admin", "local_admin", "domain_admin", "privileged_admin"}
WEB_BRUTEFORCE_FAILED_ATTEMPTS = 10
TRAINING_RANGES = {
    "recent_failures": {"min": 0, "max": 2, "distribution": "[0,0,0,1,2]"},
    "hour_utc": {"min": 8, "max": 19, "distribution": "uniform_int(8,19)"},
    "device_count": {"min": 1, "max": 2, "distribution": "[1,1,2]"},
}


@dataclass
class LoginScoreResult:
    decision_score: float
    predict_output: int
    is_outlier: bool
    model_version: str
    seed: int
    features: list[int]
    feature_names: list[str]
    deviations: list[str]
    summary: str


class BaselineAnomalyModel:
    """Deterministic IsolationForest trained strictly on synthetic baseline rows."""

    def __init__(self) -> None:
        rng = random.Random(MODEL_SEED)
        rows: list[list[int]] = []
        for _ in range(TRAINING_ROWS):
            f_failures = rng.choice([0, 0, 0, 1, 2])
            f_hour = rng.randint(8, 19)
            f_devices = rng.choice([1, 1, 2])
            rows.append([f_failures, f_hour, f_devices])
        self._training_rows = rows
        self._model = IsolationForest(random_state=MODEL_SEED, contamination=CONTAMINATION)
        self._model.fit(rows)

    def metadata(self) -> dict[str, Any]:
        return {
            "id": MODEL_VERSION,
            "detector": "isolation_forest_login",
            "version": MODEL_VERSION,
            "seed": MODEL_SEED,
            "training_rows": TRAINING_ROWS,
            "contamination": CONTAMINATION,
            "feature_names": FEATURE_NAMES,
            "feature_ranges": TRAINING_RANGES,
            "params": {
                "algorithm": "IsolationForest",
                "random_state": MODEL_SEED,
                "contamination": CONTAMINATION,
                "n_estimators": 100,
                "note": "Trained solely on synthetic baseline data; never trained on run events.",
            },
        }

    def score_login(self, recent_failures: int, hour_utc: int, device_count: int) -> LoginScoreResult:
        vec = [int(recent_failures), int(hour_utc), int(device_count)]
        decision_score = float(self._model.decision_function([vec])[0])
        predict_output = int(self._model.predict([vec])[0])
        is_outlier = decision_score < 0.0

        deviations: list[str] = []
        if vec[0] < 0 or vec[0] > 2:
            deviations.append(
                f"recent_failures={vec[0]} is outside synthetic baseline range [0, 2]"
            )
        if vec[1] < 8 or vec[1] > 19:
            deviations.append(
                f"hour_utc={vec[1]} is outside synthetic baseline working-hours range [8, 19]"
            )
        if vec[2] < 1 or vec[2] > 2:
            deviations.append(
                f"device_count={vec[2]} is outside synthetic baseline range [1, 2]"
            )

        if is_outlier:
            summary = (
                f"ML outlier detected (decision_function={decision_score:.4f} < 0, predict={predict_output}). "
                "Deviations from synthetic training ranges: "
                + ("; ".join(deviations) if deviations else "multivariate combination rare in baseline")
                + ". Note: isolation score measures feature rarity relative to baseline, not causal intent or attack probability."
            )
        else:
            summary = (
                f"Login features {vec} fall within synthetic baseline expectations "
                f"(decision_function={decision_score:.4f} >= 0, predict={predict_output})."
            )

        return LoginScoreResult(
            decision_score=round(decision_score, 6),
            predict_output=predict_output,
            is_outlier=is_outlier,
            model_version=MODEL_VERSION,
            seed=MODEL_SEED,
            features=vec,
            feature_names=list(FEATURE_NAMES),
            deviations=deviations,
            summary=summary,
        )


_MODEL_INSTANCE: BaselineAnomalyModel | None = None


def get_baseline_model() -> BaselineAnomalyModel:
    global _MODEL_INSTANCE
    if _MODEL_INSTANCE is None:
        _MODEL_INSTANCE = BaselineAnomalyModel()
    return _MODEL_INSTANCE


def evaluate_event_findings(
    event_row: dict[str, Any],
    bulk_read_mb_threshold: int = 1000,
) -> list[dict[str, Any]]:
    """Run ML login detector and explicit rule detectors on an accepted event."""
    action = event_row["action"]
    source_id = event_row["source_id"]
    details = json.loads(event_row["details_json"]) if isinstance(event_row["details_json"], str) else event_row["details_json"]
    findings: list[dict[str, Any]] = []

    if source_id == "id-collector" and action == "login":
        recent_failures = int(details.get("recent_failures", 0))
        hour_utc = int(details.get("hour_utc", 12))
        device_count = int(details.get("device_count", 1))
        res = get_baseline_model().score_login(recent_failures, hour_utc, device_count)
        findings.append(
            {
                "detector": "ml_isolation_forest",
                "version": res.model_version,
                "score": res.decision_score,
                "is_anomalous": res.is_outlier,
                "reason": {
                    "kind": "ml_model",
                    "decision_function": res.decision_score,
                    "predict": res.predict_output,
                    "is_outlier": res.is_outlier,
                    "model_version": res.model_version,
                    "seed": res.seed,
                    "feature_names": res.feature_names,
                    "features": res.features,
                    "training_ranges": TRAINING_RANGES,
                    "deviations": res.deviations,
                    "summary": res.summary,
                },
            }
        )

    if source_id == "edr-collector" and action == "role_change":
        granted_role = str(details.get("granted_role", ""))
        is_admin_grant = granted_role.lower() in ADMIN_ROLES
        findings.append(
            {
                "detector": "rule_admin_grant",
                "version": "rule-v1.0",
                "score": 1.0 if is_admin_grant else 0.0,
                "is_anomalous": is_admin_grant,
                "reason": {
                    "kind": "deterministic_rule",
                    "rule": "admin_grant_on_endpoint",
                    "matched": is_admin_grant,
                    "granted_role": granted_role,
                    "host": event_row["host"],
                    "summary": (
                        f"Rule matched: endpoint role_change granted '{granted_role}' on {event_row['host']}."
                        if is_admin_grant
                        else f"Endpoint role_change granted non-admin role '{granted_role}'."
                    ),
                },
            }
        )

    if source_id == "db-collector" and action == "bulk_read":
        volume_mb = int(details.get("volume_mb", 0))
        is_bulk = volume_mb >= bulk_read_mb_threshold
        findings.append(
            {
                "detector": "rule_bulk_read",
                "version": "rule-v1.0",
                "score": float(volume_mb),
                "is_anomalous": is_bulk,
                "reason": {
                    "kind": "deterministic_rule",
                    "rule": "bulk_read_threshold",
                    "matched": is_bulk,
                    "volume_mb": volume_mb,
                    "threshold_mb": bulk_read_mb_threshold,
                    "asset": event_row["asset"],
                    "summary": (
                        f"Rule matched: bulk_read of {volume_mb} MB from {event_row['asset']} >= threshold {bulk_read_mb_threshold} MB."
                        if is_bulk
                        else f"Database bulk_read of {volume_mb} MB below threshold {bulk_read_mb_threshold} MB."
                    ),
                },
            }
        )

    if source_id == "edr-collector" and action == "lateral_move":
        source_host = str(details.get("source_host", ""))
        target_host = str(details.get("target_host", ""))
        is_lateral = bool(source_host and target_host and source_host != target_host)
        findings.append(
            {
                "detector": "rule_lateral_movement",
                "version": "rule-v1.0",
                "score": 1.0 if is_lateral else 0.0,
                "is_anomalous": is_lateral,
                "reason": {
                    "kind": "deterministic_rule",
                    "rule": "lateral_move_across_hosts",
                    "matched": is_lateral,
                    "source_host": source_host,
                    "target_host": target_host,
                    "host": event_row["host"],
                    "summary": (
                        f"Rule matched: lateral_move from '{source_host}' to '{target_host}' on {event_row['host']}."
                        if is_lateral
                        else "Endpoint lateral_move event did not show a move to a different host."
                    ),
                },
            }
        )

    if source_id == "cloud-collector" and action == "iam_policy_change":
        granted_role = str(details.get("granted_role", ""))
        is_cloud_admin_grant = granted_role.lower() in ADMIN_ROLES
        findings.append(
            {
                "detector": "rule_cloud_admin_grant",
                "version": "rule-v1.0",
                "score": 1.0 if is_cloud_admin_grant else 0.0,
                "is_anomalous": is_cloud_admin_grant,
                "reason": {
                    "kind": "deterministic_rule",
                    "rule": "cloud_admin_policy_change",
                    "matched": is_cloud_admin_grant,
                    "granted_role": granted_role,
                    "asset": event_row["asset"],
                    "summary": (
                        f"Rule matched: cloud iam_policy_change granted '{granted_role}' on {event_row['asset']}."
                        if is_cloud_admin_grant
                        else f"Cloud iam_policy_change granted non-admin role '{granted_role}'."
                    ),
                },
            }
        )

    if source_id == "cloud-collector" and action == "storage_read":
        volume_mb = int(details.get("volume_mb", 0))
        is_cloud_bulk = volume_mb >= bulk_read_mb_threshold
        findings.append(
            {
                "detector": "rule_cloud_bulk_read",
                "version": "rule-v1.0",
                "score": float(volume_mb),
                "is_anomalous": is_cloud_bulk,
                "reason": {
                    "kind": "deterministic_rule",
                    "rule": "cloud_storage_read_threshold",
                    "matched": is_cloud_bulk,
                    "volume_mb": volume_mb,
                    "threshold_mb": bulk_read_mb_threshold,
                    "asset": event_row["asset"],
                    "summary": (
                        f"Rule matched: cloud storage_read of {volume_mb} MB from {event_row['asset']} >= threshold {bulk_read_mb_threshold} MB."
                        if is_cloud_bulk
                        else f"Cloud storage_read of {volume_mb} MB below threshold {bulk_read_mb_threshold} MB."
                    ),
                },
            }
        )

    if source_id == "web-collector" and action == "login_attempt":
        failed_attempts = int(details.get("failed_attempts", 0))
        is_bruteforce = failed_attempts >= WEB_BRUTEFORCE_FAILED_ATTEMPTS
        findings.append(
            {
                "detector": "rule_web_bruteforce",
                "version": "rule-v1.0",
                "score": float(failed_attempts),
                "is_anomalous": is_bruteforce,
                "reason": {
                    "kind": "deterministic_rule",
                    "rule": "web_login_failure_burst",
                    "matched": is_bruteforce,
                    "failed_attempts": failed_attempts,
                    "threshold": WEB_BRUTEFORCE_FAILED_ATTEMPTS,
                    "asset": event_row["asset"],
                    "summary": (
                        f"Rule matched: web login_attempt had {failed_attempts} failed attempts >= threshold {WEB_BRUTEFORCE_FAILED_ATTEMPTS} on {event_row['asset']}."
                        if is_bruteforce
                        else f"Web login_attempt had {failed_attempts} failed attempts below threshold {WEB_BRUTEFORCE_FAILED_ATTEMPTS}."
                    ),
                },
            }
        )

    return findings
