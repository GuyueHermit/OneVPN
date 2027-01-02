"""Recheck the public T03–T05 data without a VM, private server or client state."""
import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import application_report as apps
import application_series as cases
import endurance_report as soak
import evidence271 as evidence
import experiment as ex
import experiment_report as audit
import focused_report as focused
import focused_trials
from workers271 import RECOMMENDED_WORKERS
import test_experiment_report270 as baseline


def digest(name):
    return hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()


def environment(seed, *, historical=False, **fields):
    fixture = baseline.Analysis()
    fixture.setUp()
    env = dict(fixture.environment, seed=seed, worker_sha256=digest("experiment_lab.py"), **fields)
    if historical:
        env.update(version="v2.7.1", worker_sha256=RECOMMENDED_WORKERS["tests/experiment_lab.py"],
                   groups=ex.settings(anytls271=True))
        env["profile_digest"] = ex.digest(env["groups"])
        for name in ("hysteria", "xray"):
            env["binaries"].pop(name)
    env["config"] = ex.digest({k: v for k, v in env.items() if k not in ("event", "config")})
    env["readiness_sha256"] = digest("smoke.py")
    return env


class Focused(unittest.TestCase):
    def test_new_requests_and_departure_are_distinct(self):
        fixture = baseline.Analysis()
        fixture.setUp()
        row = dict(fixture.result, receipts=[[81200, "naive-https", 503, 0]],
                   restore_start_ms=67700, history=[[94, {"naive-https": [[91, 0]]}]],
                   decisions=[[90, "naive-https", {}], [91.5, "hy2", {}]])
        trace = focused.timeline(row, 2)
        self.assertEqual(trace["post_first_ms"], 3050)
        self.assertIsNone(trace["post_third_ms"])
        self.assertEqual(trace["last_success"], "hy2")
        self.assertTrue(trace["returned_then_left"])
        departure, = trace["departures"]
        self.assertEqual(departure["history"], "zero")
        self.assertEqual(departure["sampled_after_ms"], 2000)
        self.assertEqual(departure["last_controller"], "naive-https")
        self.assertEqual(departure["receipts"], 0)
        self.assertEqual(trace["unavailable"], 1)
        with self.assertRaises(ValueError):
            focused.timeline(dict(row, failback_ms=0), 2)
        with self.assertRaises(ValueError):
            focused.timeline(row, 6)

    def test_probe_history_age_and_censoring(self):
        row = dict(injection_since_start_s=2, decisions=[[7, "hy2", {}]], receipts=[[1000, "naive-https", 204, 1]],
                   history=[[9, {"naive-https": [[4, 15]]}]])
        result = focused.preferred_near(row, 2300, 2400)
        self.assertEqual(result["history"], "unobserved")
        self.assertIsNone(result["last_controller"])
        self.assertEqual(result["reused"], 1)
        self.assertEqual(focused.first_three([(1, "a"), (2, None), (3, "b"), (4, "a"), (5, "b")]), (1, 5))
        bounds = focused.summary([1, 3, 5, None])
        self.assertEqual((bounds["n"], bounds["observed"], bounds["p50"]), (4, 3, 3))
        self.assertIsNone(bounds["p95"])
        self.assertIsNone(bounds["p95_95"][1])

    def test_reports_match_the_selected_worker_revision(self):
        # The historical smoke probe was used before Concord handling changed.
        # Either verifier must reject other inputs, including an unknown hash.
        pinned = evidence.WORKERS["tests/smoke.py"]
        local = digest("smoke.py")
        self.assertNotEqual(local, pinned)
        spec, seed, case = next(focused_trials.cases("probe", "MIHOMO"))
        with tempfile.TemporaryDirectory() as temp:
            for idx, stamp in enumerate([pinned, local, "f"*64]):
                app = dict(environment(274), engine="MIHOMO", repeats=30,
                           application_sha256=digest("application_vm.py"), readiness_sha256=stamp)
                env = dict(environment(seed, study=spec), readiness_sha256=stamp)
                if stamp == pinned:
                    for row in (app, env):
                        row["version"] = "v2.7.1"
                        for name in ("hysteria", "xray"):
                            row["binaries"].pop(name)
                        row["groups"] = ex.settings(previous=True)
                        row["profile_digest"] = ex.digest(row["groups"])
                        row["worker_sha256"] = evidence.WORKERS["tests/experiment_lab.py"]
                        omitted = ("event", "config", "readiness_sha256", "engine", "repeats", "application_sha256")
                        row["config"] = ex.digest({k: v for k, v in row.items() if k not in omitted})
                    app["application_sha256"] = evidence.WORKERS["tests/application_vm.py"]
                path = Path(temp) / f"trial-{idx}.jsonl"
                start = dict(case, config=env["config"], version=env["version"], event="start", attempt=1)
                ex.append(path, env)
                ex.append(path, start)
                ex.append(path, dict(start, event="result", outcome="timeout", reason="worker_deadline", wall_s=20))
                for release in (True, False):
                    if stamp == (pinned if release else local):
                        apps.environment(app, "MIHOMO", 3, release=release)
                        self.assertEqual(len(list(focused.compact(path, "probe", "MIHOMO", True, release=release))), 1)
                    else:
                        with self.assertRaisesRegex(ValueError, "worker changed"):
                            apps.environment(app, "MIHOMO", 3, release=release)
                        with self.assertRaisesRegex(ValueError, "worker changed"):
                            list(focused.compact(path, "probe", "MIHOMO", True, release=release))

    def test_recommended_trials_cannot_be_relabelled(self):
        app = dict(environment(274, historical=True), engine="MIHOMO", repeats=3, application_sha256=digest("application_vm.py"))
        app["readiness_sha256"] = RECOMMENDED_WORKERS["tests/smoke.py"]
        apps.environment(app, "MIHOMO", 3, release=True, recommended=True)
        with self.assertRaisesRegex(ValueError, "unexpected application environment"):
            apps.environment(app, "MIHOMO", 3, release=True)
        with self.assertRaisesRegex(ValueError, "worker changed"):
            apps.environment(dict(app, readiness_sha256=evidence.WORKERS["tests/smoke.py"]),
                             "MIHOMO", 3, release=True, recommended=True)
        kind = "recommended-fallback"
        spec, seed, case = next(focused_trials.cases(kind, "MIHOMO"))
        env = environment(seed, study=spec, historical=True)
        env["readiness_sha256"] = RECOMMENDED_WORKERS["tests/smoke.py"]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"partial.jsonl"
            start = dict(case, config=env["config"], version=env["version"], event="start", attempt=1)
            ex.append(path, env)
            ex.append(path, start)
            ex.append(path, dict(start, event="result", outcome="timeout", reason="worker_deadline", wall_s=20))
            self.assertEqual(len(list(focused.compact(path, kind, "MIHOMO", partial=True, release=True))), 1)
            with self.assertRaisesRegex(ValueError, "incomplete study"):
                list(focused.compact(path, kind, "MIHOMO", release=True))
            for other in ("risk", "recommended-url-test"):
                with self.assertRaisesRegex(ValueError, "unexpected or duplicate attempt"):
                    list(focused.compact(path, other, "MIHOMO", partial=True, release=True))

    def test_predefined_pairs_retries_and_partial_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            path = tmp/"probe-MIHOMO.jsonl"
            plan = focused_trials.cases("probe", "MIHOMO")
            for i in range(2):
                spec, seed, item = next(plan)
                env = environment(seed, study=spec)
                ex.append(path, env)
                for j, (status, reason) in enumerate([("blocked", "worker_start"), ("timeout", "worker_deadline"),
                                                      ("failed", "no_warm_route")]):
                    start = dict(item, config=env["config"], version=env["version"], event="start", attempt=10*i+j)
                    ex.append(path, start)
                    ex.append(path, dict(start, event="result", outcome=status, reason=reason, wall_s=.1))
            with self.assertRaisesRegex(ValueError, "incomplete"):
                list(focused.compact(path, "probe", "MIHOMO"))
            rows = [r for r, _ in focused.compact(path, "probe", "MIHOMO", partial=True)]
            self.assertEqual(len(rows), 6)
            pair = next(r for r in focused.paired(rows) if r["n"])
            self.assertEqual((pair["n"], pair["neither_ok"]), (1, 1))
            self.assertEqual(focused.statuses(audit.first_attempts(rows))["outcomes"], {"timeout": 2})
            with self.assertRaisesRegex(ValueError, "out-of-plan|unexpected"):
                list(focused.compact(path, "risk", "MIHOMO", partial=True))


def result_for(start):
    path = dict(route="hy2", original=False, reconnects=2, errors=2, first_ms=100, third_ms=400, completed=True)
    clients = {name: path.copy() for name in apps.CLIENTS}
    clients["file"].update(resume=1, bytes=2097152, digest=True)
    clients["commit"].update(ack=False)
    win = dict(ok=4, attempts=6, first_ms=100, third_ms=400)
    return dict(start, event="result", status="ok", wall_s=150.01, victims=["hy2"], paths=clients, during=win,
                after=win, calibration_n=1000, measured_rtt_ms=100, measured_jitter_ms=.1, measured_loss_pct=0,
                warm_probes=5, warm_requests=6, warm_ms=2400, injected_ms=68000, restore_ms=68001, cutoff_ms=134010,
                probes_503=0, duplicate_writes=0, manual_interventions=0, phase_since_probe_ms=21037)


class Applications(unittest.TestCase):
    def test_recovery_and_no_replay(self):
        start = dict(next(cases.plan("MIHOMO", 30)), event="start", attempt=1)
        row = result_for(start)
        apps.inspect(start, row)
        report = apps.summarize([dict(row, primary=True)])
        self.assertEqual((report["resumed"], report["missing_receipts"], report["duplicate_writes"]), (1, 1, 0))
        for kind in apps.CLIENTS:
            client = report["clients"][kind]
            self.assertEqual((client["completed"], client["intact"], client["original_affected"]), (1, 0, 0))
        for change in (dict(victims=["naive-https"]), dict(cutoff_ms=80000), dict(warm_probes=4),
                       dict(extra="irrelevant"), dict(status="failed"), dict(during=dict(row["during"], ok=0))):
            with self.assertRaises(ValueError):
                apps.inspect(start, dict(row, **change))
        for name, changes in (("file", {"digest": False}), ("commit", {"ack": "secret"}),
                              ("audio", {"original": 1}), ("poll", {"reconnects": -1}), ("socket", {"errors": 1.5})):
            bad = dict(row["paths"], **{name: dict(row["paths"][name], **changes)})
            with self.assertRaises(ValueError):
                apps.inspect(start, dict(row, paths=bad))

    def test_torn_record_is_retained_separately_then_resumed_once(self):
        env = dict(environment(274), engine="MIHOMO", repeats=30, application_sha256=digest("application_vm.py"))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"app.jsonl"
            path.touch()
            self.assertEqual(cases.history(path, env), set())
            start = dict(next(cases.plan("MIHOMO", 30)), event="start", attempt=1)
            ex.append(path, start)
            with path.open("ab") as stream:
                stream.write(b'{"incomplete":')
            self.assertEqual(cases.history(path, env), set())
            self.assertEqual(next(path.parent.glob("*.partial-*")).read_bytes(), b'{"incomplete":')
            self.assertEqual(cases.history(path, env), set())
            _, rows = apps.read(path, "MIHOMO", 3, partial=True)
            self.assertEqual([(r["reason"], r["wall_s"]) for r in rows], [("runner_interrupted", None)])
            for attempt in (2, 3):
                ex.append(path, dict(start, attempt=attempt))
                ex.append(path, dict(result_for(start), attempt=attempt))
            self.assertEqual(cases.history(path, env), {start["id"]})
            _, rows = apps.read(path, "MIHOMO", 3, partial=True)
            self.assertEqual([r["primary"] for r in rows], [False, True, False])
            with self.assertRaisesRegex(ValueError, "incomplete"):
                apps.read(path, "MIHOMO", 3)
            with self.assertRaisesRegex(ValueError, "environment"):
                apps.read(path, "CONCORD", 3, partial=True)
            with self.assertRaisesRegex(ValueError, "environment"):
                cases.history(path, dict(env, repeats=4))


def sample(i, control=False):
    unit = dict(pid=5, cpu_s=1.5*i, rss_KiB=2048, fd=10)
    paths = {name: dict(ok=3*i, failed=0, reconnects=0, disrupted=False, longest_gap_ms=1000, longest_outage_ms=0)
             for name in soak.PATHS}
    core, changes = dict(unit), 0
    if not control:
        if i >= 3:
            paths["hopping_tunnel"].update(failed=1, reconnects=1, longest_outage_ms=998)
            core.update(pid=6)
        changes = int(i >= 6)
    renew = dict(state="ok", last=120, success=120, failures=0, freshness="fresh")
    return dict(at=120*i, core=core, web=unit, errors_total=0, free_MiB=2345, subscription=True, timer=True,
                renewal=renew, elapsed_s=120*i-115, operation="steady", complete=i == 7, paths=paths,
                probes=i, hops=[i]*8, leaf_changes=changes)


class Endurance(unittest.TestCase):
    def test_overlap_and_separate_controls(self):
        events = [dict(operation=name, start=i*120+10, end=i*120+12, leaf_changed=name == "certificate")
                  for i, name in enumerate(("check", "device", "remove", "rollback", "certificate"), 1)]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for kind in ("control", "maintenance", "events"):
                rows = events if kind == "events" else [sample(i, kind == "control") for i in range(1, 8)]
                data = "".join(json.dumps(r)+"\n" for r in rows).encode()
                (root/(kind+".jsonl.gz")).write_bytes(gzip.compress(data))
            report, details = soak.assemble(root, minimum=700)
            self.assertEqual(len(details), 1)
            self.assertEqual(details[0]["phase"], "device")
            self.assertEqual(report["control"]["failed"], 0)
            self.assertEqual(report["maintenance"]["failed"], 1)
            self.assertEqual(report["maintenance"]["windows"]["device"]["paths"]["hopping_tunnel"]["failed"], 1)
            self.assertEqual(report["control"]["core"]["observed_pid_changes"], 0)
            self.assertEqual(report["maintenance"]["core"]["observed_pid_changes"], 1)
            self.assertEqual(report["maintenance"]["core"]["cpu_window_s"], 600)
            self.assertEqual(report["overlap_s"], 720)
            with self.assertRaisesRegex(ValueError, "duration"):
                soak.assemble(root)
            with self.assertRaisesRegex(ValueError, "unordered"):
                soak.periods(events[::-1], 100, 1000)

    def test_clock_identity_counts_completeness_and_restart_windows(self):
        before, after = sample(2), sample(3)
        for change in (dict(elapsed_s=0), dict(web=dict(after["web"], host="private")), dict(leaf_changes=True),
                       dict(hops=[0]*8), dict(operation="other"), dict(renewal=dict(after["renewal"], host="private"))):
            with self.assertRaises(ValueError):
                soak.inspect(dict(after, **change), before)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"lane.jsonl"
            ex.append(path, before)
            with self.assertRaisesRegex(ValueError, "truncated"):
                soak.read(path)
            ex.append(path, dict(after, complete=True))
            changes = path.with_name("empty.jsonl")
            changes.touch()
            with self.assertRaisesRegex(ValueError, "maintenance"):
                soak.read(path, events_path=changes)


class Evidence(unittest.TestCase):
    def test_only_public_measurements(self):
        row = dict(devices=32, mode="rollback", p50=1.5, p95=2, maximum=2,
                   seconds=[1]*10+[2]*10, connections=[106]*20)
        evidence.inspect_health(row)
        for change in (dict(p50=2), dict(maximum=3), dict(label="hidden"),
                       dict(connections=["bad"]*20), dict(connections=[105]*20), dict(seconds=[True]*20)):
            with self.assertRaises(ValueError):
                evidence.inspect_health(dict(row, **change))
        steps = ["first", "cached", "active", "active-20", "active-200"]
        data = [dict(stage=s, path="direct", sent_ms=i, done_ms=i+1) for i, s in enumerate(steps)]
        data[0]["path"] = "HTTP-502"
        record = dict(core="mihomo", scenario="warm", active_ms=2, first_direct_ms=2, last_other_ms=1, rows=data)
        evidence.inspect_cold(record)
        for change in (dict(rows=data[1:]), dict(core="secret"), dict(first_direct_ms=3),
                       dict(rows=[dict(data[0], path="unexpected"), *data[1:]])):
            with self.assertRaises(ValueError):
                evidence.inspect_cold(dict(record, **change))

    def test_health_timings_belong_to_the_measured_installer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = [dict(devices=n, mode=m, p50=1, p95=1, maximum=1, seconds=[1]*20,
                         connections=[10 + 3 * n]*20)
                    for n in (0, 1, 8, 32) for m in ("update", "rollback")]
            for stem, pair in evidence.HEALTH.items():
                path = root/(stem + ".jsonl.gz")
                with gzip.open(path, "wt", encoding="utf-8") as stream:
                    for row in rows:
                        stream.write(json.dumps(row)+"\n")
                data = evidence.health_series(root, stem, pair)
                self.assertEqual(data["installer_sha256"], evidence.PAIRS[pair][2])
                self.assertEqual(data["rows"][-1]["syn_min"], 106)
                with gzip.open(path, "at", encoding="utf-8") as stream:
                    stream.write(json.dumps(rows[0])+"\n")
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    evidence.health_series(root, stem, pair)

    def test_worker_manifest_preserves_original_experiment_versions(self):
        self.assertEqual(len(evidence.WORKERS), 10)
        for script, digest in evidence.WORKERS.items():
            self.assertRegex(script, r"^(?:tests/)?[a-z_]+\.py$")
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertTrue(evidence.WORKERS["tests/application_series.py"].startswith("e98b7e9c"))
        self.assertTrue(evidence.WORKERS["tests/experiment.py"].startswith("df13f875"))

    def test_anytls_archive_separates_both_schedules(self):
        sets = dict(evidence.streams())
        self.assertEqual(set(sets["anytls-applications"]), {"app-MIHOMO", "app-CONCORD"})
        self.assertEqual(set(sets["anytls-selection"]),
                         {"recommended-" + p + "-" + e for e in ex.ENGINES for p in ex.POLICIES})
        for name in ("profiles.py", "tests/experiment.py", "tests/experiment_lab.py", "tests/focused_trials.py"):
            self.assertNotEqual(evidence.WORKERS[name], evidence.RECOMMENDED_WORKERS[name])
        self.assertEqual(evidence.PAIRS["endurance"][1], "2835b45")

    def test_repack_is_deterministic_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root/"sample.jsonl"
            ex.append(source, sample(1))
            first = root/"first.jsonl.gz"
            copy = root/"second.jsonl.gz"
            evidence.canonical(source, first)
            evidence.canonical(first, copy)
            self.assertEqual(first.read_bytes(), copy.read_bytes())
            self.assertEqual(list(ex.records(copy)), [sample(1)])
            with self.assertRaises(ValueError):
                evidence.canonical(source, first)
            with self.assertRaises(FileExistsError):
                evidence.build(root, copy)
            with self.assertRaisesRegex(ValueError, "missing"):
                evidence.build(root, root/"new.zip")
            self.assertFalse((root/"new.zip").exists())
            self.assertEqual(sum(len(files) for _, files in evidence.streams()), 59)


if __name__ == "__main__":
    unittest.main()
