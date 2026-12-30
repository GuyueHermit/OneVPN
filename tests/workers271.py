"""Immutable experiment inputs for the v2.7.1 release, separate from fresh reruns."""
import hashlib
from pathlib import Path


# The running workers are historical inputs. The resume helpers and the
# Concord diagnostic in smoke.py and rule bootstrap in profiles.py changed
# after the selection and application workers started. Repacking
# on a later checkout must not relabel those runs as using newer scripts.
WORKERS = {
    "profiles.py": "f24dc33071d39820b6f047cc89b72c2251992807b8c555d7ef39be48f03fb851",
    "tests/application_series.py": "e98b7e9c2dad8563dee3e8e65ccbf820bfbd95eaf973f3a8224cd1b59a8bfdd5",
    "tests/application_vm.py": "72cbf7e077ce3226fd25766dbd56a9ac94db718785153745a6438891a3d97161",
    "tests/cold_rules.py": "2691034986f9c184e5369d1e11dde1b0e1712c7cdef6d137ff3a1dd84cfdadd9",
    "tests/endurance_vm.py": "25a87eb87e0030ca658473ef9514633cc41e2f2c96697023d719aee6be1d7827",
    "tests/experiment.py": "df13f875d60e1a7b0c797626c2f2c5a85a68d8b553fa6027b04a8e5adf02f6f9",
    "tests/experiment_lab.py": "71b6d704136248a3ab14ce18c09a4556633c1ecad87a3f8fe38180a454255f98",
    "tests/focused_trials.py": "c054aeac0c090ad8e4a2b9d393bf918491f9abe3eaf98ceae7ab20b152cc8b7f",
    "tests/health_vm.py": "03a2d388e8c7e9656b6ad246210ce703131dd8e8ebb176c9f5edaeb8d5035788",
    "tests/smoke.py": "ff61eb7d52e1ef8970148f7fa9882ac26712c3d87dc4bf6f2dd0999da368d5b3",
}


def expected(filename, release):
    """Never infer the release identity from a mutable checkout or an input stream."""
    if release:
        return WORKERS["tests/" + filename]
    return hashlib.sha256(Path(__file__).with_name(filename).read_bytes()).hexdigest()
