#!/usr/bin/env python3
"""Reproduce Issue #50 M05 empirical provider qualification refresh across PHP runtimes.

Dependencies stay outside the repository. All Podman runs are sequential,
offline (--network none), and read-only. This runner never selects or installs
a production provider.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ISSUE_50_DIR = Path(__file__).resolve().parent
M05 = ISSUE_50_DIR.parent
PIP_0003 = M05.parent
ROOT = PIP_0003.parents[2]

GRAPHS = {
    "paragonie-bitwasp": ("paragonie", "bitwasp", M05 / "graphs" / "paragonie-bitwasp" / "composer.lock"),
    "paragonie-2.6.1-bitwasp": ("paragonie", "bitwasp", ISSUE_50_DIR / "graphs" / "paragonie-2.6.1-bitwasp" / "composer.lock"),
    "simplito-cjpgdk": ("simplito", "cjpgdk", M05 / "graphs" / "simplito-cjpgdk" / "composer.lock"),
    "paragonie-cardano": ("paragonie", "cardano", M05 / "graphs" / "paragonie-cardano" / "composer.lock"),
    "paragonie-2.6.1-cardano": ("paragonie", "cardano", ISSUE_50_DIR / "graphs" / "paragonie-2.6.1-cardano" / "composer.lock"),
}

PARAGONIE_GRAPHS = [
    "paragonie-bitwasp",
    "paragonie-2.6.1-bitwasp",
    "paragonie-cardano",
    "paragonie-2.6.1-cardano",
]

REFRESHED_261_GRAPHS = [
    "paragonie-2.6.1-bitwasp",
    "paragonie-2.6.1-cardano",
]

STARTUP_MODES = ["ordinary", "strict_pre_autoload", "strict_post_autoload"]

DEFAULT_IMAGES = [
    "php83=localhost/primitives-php83-m05-gmp:latest",
    "php84=localhost/primitives-php84-m05-gmp:latest",
    "php85=localhost/primitives-php85-m05-gmp:latest",
]


def read_json(path: Path):
    return json.loads(path.read_text())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_images(raw_images: list[str]) -> list[tuple[str, str]]:
    parsed = []
    for item in raw_images:
        if "=" not in item:
            raise ValueError(f"Invalid --images entry (expected rt=image): {item}")
        rt, image = item.split("=", 1)
        if not rt or not image:
            raise ValueError(f"Invalid --images entry (empty runtime or image): {item}")
        parsed.append((rt, image))
    return parsed


def run_podman(image: str, install: Path, command: list[str], out_stem: Path) -> tuple[dict, int, bytes, bytes]:
    base = [
        "podman",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{ROOT}:/repo:ro",
        "-v",
        f"{install}:/trial:ro",
        "-w",
        "/trial",
        image,
        "sh",
        "-c",
        'ln -s /trial /research && exec "$@"',
        "sh",
    ]
    completed = subprocess.run(base + command, capture_output=True, check=False)
    out_stem.parent.mkdir(parents=True, exist_ok=True)
    Path(f"{out_stem}.json").write_bytes(completed.stdout)
    Path(f"{out_stem}.stderr").write_bytes(completed.stderr)
    meta = {
        "command": command,
        "exit": completed.returncode,
        "stdout_sha256": sha256_bytes(completed.stdout),
        "stderr_bytes": len(completed.stderr),
        "stderr_sha256": sha256_bytes(completed.stderr),
    }
    return meta, completed.returncode, completed.stdout, completed.stderr


def check_startup_cell(rt: str, name: str, mode: str, cell: dict) -> list[str]:
    failures: list[str] = []

    def expect(cond: bool, msg: str) -> None:
        if not cond:
            failures.append(f"{rt}/{name}/startup-{mode}: {msg}")

    if mode == "ordinary":
        expect(cell["composer_startup_completed"] is True, "expected composer_startup_completed is True")
        expect(cell["all_phases_completed"] is True, "expected all_phases_completed is True")
        expect(cell["all_vectors_matched"] is True, "expected all_vectors_matched is True")
        expect(cell["first_failing_phase"] is None, f"expected first_failing_phase is None, got {cell['first_failing_phase']!r}")

    if rt == "php83":
        expect(cell["all_phases_completed"] is True, "expected all_phases_completed is True")
        expect(cell["all_vectors_matched"] is True, "expected all_vectors_matched is True")
        expect(cell["diagnostic_count"] == 0, f"expected diagnostic_count == 0, got {cell['diagnostic_count']!r}")
        expect(cell["stderr_bytes"] == 0, f"expected stderr_bytes == 0, got {cell['stderr_bytes']!r}")
    elif rt in ("php84", "php85"):
        if name != "simplito-cjpgdk":
            expect(cell["all_phases_completed"] is True, "expected all_phases_completed is True")
            expect(cell["all_vectors_matched"] is True, "expected all_vectors_matched is True")
            expect(cell["diagnostic_count"] == 0, f"expected diagnostic_count == 0, got {cell['diagnostic_count']!r}")
            expect(cell["stderr_bytes"] == 0, f"expected stderr_bytes == 0, got {cell['stderr_bytes']!r}")
        elif mode == "ordinary":
            expect(cell["composer_startup_completed"] is True, "expected composer_startup_completed is True")
            expect(cell["all_phases_completed"] is True, "expected all_phases_completed is True")
            expect(cell["all_vectors_matched"] is True, "expected all_vectors_matched is True")
            expect(cell["diagnostic_count"] == 3, f"expected diagnostic_count == 3, got {cell['diagnostic_count']!r}")
            expect(cell["stderr_bytes"] > 0, f"expected stderr_bytes > 0, got {cell['stderr_bytes']!r}")
        elif mode == "strict_pre_autoload":
            expect(cell["composer_startup_completed"] is False, "expected composer_startup_completed is False")
            expect(cell["all_phases_completed"] is False, "expected all_phases_completed is False")
            expect(cell["first_failing_phase"] == "composer_startup", f"expected first_failing_phase == 'composer_startup', got {cell['first_failing_phase']!r}")
            expect(cell["phases"]["class_loading"]["status"] == "unreached", "expected class_loading status == 'unreached'")
            expect(cell["phases"]["first_valid_encode"]["status"] == "unreached", "expected first_valid_encode status == 'unreached'")
            expect(cell["diagnostic_count"] == 1, f"expected diagnostic_count == 1, got {cell['diagnostic_count']!r}")
        elif mode == "strict_post_autoload":
            expect(cell["composer_startup_completed"] is True, "expected composer_startup_completed is True")
            expect(cell["all_phases_completed"] is False, "expected all_phases_completed is False")
            expect(cell["first_failing_phase"] == "class_loading", f"expected first_failing_phase == 'class_loading', got {cell['first_failing_phase']!r}")
            expect(cell["phases"]["first_valid_encode"]["status"] == "unreached", "expected first_valid_encode status == 'unreached'")
            expect(cell["diagnostic_count"] == 2, f"expected diagnostic_count == 2, got {cell['diagnostic_count']!r}")

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installs", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--images", nargs="+", default=DEFAULT_IMAGES)
    args = parser.parse_args()

    images = parse_images(args.images)
    args.output.mkdir(parents=True, exist_ok=True)

    sources = [
        Path(__file__).resolve(),
        ISSUE_50_DIR / "probe-paragonie-refresh.php",
        ISSUE_50_DIR / "probe-bech32-startup.php",
        M05 / "provider-graph-probe.php",
        PIP_0003 / "M03" / "ckdpub-composition-probe.php",
        PIP_0003 / "M03" / "native-false-classifier.php",
        PIP_0003 / "M03" / "ecc-official-invalid-points.json",
        PIP_0003 / "M03" / "native-probe-php83.json",
        PIP_0003 / "M03" / "ckdpub-public-fixtures.json",
        PIP_0003 / "M03" / "ckdpub-comparison.json",
        PIP_0003 / "M03" / "php-parser-fault-comparison.json",
        PIP_0003 / "M03" / "hash-fault-comparison.json",
        PIP_0003 / "M03" / "common-mode-comparison.json",
        PIP_0003 / "M00" / "reviews" / "bitwasp-public-derivation" / "bip-0032.mediawiki",
        PIP_0003 / "M04" / "codec-composition-probe.php",
    ]
    probe_sources_sha256 = {
        str(p.relative_to(ROOT)): sha256_bytes(p.read_bytes()) for p in sources
    }

    lock_sha256 = {}
    install_paths = {}
    for name, (_, _, lock_path) in GRAPHS.items():
        install = (args.installs / name).resolve()
        expected_lock = lock_path.read_bytes()
        actual_lock_path = install / "composer.lock"
        if not actual_lock_path.is_file() or actual_lock_path.read_bytes() != expected_lock:
            raise RuntimeError(f"{name}: install directory does not contain the recorded lock ({lock_path})")
        lock_sha256[name] = sha256_bytes(expected_lock)
        install_paths[name] = install

    php_cmd = ["php", "-d", "error_reporting=E_ALL", "-d", "display_errors=stderr"]
    all_failures: list[str] = []
    runtime_summaries = {}
    summary_rows: list[tuple[str, str, str, str, str, str, str, str]] = []

    for rt, image in images:
        image_info = json.loads(subprocess.check_output(["podman", "image", "inspect", image]))[0]
        rt_out = args.output / rt
        rt_out.mkdir(parents=True, exist_ok=True)

        rt_record = {
            "runtime": rt,
            "image": image,
            "image_id": image_info["Id"],
            "graphs": {},
            "paragonie_260_vs_261": {},
            "cross_graph_address_agreement": False,
            "startup_matrix": {},
        }

        addresses = None
        address_agreement = True
        paragonie_results = {}

        for name, (ecc, segwit, lock_path) in GRAPHS.items():
            install = install_paths[name]
            commands = []
            graph_rec = {
                "ecc": ecc,
                "segwit": segwit,
                "lock_sha256": lock_sha256[name],
                "commands": commands,
            }

            # 1. composer check-platform-reqs
            meta, rc, stdout, stderr = run_podman(
                image,
                install,
                ["composer", "check-platform-reqs", "--no-dev", "--format=json"],
                rt_out / f"{name}-platform",
            )
            commands.append({"label": "platform", **meta})
            if rc != 0:
                all_failures.append(f"{rt}/{name}/platform: exit {rc}")

            # 2. probe-paragonie-refresh.php on the 4 Paragonie graphs
            if name in PARAGONIE_GRAPHS:
                meta, rc, stdout, stderr = run_podman(
                    image,
                    install,
                    php_cmd + ["/repo/docs/pips/PIP-0003/M05/issue-50-refresh/probe-paragonie-refresh.php", name],
                    rt_out / f"{name}-paragonie-refresh",
                )
                commands.append({"label": "paragonie-refresh", **meta})
                if rc != 0:
                    all_failures.append(f"{rt}/{name}/paragonie-refresh: exit {rc}")
                elif len(stderr) != 0:
                    all_failures.append(f"{rt}/{name}/paragonie-refresh: non-empty stderr ({len(stderr)} bytes)")
                else:
                    paragonie_results[name] = json.loads(stdout)
                    graph_rec["paragonie_refresh"] = paragonie_results[name]

            # 3. M05 provider-graph-probe.php on all 5 graphs
            meta, rc, stdout, stderr = run_podman(
                image,
                install,
                php_cmd + ["/repo/docs/pips/PIP-0003/M05/provider-graph-probe.php", ecc, segwit],
                rt_out / f"{name}-graph",
            )
            commands.append({"label": "graph", **meta})
            if rc != 0:
                all_failures.append(f"{rt}/{name}/graph: exit {rc}")
            else:
                if name != "simplito-cjpgdk" and len(stderr) != 0:
                    all_failures.append(f"{rt}/{name}/graph: non-empty stderr ({len(stderr)} bytes)")
                graph_data = json.loads(stdout)
                locked_refs = {
                    p["name"]: p["source"]["reference"]
                    for p in read_json(install / "composer.lock")["packages"]
                }
                if graph_data["installed_package_references"] != locked_refs:
                    all_failures.append(f"{rt}/{name}/graph: installed_package_references differ from lock")
                if addresses is None:
                    addresses = graph_data["published_and_differential_addresses"]
                elif addresses != graph_data["published_and_differential_addresses"]:
                    address_agreement = False
                    all_failures.append(f"{rt}/{name}/graph: address disagreement")
                graph_rec["php"] = graph_data["php"]
                graph_rec["integer_bytes"] = graph_data["integer_bytes"]
                graph_rec["graph_result"] = graph_data

            # 4. M03 fault controls on the 2 new 2.6.1 graphs
            if name in REFRESHED_261_GRAPHS:
                for mode, cmp_file, key in [
                    ("parser-faults", "php-parser-fault-comparison.json", "runs"),
                    ("hash-faults", "hash-fault-comparison.json", "matrix"),
                    ("common-mode", "common-mode-comparison.json", "runs"),
                ]:
                    meta, rc, stdout, stderr = run_podman(
                        image,
                        install,
                        php_cmd + ["/repo/docs/pips/PIP-0003/M03/ckdpub-composition-probe.php", ecc, "--" + mode],
                        rt_out / f"{name}-{mode}",
                    )
                    commands.append({"label": mode, **meta})
                    if rc != 0:
                        all_failures.append(f"{rt}/{name}/{mode}: exit {rc}")
                    elif len(stderr) != 0:
                        all_failures.append(f"{rt}/{name}/{mode}: non-empty stderr ({len(stderr)} bytes)")
                    else:
                        actual = json.loads(stdout)
                        expected = dict(read_json(PIP_0003 / "M03" / cmp_file)[key]["php83"][ecc])
                        actual.pop("php", None)
                        expected.pop("php", None)
                        if actual != expected:
                            all_failures.append(f"{rt}/{name}/{mode}: differs from recorded M03 php83/paragonie")

                for fn, mode in [("hash", "expect-disabled-hash"), ("hash_hmac", "expect-disabled-hmac")]:
                    meta, rc, stdout, stderr = run_podman(
                        image,
                        install,
                        php_cmd + [
                            "-d",
                            f"disable_functions={fn}",
                            "/repo/docs/pips/PIP-0003/M03/ckdpub-composition-probe.php",
                            ecc,
                            "--" + mode,
                        ],
                        rt_out / f"{name}-{mode}",
                    )
                    commands.append({"label": mode, **meta})
                    if rc != 0:
                        all_failures.append(f"{rt}/{name}/{mode}: exit {rc}")
                    elif len(stderr) != 0:
                        all_failures.append(f"{rt}/{name}/{mode}: non-empty stderr ({len(stderr)} bytes)")

            # 5. probe-bech32-startup.php across all 5 graphs x 3 modes
            startup_rec = {}
            for mode in STARTUP_MODES:
                meta, rc, stdout, stderr = run_podman(
                    image,
                    install,
                    php_cmd + [
                        "/repo/docs/pips/PIP-0003/M05/issue-50-refresh/probe-bech32-startup.php",
                        segwit,
                        mode,
                    ],
                    rt_out / f"{name}-startup-{mode}",
                )
                commands.append({"label": f"startup-{mode}", **meta})
                if rc != 0:
                    all_failures.append(f"{rt}/{name}/startup-{mode}: exit {rc}")
                    startup_rec[mode] = {"exit": rc, "stderr_bytes": len(stderr)}
                else:
                    parsed_startup = json.loads(stdout)
                    cell = {
                        "composer_startup_completed": parsed_startup["composer_startup_completed"],
                        "all_phases_completed": parsed_startup["all_phases_completed"],
                        "startup_completed": parsed_startup["startup_completed"],
                        "first_failing_phase": parsed_startup["first_failing_phase"],
                        "phases": parsed_startup["phases"],
                        "diagnostics": parsed_startup["diagnostics"],
                        "diagnostic_count": parsed_startup["diagnostic_count"],
                        "all_vectors_matched": parsed_startup["all_vectors_matched"],
                        "stderr_bytes": len(stderr),
                        "stderr_sha256": meta["stderr_sha256"],
                    }
                    startup_rec[mode] = cell
                    all_failures.extend(check_startup_cell(rt, name, mode, cell))
                    summary_rows.append((
                        rt,
                        name,
                        mode,
                        str(cell["composer_startup_completed"]),
                        str(cell["all_phases_completed"]),
                        str(cell["all_vectors_matched"]),
                        str(cell["diagnostic_count"]),
                        str(cell["first_failing_phase"] or "-"),
                    ))
            rt_record["startup_matrix"][name] = startup_rec
            rt_record["graphs"][name] = graph_rec

        rt_record["cross_graph_address_agreement"] = address_agreement

        # Compare 2.6.0 vs 2.6.1 behavioral equivalence
        for pair_label, old_name, new_name in [
            ("bitwasp", "paragonie-bitwasp", "paragonie-2.6.1-bitwasp"),
            ("cardano", "paragonie-cardano", "paragonie-2.6.1-cardano"),
        ]:
            if old_name in paragonie_results and new_name in paragonie_results:
                old_res = paragonie_results[old_name]
                new_res = paragonie_results[new_name]
                checks = {
                    "raw_provider_match": old_res["section_a_raw_provider"] == new_res["section_a_raw_provider"],
                    "admit_match": old_res["section_b_admit"] == new_res["section_b_admit"],
                    "tweaks_match": old_res["section_c_tweaks"] == new_res["section_c_tweaks"],
                    "cross_tweaks_match": old_res["section_c_cross_tweaks"] == new_res["section_c_cross_tweaks"],
                    "c3_regression_match": (
                        old_res["section_d_c3_zero_tweak_regression"]
                        == new_res["section_d_c3_zero_tweak_regression"]
                    ),
                }
                all_match = all(checks.values())
                checks["all_behavioral_sections_match"] = all_match
                checks["key_files_sha256_match"] = (
                    old_res["paragonie_key_files_sha256"] == new_res["paragonie_key_files_sha256"]
                )
                highlight_keys = ("x_over_field", "x_at_field_prime", "x_field_prime_minus_one", "x_zero")
                checks["raw_provider_highlights"] = {
                    "2.6.0": {k: old_res["section_a_raw_provider"][k] for k in highlight_keys},
                    "2.6.1": {k: new_res["section_a_raw_provider"][k] for k in highlight_keys},
                }
                rt_record["paragonie_260_vs_261"][pair_label] = checks
                if not all_match:
                    all_failures.append(f"{rt}/{pair_label}: 2.6.0 vs 2.6.1 behavioral mismatch: {checks}")
            else:
                all_failures.append(f"{rt}/{pair_label}: missing paragonie-refresh results for comparison")

        (args.output / f"results-{rt}.json").write_text(json.dumps(rt_record, indent=2) + "\n")
        runtime_summaries[rt] = {
            "image": image,
            "image_id": image_info["Id"],
            "cross_graph_address_agreement": rt_record["cross_graph_address_agreement"],
            "paragonie_260_vs_261": rt_record["paragonie_260_vs_261"],
            "startup_matrix": rt_record["startup_matrix"],
        }

    summary = {
        "probe_sources_sha256": probe_sources_sha256,
        "lock_sha256": lock_sha256,
        "runtimes": runtime_summaries,
        "failures": all_failures,
        "passed": len(all_failures) == 0,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    print("Runtime | Graph                     | Mode                 | ComposerOK | AllPhasesOK | VectorsOK | Diag | Failing Phase")
    print("--------+---------------------------+----------------------+------------+-------------+-----------+------+------------------")
    for rt, gname, mode, comp_ok, all_ok, vec_ok, diag, failing in summary_rows:
        print(f"{rt:<7} | {gname:<25} | {mode:<20} | {comp_ok:<10} | {all_ok:<11} | {vec_ok:<9} | {diag:<4} | {failing}")

    if all_failures:
        print("\nFAILURES:", file=sys.stderr)
        for f in all_failures:
            print(f"  - {f}", file=sys.stderr)
        return 1

    print("\nAll Issue #50 refresh checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
