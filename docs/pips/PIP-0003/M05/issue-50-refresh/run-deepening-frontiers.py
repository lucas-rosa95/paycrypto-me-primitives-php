#!/usr/bin/env python3
"""Run Issue #50 M05 Frontier A/B/C empirical deepening probes across PHP runtimes.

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
    "paragonie-2.6.1-bitwasp": ISSUE_50_DIR / "graphs" / "paragonie-2.6.1-bitwasp" / "composer.lock",
    "paragonie-2.6.1-cardano": ISSUE_50_DIR / "graphs" / "paragonie-2.6.1-cardano" / "composer.lock",
    "paragonie-2.6.1-brooksyang": ISSUE_50_DIR / "graphs" / "paragonie-2.6.1-brooksyang" / "composer.lock",
    "simplito-1.0.13-bitwasp": ISSUE_50_DIR / "graphs" / "simplito-1.0.13-bitwasp" / "composer.lock",
}

STARTUP_MODES = ["ordinary", "strict_pre_autoload", "strict_post_autoload"]

SEGWIT_CANDIDATES = [
    ("paragonie-2.6.1-bitwasp", "bitwasp"),
    ("paragonie-2.6.1-cardano", "cardano"),
    ("paragonie-2.6.1-brooksyang", "brooksyang"),
]

DEFAULT_IMAGES = [
    "php83=localhost/primitives-php83-m05-gmp:latest",
    "php84=localhost/primitives-php84-m05-gmp:latest",
    "php85=localhost/primitives-php85-m05-gmp:latest",
]

PROBE_REL = "/repo/docs/pips/PIP-0003/M05/issue-50-refresh/probe-deepening-frontiers.php"
STARTUP_PROBE_REL = "/repo/docs/pips/PIP-0003/M05/issue-50-refresh/probe-bech32-startup.php"
GRAPH_PROBE_REL = "/repo/docs/pips/PIP-0003/M05/provider-graph-probe.php"
CKDPUB_PROBE_REL = "/repo/docs/pips/PIP-0003/M03/ckdpub-composition-probe.php"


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
        ISSUE_50_DIR / "probe-deepening-frontiers.php",
        ISSUE_50_DIR / "probe-bech32-startup.php",
        M05 / "provider-graph-probe.php",
        PIP_0003 / "M03" / "ckdpub-composition-probe.php",
        PIP_0003 / "M03" / "ecc-official-invalid-points.json",
        PIP_0003 / "M03" / "native-probe-php83.json",
        PIP_0003 / "M03" / "ckdpub-public-fixtures.json",
        PIP_0003 / "M03" / "ckdpub-comparison.json",
        PIP_0003 / "M03" / "php-parser-fault-comparison.json",
        PIP_0003 / "M03" / "hash-fault-comparison.json",
        PIP_0003 / "M03" / "common-mode-comparison.json",
        PIP_0003 / "M00" / "reviews" / "bitwasp-public-derivation" / "bip-0032.mediawiki",
    ]
    probe_sources_sha256 = {
        str(p.relative_to(ROOT)): sha256_bytes(p.read_bytes()) for p in sources
    }

    lock_sha256 = {}
    install_paths = {}
    for name, lock_path in GRAPHS.items():
        install = (args.installs / name).resolve()
        expected_lock = lock_path.read_bytes()
        actual_lock_path = install / "composer.lock"
        if not actual_lock_path.is_file() or actual_lock_path.read_bytes() != expected_lock:
            raise RuntimeError(f"{name}: install directory does not contain the recorded lock ({lock_path})")
        lock_sha256[name] = sha256_bytes(expected_lock)
        install_paths[name] = install

    php_cmd = ["php", "-d", "error_reporting=E_ALL", "-d", "display_errors=stderr", "-d", "opcache.enable_cli=0"]
    all_failures: list[str] = []
    runtime_summaries = {}

    frontier_a_rows = []
    frontier_b_rows = []
    frontier_c_rows = []

    for rt, image in images:
        image_info = json.loads(subprocess.check_output(["podman", "image", "inspect", image]))[0]
        rt_out = args.output / rt
        rt_out.mkdir(parents=True, exist_ok=True)

        rt_record = {
            "runtime": rt,
            "image": image,
            "image_id": image_info["Id"],
            "platform_checks": {},
            "frontier_a": {},
            "frontier_b": {},
            "frontier_c": {},
        }

        # 1. composer check-platform-reqs on simplito-1.0.13-bitwasp & paragonie-2.6.1-brooksyang
        for gname in ("simplito-1.0.13-bitwasp", "paragonie-2.6.1-brooksyang"):
            meta, rc, stdout, stderr = run_podman(
                image,
                install_paths[gname],
                ["composer", "check-platform-reqs", "--no-dev", "--format=json"],
                rt_out / f"{gname}-platform",
            )
            rt_record["platform_checks"][gname] = {
                **meta,
                "result": json.loads(stdout) if rc == 0 and stdout else None,
            }
            if rc != 0:
                all_failures.append(f"{rt}/{gname}/platform: exit {rc}")

        # 2. Frontier A: simplito-1.0.13-bitwasp qualification + head-to-head cold bench
        simplito_install = install_paths["simplito-1.0.13-bitwasp"]
        paragonie_install = install_paths["paragonie-2.6.1-bitwasp"]

        # 2a. simplito-parity
        meta, rc, stdout, stderr = run_podman(
            image,
            simplito_install,
            php_cmd + [PROBE_REL, "simplito-parity"],
            rt_out / "frontier-a-simplito-parity",
        )
        if rc != 0 or len(stderr) != 0:
            all_failures.append(f"{rt}/frontier-a/simplito-parity: exit={rc} stderr={len(stderr)}")
            simplito_parity = None
        else:
            simplito_parity = json.loads(stdout)

        # 2b. M05 provider-graph-probe.php on simplito-1.0.13-bitwasp vs paragonie-2.6.1-bitwasp
        graph_addrs = {}
        for gname, ecc_cand, stem in [
            ("simplito-1.0.13-bitwasp", "simplito", "frontier-a-simplito-graph"),
            ("paragonie-2.6.1-bitwasp", "paragonie", "frontier-a-paragonie-graph"),
        ]:
            meta, rc, stdout, stderr = run_podman(
                image,
                install_paths[gname],
                php_cmd + [GRAPH_PROBE_REL, ecc_cand, "bitwasp"],
                rt_out / stem,
            )
            if rc != 0 or len(stderr) != 0:
                all_failures.append(f"{rt}/frontier-a/{stem}: exit={rc} stderr={len(stderr)}")
            else:
                graph_addrs[gname] = json.loads(stdout)["published_and_differential_addresses"]

        addr_agree = (
            len(graph_addrs) == 2
            and graph_addrs["simplito-1.0.13-bitwasp"] == graph_addrs["paragonie-2.6.1-bitwasp"]
        )
        if not addr_agree:
            all_failures.append(f"{rt}/frontier-a: simplito vs paragonie address disagreement")

        # 2c. M03 fault controls on simplito-1.0.13-bitwasp
        fault_controls = {}
        for mode, cmp_file, key in [
            ("parser-faults", "php-parser-fault-comparison.json", "runs"),
            ("hash-faults", "hash-fault-comparison.json", "matrix"),
            ("common-mode", "common-mode-comparison.json", "runs"),
        ]:
            meta, rc, stdout, stderr = run_podman(
                image,
                simplito_install,
                php_cmd + [CKDPUB_PROBE_REL, "simplito", "--" + mode],
                rt_out / f"frontier-a-simplito-{mode}",
            )
            matched = False
            if rc != 0 or len(stderr) != 0:
                all_failures.append(f"{rt}/frontier-a/simplito-{mode}: exit={rc} stderr={len(stderr)}")
            else:
                actual = json.loads(stdout)
                expected = dict(read_json(PIP_0003 / "M03" / cmp_file)[key]["php83"]["simplito"])
                actual.pop("php", None)
                expected.pop("php", None)
                matched = (actual == expected)
                if not matched:
                    all_failures.append(f"{rt}/frontier-a/simplito-{mode}: differs from recorded M03 php83/simplito")
            fault_controls[mode] = {"exit": rc, "stderr_bytes": len(stderr), "matched_m03": matched}

        for fn, mode in [("hash", "expect-disabled-hash"), ("hash_hmac", "expect-disabled-hmac")]:
            meta, rc, stdout, stderr = run_podman(
                image,
                simplito_install,
                php_cmd + ["-d", f"disable_functions={fn}", CKDPUB_PROBE_REL, "simplito", "--" + mode],
                rt_out / f"frontier-a-simplito-{mode}",
            )
            if rc != 0 or len(stderr) != 0:
                all_failures.append(f"{rt}/frontier-a/simplito-{mode}: exit={rc} stderr={len(stderr)}")
            fault_controls[mode] = {"exit": rc, "stderr_bytes": len(stderr)}

        # 2d. probe-bech32-startup.php bitwasp on simplito-1.0.13-bitwasp across 3 modes
        simplito_startup = {}
        for mode in STARTUP_MODES:
            meta, rc, stdout, stderr = run_podman(
                image,
                simplito_install,
                php_cmd + [STARTUP_PROBE_REL, "bitwasp", mode],
                rt_out / f"frontier-a-simplito-startup-{mode}",
            )
            if rc != 0 or len(stderr) != 0:
                all_failures.append(f"{rt}/frontier-a/simplito-startup-{mode}: exit={rc} stderr={len(stderr)}")
                simplito_startup[mode] = {"exit": rc, "stderr_bytes": len(stderr)}
            else:
                parsed = json.loads(stdout)
                simplito_startup[mode] = {
                    "all_phases_completed": parsed["all_phases_completed"],
                    "diagnostic_count": parsed["diagnostic_count"],
                    "stderr_bytes": len(stderr),
                }
                if not parsed["all_phases_completed"] or parsed["diagnostic_count"] != 0:
                    all_failures.append(f"{rt}/frontier-a/simplito-startup-{mode}: unexpected startup failure or diagnostics")

        # 2e. ecc-cold-bench head-to-head
        cold_benches = {}
        for provider, install in [("paragonie", paragonie_install), ("simplito", simplito_install)]:
            meta, rc, stdout, stderr = run_podman(
                image,
                install,
                php_cmd + [PROBE_REL, "ecc-cold-bench", provider],
                rt_out / f"frontier-a-cold-bench-{provider}",
            )
            if rc != 0 or len(stderr) != 0:
                all_failures.append(f"{rt}/frontier-a/cold-bench-{provider}: exit={rc} stderr={len(stderr)}")
            else:
                bench = json.loads(stdout)
                cold_benches[provider] = bench
                frontier_a_rows.append((
                    rt,
                    provider,
                    f"{bench['cold_autoload']['wall_us']:.0f}",
                    f"{bench['cold_provider_init']['wall_us']:.0f}",
                    f"{bench['cold_first_hop']['wall_us']:.0f}",
                    f"{bench['total_cold_peak_delta_bytes'] // 1024}KiB",
                    f"{bench['steady_state']['tweak_1hop_us']['median_us']:.0f}",
                    f"{bench['steady_state']['ckdpub_2hop_us']['median_us']:.0f}",
                ))

        rt_record["frontier_a"] = {
            "simplito_parity": simplito_parity,
            "address_agreement_with_paragonie": addr_agree,
            "fault_controls": fault_controls,
            "simplito_bech32_startup": simplito_startup,
            "cold_bench": cold_benches,
        }

        # 3. Frontier B: base58-compare on paragonie-2.6.1-bitwasp
        meta, rc, stdout, stderr = run_podman(
            image,
            paragonie_install,
            php_cmd + [PROBE_REL, "base58-compare"],
            rt_out / "frontier-b-base58-compare",
        )
        if rc != 0 or len(stderr) != 0:
            all_failures.append(f"{rt}/frontier-b/base58-compare: exit={rc} stderr={len(stderr)}")
        else:
            b58 = json.loads(stdout)
            rt_record["frontier_b"] = b58
            for enc_name in ("PhpEncoder", "GmpEncoder"):
                all_ones = b58["all_ones_checksum_bypass_probe"][enc_name]
                perf = b58["performance_200_iter"][enc_name]
                frontier_b_rows.append((
                    rt,
                    enc_name,
                    all_ones["1_char"]["status"],
                    all_ones["5_chars"]["status"],
                    all_ones["82_chars"]["status"],
                    f"{perf['decode_xpub_checked_us']['median_us']:.1f}",
                    f"{perf['encode_p2pkh_checked_us']['median_us']:.1f}",
                ))

        # 4. Frontier C: segwit-deep across bitwasp, cardano, brooksyang x 3 modes
        segwit_rec = {}
        ordinary_encodings = {}
        ordinary_p2wsh = {}
        for gname, cand in SEGWIT_CANDIDATES:
            segwit_rec[cand] = {}
            for mode in STARTUP_MODES:
                meta, rc, stdout, stderr = run_podman(
                    image,
                    install_paths[gname],
                    php_cmd + [PROBE_REL, "segwit-deep", cand, mode],
                    rt_out / f"frontier-c-{cand}-{mode}",
                )
                if rc != 0:
                    all_failures.append(f"{rt}/frontier-c/{cand}/{mode}: exit={rc}")
                    segwit_rec[cand][mode] = {"exit": rc, "stderr_bytes": len(stderr)}
                else:
                    parsed = json.loads(stdout)
                    parsed["stderr_bytes"] = len(stderr)
                    segwit_rec[cand][mode] = parsed
                    if mode == "ordinary" and parsed["all_phases_completed"]:
                        ordinary_encodings[cand] = parsed["encodings_15"]
                        ordinary_p2wsh[cand] = parsed["p2wsh_32b_pad_check"]["address"]
                    frontier_c_rows.append((
                        rt,
                        cand,
                        mode,
                        str(parsed["all_phases_completed"]),
                        str(parsed["diagnostic_count"]),
                        str(len(stderr)),
                        f"{parsed['encode_200_median_us']:.1f}" if parsed["encode_200_median_us"] is not None else "-",
                        f"{parsed['total_cold_peak_delta_bytes'] // 1024}KiB" if parsed["total_cold_peak_delta_bytes"] is not None else "-",
                        str(parsed["license_check"]["found"]),
                    ))

        # Cross-candidate byte-identical output check
        segwit_15_agree = (
            len(ordinary_encodings) == 3
            and ordinary_encodings["bitwasp"] == ordinary_encodings["cardano"] == ordinary_encodings["brooksyang"]
        )
        p2wsh_32b_agree = (
            len(ordinary_p2wsh) == 3
            and ordinary_p2wsh["bitwasp"] == ordinary_p2wsh["cardano"] == ordinary_p2wsh["brooksyang"]
        )
        if not segwit_15_agree:
            all_failures.append(f"{rt}/frontier-c: 15 SegWit v0 encodings disagree across candidates")
        if not p2wsh_32b_agree:
            all_failures.append(f"{rt}/frontier-c: 32-byte P2WSH pad check disagrees across candidates")

        rt_record["frontier_c"] = {
            "candidates": segwit_rec,
            "segwit_15_byte_identical": segwit_15_agree,
            "p2wsh_32b_byte_identical": p2wsh_32b_agree,
            "p2wsh_32b_addresses": ordinary_p2wsh,
        }

        (args.output / f"deepening-{rt}.json").write_text(json.dumps(rt_record, indent=2) + "\n")
        runtime_summaries[rt] = {
            "image": image,
            "image_id": image_info["Id"],
            "platform_checks_ok": all(v.get("exit") == 0 for v in rt_record["platform_checks"].values()),
            "frontier_a_address_agreement": addr_agree,
            "frontier_a_cold_bench": {
                p: {
                    "cold_autoload_us": b["cold_autoload"]["wall_us"],
                    "cold_init_us": b["cold_provider_init"]["wall_us"],
                    "cold_first_hop_us": b["cold_first_hop"]["wall_us"],
                    "total_cold_peak_delta_bytes": b["total_cold_peak_delta_bytes"],
                    "steady_tweak_1hop_median_us": b["steady_state"]["tweak_1hop_us"]["median_us"],
                    "steady_ckdpub_2hop_median_us": b["steady_state"]["ckdpub_2hop_us"]["median_us"],
                }
                for p, b in cold_benches.items()
            },
            "frontier_c_segwit_15_agree": segwit_15_agree,
            "frontier_c_p2wsh_32b_agree": p2wsh_32b_agree,
        }

    summary = {
        "probe_sources_sha256": probe_sources_sha256,
        "lock_sha256": lock_sha256,
        "runtimes": runtime_summaries,
        "failures": all_failures,
        "passed": len(all_failures) == 0,
    }
    (args.output / "deepening-summary.json").write_text(json.dumps(summary, indent=2) + "\n")

    print("=== FRONTIER A: ECC Cold Bench (opcache.enable_cli=0) ===")
    print("Runtime | Provider  | Autoload(us) | Init(us) | FirstHop(us) | ColdPeak | TweakMed(us) | CKDpub2HopMed(us)")
    print("--------+-----------+--------------+----------+--------------+----------+--------------+------------------")
    for row in frontier_a_rows:
        print(f"{row[0]:<7} | {row[1]:<9} | {row[2]:<12} | {row[3]:<8} | {row[4]:<12} | {row[5]:<8} | {row[6]:<12} | {row[7]}")

    print("\n=== FRONTIER B: Tuupola Base58 PhpEncoder vs GmpEncoder ===")
    print("Runtime | Encoder    | All1_1ch  | All1_5ch  | All1_82ch | DecodeXpubMed(us) | EncodeP2PKHMed(us)")
    print("--------+------------+-----------+-----------+-----------+-------------------+-------------------")
    for row in frontier_b_rows:
        print(f"{row[0]:<7} | {row[1]:<10} | {row[2]:<9} | {row[3]:<9} | {row[4]:<9} | {row[5]:<17} | {row[6]}")

    print("\n=== FRONTIER C: SegWit Deepening (bitwasp vs cardano vs brooksyang) ===")
    print("Runtime | Candidate  | Mode                 | AllOK | Diag | Stderr | EncMed(us) | ColdPeak | License")
    print("--------+------------+----------------------+-------+------+--------+------------+----------+--------")
    for row in frontier_c_rows:
        print(f"{row[0]:<7} | {row[1]:<10} | {row[2]:<20} | {row[3]:<5} | {row[4]:<4} | {row[5]:<6} | {row[6]:<10} | {row[7]:<8} | {row[8]}")

    if all_failures:
        print("\nFAILURES:", file=sys.stderr)
        for f in all_failures:
            print(f"  - {f}", file=sys.stderr)
        return 1

    print("\nAll Issue #50 M05 Frontier A/B/C deepening checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
