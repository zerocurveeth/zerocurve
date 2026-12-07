#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST="${REPO_ROOT}/REPRODUCIBLE_BUILD_MANIFEST.json"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required to verify REPRODUCIBLE_BUILD_MANIFEST.json" >&2
  exit 1
fi

if [[ ! -f "${MANIFEST}" ]]; then
  echo "ERROR: Manifest not found at ${MANIFEST}" >&2
  exit 1
fi

exec python3 - "${REPO_ROOT}" "${MANIFEST}" <<'PY'
import hashlib
import json
import os
import re
import struct
import sys

repo_root = sys.argv[1]
manifest_path = sys.argv[2]

with open(manifest_path, "r", encoding="utf-8") as f:
    manifest = json.load(f)

failures = []
passed = 0


def check(label: str, ok: bool, detail: str = "") -> None:
    global passed
    status = "PASS" if ok else "FAIL"
    suffix = f" ({detail})" if detail else ""
    print(f"[{status}] {label}{suffix}")
    if ok:
        passed += 1
    else:
        failures.append(f"{label}{suffix}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> tuple[int, str]:
    with open(path, "rb") as fh:
        data = fh.read()
    return len(data), sha256_bytes(data)


def hex_to_bytes(hex_str: str) -> bytes:
    if hex_str.startswith("0x"):
        hex_str = hex_str[2:]
    return bytes.fromhex(hex_str)


print(
    f"ZeroCurve Reproducible Build Verification "
    f"({manifest['release']} / {manifest['profile']})"
)
print(f"Manifest: {os.path.relpath(manifest_path, repo_root)}")
print("-" * 78)

# 1. Toolchain & Foundry pin configuration checks
rust_tc_cfg = manifest["toolchain"]["rust"]
rust_tc_path = os.path.join(repo_root, rust_tc_cfg["toolchain_file"])
if os.path.isfile(rust_tc_path):
    tc_text = open(rust_tc_path, "r", encoding="utf-8").read()
    ch_ok = f'channel = "{rust_tc_cfg["channel"]}"' in tc_text
    pr_ok = f'profile = "{rust_tc_cfg["profile"]}"' in tc_text
    tg_ok = all(f'"{t}"' in tc_text for t in rust_tc_cfg["targets"])
    check(
        "rust-toolchain.toml pins",
        ch_ok and pr_ok and tg_ok,
        f"channel={rust_tc_cfg['channel']}, profile={rust_tc_cfg['profile']}, targets={rust_tc_cfg['targets']}",
    )
else:
    check("rust-toolchain.toml present", False, f"missing {rust_tc_cfg['toolchain_file']}")

solc_cfg = manifest["toolchain"]["solc"]
foundry_toml_path = os.path.join(repo_root, solc_cfg["config_path"])
if os.path.isfile(foundry_toml_path):
    ft_text = open(foundry_toml_path, "r", encoding="utf-8").read()
    f_ok = (
        f'solc = "{solc_cfg["version"]}"' in ft_text
        and f'optimizer = {str(solc_cfg["optimizer"]).lower()}' in ft_text
        and f'optimizer_runs = {solc_cfg["optimizer_runs"]}' in ft_text
        and f'via_ir = {str(solc_cfg["via_ir"]).lower()}' in ft_text
        and f'evm_version = "{solc_cfg["evm_version"]}"' in ft_text
    )
    check(
        "contracts/foundry.toml compiler pins",
        f_ok,
        f"solc={solc_cfg['version']}, via_ir={solc_cfg['via_ir']}, runs={solc_cfg['optimizer_runs']}, evm={solc_cfg['evm_version']}",
    )
else:
    check("contracts/foundry.toml present", False, f"missing {solc_cfg['config_path']}")

# 2. Solidity compiled bytecode artifacts (creation + runtime lengths & SHA-256)
for name, spec in manifest["solidity_artifacts"].items():
    art_path = os.path.join(repo_root, spec["artifact_path"])
    if not os.path.isfile(art_path):
        check(
            f"Solidity {name} artifact exists",
            False,
            f"missing {spec['artifact_path']} (run: cd contracts && forge build)",
        )
        continue

    with open(art_path, "r", encoding="utf-8") as fh:
        art = json.load(fh)

    meta = art.get("metadata", {})
    if isinstance(meta, str):
        meta = json.loads(meta)
    compiler_ver = meta.get("compiler", {}).get("version")
    settings = meta.get("settings", {})
    meta_ok = (
        compiler_ver == solc_cfg["commit"]
        and settings.get("evmVersion") == solc_cfg["evm_version"]
        and settings.get("viaIR") is solc_cfg["via_ir"]
        and settings.get("optimizer", {}).get("enabled") is solc_cfg["optimizer"]
        and settings.get("optimizer", {}).get("runs") == solc_cfg["optimizer_runs"]
    )
    check(
        f"Solidity {name} compiler metadata",
        meta_ok,
        f"solc={compiler_ver}, evm={settings.get('evmVersion')}, viaIR={settings.get('viaIR')}",
    )

    creation_bytes = hex_to_bytes(art["bytecode"]["object"])
    runtime_bytes = hex_to_bytes(art["deployedBytecode"]["object"])
    creation_len = len(creation_bytes)
    runtime_len = len(runtime_bytes)
    creation_sha = sha256_bytes(creation_bytes)
    runtime_sha = sha256_bytes(runtime_bytes)

    check(
        f"Solidity {name} creation bytecode length",
        creation_len == spec["creation_bytecode_bytes"],
        f"got {creation_len} B, expected {spec['creation_bytecode_bytes']} B",
    )
    check(
        f"Solidity {name} creation bytecode SHA-256",
        creation_sha == spec["creation_bytecode_sha256"],
        f"sha256={creation_sha[:16]}...",
    )
    check(
        f"Solidity {name} runtime bytecode length",
        runtime_len == spec["runtime_bytecode_bytes"],
        f"got {runtime_len} B, expected {spec['runtime_bytecode_bytes']} B",
    )
    check(
        f"Solidity {name} runtime bytecode SHA-256",
        runtime_sha == spec["runtime_bytecode_sha256"],
        f"sha256={runtime_sha[:16]}...",
    )

# 3. WASM artifacts & byte-for-byte parity between source Node build and vendored relayer WASM
wasm_data = {}
for key, spec in manifest["wasm_artifacts"].items():
    wpath = os.path.join(repo_root, spec["path"])
    if not os.path.isfile(wpath):
        check(
            f"WASM {key} artifact exists",
            False,
            f"missing {spec['path']}",
        )
        continue
    raw = open(wpath, "rb").read()
    wasm_data[spec["path"]] = raw
    wlen = len(raw)
    wsha = sha256_bytes(raw)
    check(
        f"WASM {key} size ({spec['path']})",
        wlen == spec["bytes"],
        f"got {wlen} B, expected {spec['bytes']} B",
    )
    check(
        f"WASM {key} SHA-256 ({spec['path']})",
        wsha == spec["sha256"],
        f"sha256={wsha[:16]}...",
    )

node_path = manifest["wasm_artifacts"]["node"]["path"]
vendored_path = manifest["wasm_artifacts"]["relayer_vendored_node"]["path"]
if node_path in wasm_data and vendored_path in wasm_data:
    check(
        "WASM byte-for-byte parity (pkg-node == relayer/vendor)",
        wasm_data[node_path] == wasm_data[vendored_path],
        f"{len(wasm_data[node_path])} B identical",
    )
else:
    check(
        "WASM byte-for-byte parity (pkg-node == relayer/vendor)",
        False,
        "one or both WASM artifacts missing",
    )

# 4. Poseidon2-KoalaBear16 round-constant table provenance & cross-language parity
p2_spec = manifest["poseidon2_koalabear16_kat_provenance"]["round_constant_tables"]


def parse_rs_array(src: str, name: str) -> list[int]:
    m = re.search(rf"pub const {name}:[^=]+=\s*\[(.*?)\];", src, re.S)
    if not m:
        raise ValueError(f"Missing Rust constant {name}")
    return [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m.group(1))]


def parse_sol_rcs(src: str) -> tuple[list[int], list[int], list[int]]:
    def get_const(cname: str) -> int:
        m = re.search(rf"uint256 private constant {cname}\s*=\s*(0x[0-9a-fA-F]+);", src)
        if not m:
            raise ValueError(f"Missing Solidity constant {cname}")
        return int(m.group(1), 16)

    def unpack(val: int, count: int = 8) -> list[int]:
        return [(val >> (32 * i)) & 0xFFFFFFFF for i in range(count)]

    rc_init = []
    for r in range(4):
        rc_init.extend(unpack(get_const(f"RC_INIT_{r}_LO")))
        rc_init.extend(unpack(get_const(f"RC_INIT_{r}_HI")))
    rc_final = []
    for r in range(4):
        rc_final.extend(unpack(get_const(f"RC_FINAL_{r}_LO")))
        rc_final.extend(unpack(get_const(f"RC_FINAL_{r}_HI")))
    rc_int = (
        unpack(get_const("RC_INT_0"), 8)
        + unpack(get_const("RC_INT_1"), 8)
        + unpack(get_const("RC_INT_2"), 4)
    )
    return rc_init, rc_int, rc_final


def sha_u32_be(vals: list[int]) -> str:
    return sha256_bytes(b"".join(struct.pack(">I", v) for v in vals))


def sha_u32_le(vals: list[int]) -> str:
    return sha256_bytes(b"".join(struct.pack("<I", v) for v in vals))


rs_path = os.path.join(repo_root, p2_spec["source_files"]["prover_zk"]["path"])
sol_pool_path = os.path.join(repo_root, p2_spec["source_files"]["solidity_pool"]["path"])
sol_air_path = os.path.join(repo_root, p2_spec["source_files"]["solidity_air"]["path"])

rs_src = open(rs_path, "r", encoding="utf-8").read()
sol_pool_src = open(sol_pool_path, "r", encoding="utf-8").read()
sol_air_src = open(sol_air_path, "r", encoding="utf-8").read()

rs_init = parse_rs_array(rs_src, "RC_INIT")
rs_int = parse_rs_array(rs_src, "RC_INT")
rs_final = parse_rs_array(rs_src, "RC_FINAL")

pool_init, pool_int, pool_final = parse_sol_rcs(sol_pool_src)
air_init, air_int, air_final = parse_sol_rcs(sol_air_src)

tables_equal = (
    rs_init == pool_init == air_init
    and rs_int == pool_int == air_int
    and rs_final == pool_final == air_final
    and len(rs_init) == p2_spec["rc_init_count"]
    and len(rs_int) == p2_spec["rc_int_count"]
    and len(rs_final) == p2_spec["rc_final_count"]
)
check(
    "Poseidon2-KoalaBear16 round constants parity (Rust == Pool.sol == Air.sol)",
    tables_equal,
    f"{len(rs_init) + len(rs_int) + len(rs_final)} constants",
)

comb = rs_init + rs_int + rs_final
check(
    "Poseidon2 RC_INIT SHA-256 (64 u32 BE)",
    sha_u32_be(rs_init) == p2_spec["rc_init_sha256_u32_be"],
    f"sha256={sha_u32_be(rs_init)[:16]}...",
)
check(
    "Poseidon2 RC_INT SHA-256 (20 u32 BE)",
    sha_u32_be(rs_int) == p2_spec["rc_int_sha256_u32_be"],
    f"sha256={sha_u32_be(rs_int)[:16]}...",
)
check(
    "Poseidon2 RC_FINAL SHA-256 (64 u32 BE)",
    sha_u32_be(rs_final) == p2_spec["rc_final_sha256_u32_be"],
    f"sha256={sha_u32_be(rs_final)[:16]}...",
)
check(
    "Poseidon2 combined round constants SHA-256 (148 u32 BE & LE)",
    sha_u32_be(comb) == p2_spec["combined_sha256_u32_be"]
    and sha_u32_le(comb) == p2_spec["combined_sha256_u32_le"],
    f"be={sha_u32_be(comb)[:16]}...",
)

for label, fspec in p2_spec["source_files"].items():
    fpath = os.path.join(repo_root, fspec["path"])
    _, fsha = sha256_file(fpath)
    check(
        f"Poseidon2 source SHA-256 ({fspec['path']})",
        fsha == fspec["file_sha256"],
        f"sha256={fsha[:16]}...",
    )

print("-" * 78)
total = passed + len(failures)
if failures:
    print(f"RESULT: FAIL ({passed}/{total} passed, {len(failures)} failed)")
    for item in failures:
        print(f"  - {item}")
    sys.exit(1)

print(f"RESULT: PASS ({passed}/{total} checks verified 100%)")
sys.exit(0)
PY
