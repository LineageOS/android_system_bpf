#!/usr/bin/env python3
import argparse
import csv
import os
import sys
import re

def get_policy_to_cluster_map(base_dir, soc_name):
    policies = set()
    csv_1d = os.path.join(base_dir, soc_name, "cpu_1d.csv")
    csv_2d = os.path.join(base_dir, soc_name, "cpu_2d.csv")

    if os.path.exists(csv_1d):
        with open(csv_1d, newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                policies.add(int(row['policy']))

    if os.path.exists(csv_2d):
        with open(csv_2d, newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                policies.add(int(row['policy']))

    sorted_pols = sorted(list(policies))
    return {pol: i for i, pol in enumerate(sorted_pols)}

def load_constants(header_path):
    constants = {}

    if not os.path.exists(header_path):
        raise FileNotFoundError(f"Wattson: Required header {header_path} not found")

    with open(header_path, "r") as f:
        for line in f:
            if line.startswith("#define"):
                parts = line.split(maxsplit=2)
                if len(parts) >= 3:
                    key = parts[1]
                    val_str = parts[2].strip("() \n\t\r")

                    # Try to parse as integer literal
                    try:
                        if val_str.startswith("0x"):
                            val = int(val_str, 16)
                        else:
                            val = int(val_str)
                        constants[key] = val
                        continue
                    except ValueError:
                        pass

                    # If it's a simple alphanumeric reference
                    if re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', val_str):
                        constants[key] = val_str
                        continue

                    # If it's a simple binary math expression: term1 op term2
                    math_match = re.match(r'^([a-zA-Z0-9_]+)\s*([\+\-\*])\s*([a-zA-Z0-9_]+)$', val_str)
                    if math_match:
                        constants[key] = (math_match.group(2), math_match.group(1), math_match.group(3))
                        continue

    # Iterative resolution pass
    resolved_something = True
    while resolved_something:
        resolved_something = False
        for key, value in list(constants.items()):
            if isinstance(value, str):
                if value in constants:
                    ref_val = constants[value]
                    if isinstance(ref_val, int):
                        constants[key] = ref_val
                        resolved_something = True
            elif isinstance(value, tuple):
                op, term1, term2 = value

                # Resolve term1
                val1 = None
                if term1.isdigit():
                    val1 = int(term1)
                elif term1 in constants and isinstance(constants[term1], int):
                    val1 = constants[term1]

                # Resolve term2
                val2 = None
                if term2.isdigit():
                    val2 = int(term2)
                elif term2 in constants and isinstance(constants[term2], int):
                    val2 = constants[term2]

                if val1 is not None and val2 is not None:
                    if op == '+':
                        constants[key] = val1 + val2
                    elif op == '-':
                        constants[key] = val1 - val2
                    elif op == '*':
                        constants[key] = val1 * val2
                    resolved_something = True

    # Essential required constants by the generator
    required_keys = [
        'TOTAL_LUT_ENTRIES',
        'MAX_FREQS_PER_POLICY',
        'CLUSTER_STRIDE',
        'FREQ_STRIDE',
        'NO_DEPENDENCY',
        'MAX_POLICIES',
        'MAX_POLICY_IDS',
        'DSU_CSV_POLICY',
        'DSU_POLICY_IDX'
    ]

    # Verify all required keys are resolved to integers
    for rkey in required_keys:
        if rkey not in constants or not isinstance(constants[rkey], int):
            # Check if there was an unresolved reference string
            ref_str = constants.get(rkey)
            if isinstance(ref_str, str):
                raise ValueError(f"Wattson: Cannot resolve constant {rkey} (references unresolved {ref_str})")
            else:
                raise ValueError(f"Wattson: Required constant {rkey} is missing or cannot be parsed")

    return constants

def parse_arguments():
    parser = argparse.ArgumentParser(description="Generate Rust power curves for Wattson.")
    parser.add_argument("inputs", nargs="+", help="All available curve CSV files from Perfetto")
    parser.add_argument("--out", required=True, help="Output Rust file path")
    return parser.parse_args()

def load_curves(base_dir, soc_name, constants, policy_to_cluster):
    TOTAL_LUT_ENTRIES = constants['TOTAL_LUT_ENTRIES']
    MAX_FREQS_PER_POLICY = constants['MAX_FREQS_PER_POLICY']
    CLUSTER_STRIDE = constants['CLUSTER_STRIDE']

    active_arr = [10000] * TOTAL_LUT_ENTRIES
    idle_arr = [1000] * TOTAL_LUT_ENTRIES

    no_dep = constants['NO_DEPENDENCY']
    dsu_policy = constants['DSU_POLICY_IDX']
    dsu_csv_policy = constants['DSU_CSV_POLICY']
    max_policies = constants['MAX_POLICIES']
    max_policy_ids = constants['MAX_POLICY_IDS']

    policy_dep_map = [no_dep] * max_policies

    csv_1d = os.path.join(base_dir, soc_name, "cpu_1d.csv")
    csv_2d = os.path.join(base_dir, soc_name, "cpu_2d.csv")

    policy_freqs = {}
    if os.path.exists(csv_1d):
        with open(csv_1d, newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                raw_policy = int(row['policy'])
                policy = policy_to_cluster.get(raw_policy, raw_policy)
                freq = int(row['freq_khz'])
                if policy not in policy_freqs:
                    policy_freqs[policy] = set()
                policy_freqs[policy].add(freq)

    if os.path.exists(csv_2d):
        with open(csv_2d, newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                raw_policy = int(row['policy'])
                policy = policy_to_cluster.get(raw_policy, raw_policy)
                freq = int(row['freq_khz'])
                raw_dep_policy = int(row['dep_policy'])
                dep_freq = int(row['dep_freq'])

                if raw_dep_policy == dsu_csv_policy:
                    dep_policy = dsu_policy
                else:
                    dep_policy = policy_to_cluster.get(raw_dep_policy, raw_dep_policy)

                if policy not in policy_freqs:
                    policy_freqs[policy] = set()
                policy_freqs[policy].add(freq)

                if dep_policy not in policy_freqs:
                    policy_freqs[dep_policy] = set()
                policy_freqs[dep_policy].add(dep_freq)

                if policy < max_policies:
                    policy_dep_map[policy] = dep_policy

    policy_freq_to_idx = {}
    num_freqs_arr = [0] * max_policy_ids
    freqs_khz_arr = [[0] * MAX_FREQS_PER_POLICY for _ in range(max_policy_ids)]

    for pol, freqs in policy_freqs.items():
        sorted_freqs = sorted(list(freqs))
        policy_freq_to_idx[pol] = {f: i for i, f in enumerate(sorted_freqs)}
        if pol != no_dep:
            idx = pol
            if idx < max_policy_ids:
                num_freqs_arr[idx] = len(sorted_freqs)
                for i, f in enumerate(sorted_freqs):
                    if i < MAX_FREQS_PER_POLICY:
                        freqs_khz_arr[idx][i] = f

    precomputed_base_arr = [[0] * MAX_FREQS_PER_POLICY for _ in range(max_policies)]
    for pol in range(max_policies):
        cluster_idx = pol
        for freq_idx in range(MAX_FREQS_PER_POLICY):
            precomputed_base_arr[pol][freq_idx] = cluster_idx * CLUSTER_STRIDE + freq_idx * MAX_FREQS_PER_POLICY

    # Populate active/idle curves using lut_index
    # 1D curves
    if os.path.exists(csv_1d):
        with open(csv_1d, newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                raw_policy = int(row['policy'])
                policy = policy_to_cluster.get(raw_policy, raw_policy)
                freq = int(row['freq_khz'])
                active = int(float(row['active']) * 1000)
                idle0 = int(float(row['idle0']) * 1000)

                freq_idx = policy_freq_to_idx[policy][freq]
                # For 1D, dep_idx is 0
                lut_idx = policy * CLUSTER_STRIDE + freq_idx * MAX_FREQS_PER_POLICY
                if lut_idx < TOTAL_LUT_ENTRIES:
                    active_arr[lut_idx] = active
                    idle_arr[lut_idx] = idle0

    # 2D curves
    if os.path.exists(csv_2d):
        with open(csv_2d, newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                raw_policy = int(row['policy'])
                policy = policy_to_cluster.get(raw_policy, raw_policy)
                freq = int(row['freq_khz'])
                raw_dep_policy = int(row['dep_policy'])
                dep_freq = int(row['dep_freq'])
                active = int(float(row['active']) * 1000)
                idle0 = int(float(row['idle0']) * 1000)

                if raw_dep_policy == dsu_csv_policy:
                    dep_policy = dsu_policy
                else:
                    dep_policy = policy_to_cluster.get(raw_dep_policy, raw_dep_policy)

                freq_map = policy_freq_to_idx.get(policy)
                dep_freq_map = policy_freq_to_idx.get(dep_policy)

                if freq_map is None:
                    sys.stderr.write(f"Warning: Policy {policy} not found in frequency map while processing 2D curve.\n")
                    continue
                if dep_freq_map is None:
                    sys.stderr.write(f"Warning: Dep_policy {dep_policy} not found in frequency map while processing 2D curve.\n")
                    continue

                freq_idx = freq_map.get(freq)
                dep_idx = dep_freq_map.get(dep_freq)

                if freq_idx is None:
                    sys.stderr.write(f"Warning: Frequency {freq} not found for policy {policy} in 2D curve. Skipping entry.\n")
                    continue
                if dep_idx is None:
                    sys.stderr.write(f"Warning: Dependent frequency {dep_freq} not found for dep_policy {dep_policy} in 2D curve. Skipping entry.\n")
                    continue

                lut_idx = policy * CLUSTER_STRIDE  + freq_idx * MAX_FREQS_PER_POLICY + dep_idx
                if lut_idx < TOTAL_LUT_ENTRIES:
                    active_arr[lut_idx] = active
                    idle_arr[lut_idx] = idle0

    return active_arr, idle_arr, policy_dep_map, num_freqs_arr, freqs_khz_arr, precomputed_base_arr

def main():
    args = parse_arguments()
    header_path = None
    for path in args.inputs:
        if path.endswith("bpf_wattson.h"):
            header_path = path
            break

    if not header_path:
        header_path = "system/bpfprogs/include/bpf_wattson.h"
        if not os.path.exists(header_path):
            script_dir = os.path.dirname(os.path.abspath(__file__))
            header_path = os.path.join(script_dir, "../../bpfprogs/include/bpf_wattson.h")

    constants = load_constants(header_path)
    TOTAL_LUT_ENTRIES = constants['TOTAL_LUT_ENTRIES']
    MAX_FREQS_PER_POLICY = constants['MAX_FREQS_PER_POLICY']

    soc_groups = {}
    for path in args.inputs:
        if not (path.endswith("cpu_1d.csv") or path.endswith("cpu_2d.csv")):
            continue
        parts = path.split(os.sep)
        if len(parts) < 2: continue
        soc_dir = parts[-2]
        soc_key = soc_dir
        if soc_key not in soc_groups:
            soc_groups[soc_key] = {"1d": None, "2d": None}

        if path.endswith("cpu_1d.csv"):
            soc_groups[soc_key]["1d"] = path
        elif path.endswith("cpu_2d.csv"):
            soc_groups[soc_key]["2d"] = path

    max_policies = constants['MAX_POLICIES']
    max_policy_ids = constants['MAX_POLICY_IDS']
    with open(args.out, "w") as out:
        out.write("// Autogenerated Wattson LUT structures contiguously packed\n")
        out.write("#[repr(C)]\n")
        out.write("#[derive(Clone, Copy)]\n")
        out.write("pub struct SocLut {\n")
        out.write(f"    pub active_curves: [u32; {TOTAL_LUT_ENTRIES}],\n")
        out.write(f"    pub idle_curves: [u32; {TOTAL_LUT_ENTRIES}],\n")
        out.write(f"    pub policy_dep_map: [i32; {max_policies}],\n")
        out.write(f"    pub num_freqs: [u32; {max_policy_ids}],\n")
        out.write(f"    pub freqs_khz: [[u32; {MAX_FREQS_PER_POLICY}]; {max_policy_ids}],\n")
        out.write(f"    pub precomputed_base: [[u32; {MAX_FREQS_PER_POLICY}]; {max_policies}],\n")
        out.write("    pub num_cpus_in_system: u32,\n")
        out.write("}\n\n")

        luts = []
        for soc_key, files in soc_groups.items():
            base_path = os.path.dirname(os.path.dirname(files["1d"] or files["2d"]))
            policy_to_cluster = get_policy_to_cluster_map(base_path, soc_key)


            active, idle, dep_map, num_freqs, freqs_khz, precomputed_base = load_curves(base_path, soc_key, constants, policy_to_cluster)
            lut_name = soc_key.upper().replace("-", "").replace("_", "") + "_LUT"
            luts.append((soc_key, lut_name))

            out.write(f"pub const {lut_name}: SocLut = SocLut {{\n")
            out.write(f"    active_curves: {active},\n")
            out.write(f"    idle_curves: {idle},\n")
            out.write(f"    policy_dep_map: {dep_map},\n")
            out.write(f"    num_freqs: {num_freqs},\n")
            out.write(f"    freqs_khz: {freqs_khz},\n")
            out.write(f"    precomputed_base: {precomputed_base},\n")
            out.write("    num_cpus_in_system: 0,\n")
            out.write("};\n\n")

        if not luts:
            sys.stderr.write("ERROR: No Wattson SoC power curves were provided as input.\n")
            sys.exit(1)

        out.write("pub fn get_lut(model: &str) -> Option<&'static SocLut> {\n")
        out.write("    match model {\n")
        for soc_key, lut_name in luts:
            match_key = re.sub(r'[^a-zA-Z0-9]', '', soc_key.lower())
            out.write(f'        "{match_key}" => Some(&{lut_name}),\n')
        out.write("        _ => None,\n")
        out.write("    }\n")
        out.write("}\n")

    return 0

if __name__ == "__main__":
    sys.exit(main())
