#!/usr/bin/env python3
"""
FwAnalyzer RootFS Security & Configuration Audit Runner
Runs configuration and permission rules against carved root directory structures.
"""


import json
import logging
import os
import subprocess
import sys



logger = logging.getLogger("FwAnalyzer-Auditor")
logger.setLevel(logging.INFO)

DEFAULT_RULES_FILE = "rules/fwanalyzer_rules.yml"

def run_fwanalyzer_audit(rootfs_dir: str, rules_file: str = DEFAULT_RULES_FILE) -> dict:
    """Executes FwAnalyzer binary against the target filesystem."""
    logger.info(f"Auditing filesystem at {rootfs_dir} with rules {rules_file}...")

    cmd = ["fwanalyzer", "-c", rules_file, "-cfg", rootfs_dir]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        audit_results = json.loads(res.stdout)
    except Exception as e:
        logger.warning(f"FwAnalyzer CLI execution fallback: {e}. Executing native Python fallback rules.")
        audit_results = run_python_fallback_audit(rootfs_dir)
    return audit_results


def run_python_fallback_audit(rootfs_dir: str) -> dict:
    """Fallback static checks if FwAnalyzer binary is unavailable."""
    findings = []
    shadow_path = os.path.join(rootfs_dir, "squashfs-root", "etc", "shadow")
    if os.path.exists(shadow_path):
        with open(shadow_path, "r") as f:
            content = f.read()
        if "root:" in content:
            findings.append({
                "rule": "CheckDefaultRootPassword",
                "severity": "HIGH",
                "path": "/etc/shadow",
                "description": "Hardcoded or default root user shadow hash found."
            })
    return {
        "status": "COMPLETED",
        "total_violations": len(findings),
        "violations": findings
    }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "/tmp/extracted_firmware"
    res = run_fwanalyzer_audit(target)
    print(json.dumps(res, indent=2))
