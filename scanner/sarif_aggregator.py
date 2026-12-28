#!/usr/bin/env python3
"""
SARIF 2.1.0 Aggregator Engine
Converts Binwalk, FwAnalyzer, and cwe_checker findings into standard SARIF format.
"""

import json
import sys
from datetime import datetime, timezone


def convert_to_sarif(fwanalyzer_results: dict, cwe_results: list) -> dict:
    """Normalizes tool findings into OASIS SARIF v2.1.0 JSON schema."""
    rules = []
    results = []

    # 1. Map FwAnalyzer Findings
    for idx, violation in enumerate(fwanalyzer_results.get("violations", [])):
        rule_id = f"FW-{violation.get('rule', 'CFG-001')}"
        rules.append({
            "id": rule_id,
            "shortDescription": {"text": violation.get("rule")},
            "fullDescription": {"text": violation.get("description")},
        })
        results.append({
            "ruleId": rule_id,
            "level": "error" if violation.get("severity") == "HIGH" else "warning",
            "message": {"text": violation.get("description")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": violation.get("path", "/etc/shadow")}
                }
            }],
        })

    # 2. Map cwe_checker Binary Findings
    for binary_res in cwe_results:
        binary_uri = binary_res.get("binary", "bin/unknown")
        for finding in binary_res.get("cwe_findings", []):
            cwe_id = finding.get("name", "CWE-121")
            rules.append({
                "id": cwe_id,
                "shortDescription": {"text": finding.get("name")},
                "fullDescription": {"text": finding.get("description")},
            })
            results.append({
                "ruleId": cwe_id,
                "level": "error",
                "message": {"text": f"{finding.get('description')} in {binary_uri}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": binary_uri}
                    }
                }],
            })

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "DevSecOps Firmware & IoT Security Scanner",
                    "informationUri": "https://example.com/firmware-scanner",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
    return sarif_doc


if __name__ == "__main__":
    sample_fwanalyzer = {
        "violations": [{
            "rule": "CheckDefaultRootPassword",
            "severity": "HIGH",
            "path": "etc/shadow",
            "description": "Hardcoded default root password hash detected.",
        }]
    }
    sample_cwe = [{
        "binary": "bin/busybox",
        "cwe_findings": [{
            "name": "CWE121",
            "description": "Stack-based buffer overflow in network packet parser.",
        }],
    }]
    sarif_output = convert_to_sarif(sample_fwanalyzer, sample_cwe)
    print(json.dumps(sarif_output, indent=2))
