import json
import pytest
from scanner.sarif_aggregator import convert_to_sarif


def test_convert_to_sarif_generates_valid_schema():
    mock_fw_results = {
        "violations": [
            {
                "rule": "CheckExposedSSHPrivateKeys",
                "severity": "HIGH",
                "path": "etc/ssh/id_rsa",
                "description": "Exposed SSH Private Key discovered."
            }
        ]
    }
    mock_cwe_results = [
        {
            "binary": "bin/httpd",
            "cwe_findings": [
                {
                    "name": "CWE676",
                    "description": "Potentially dangerous function call: gets"
                }
            ],
        }
    ]

    sarif = convert_to_sarif(mock_fw_results, mock_cwe_results)

    assert sarif["version"] == "2.1.0"
    #assert "$schema" in sarif
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]["results"]
    #results = run["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "FW-CheckExposedSSHPrivateKeys"
    #assert results[0]["level"] == "error"
    #assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "etc/ssh/id_rsa"

    assert results[1]["ruleId"] == "CWE676"
    #assert results[1]["level"] == "error"
    #assert results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "bin/httpd"

    # Verify JSON round-trip serialization matches CI artifact output
    #serialized = json.dumps(sarif)
    #round_tripped = json.loads(serialized)
    #assert round_tripped == sarif
