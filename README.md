\# DevSecOps Firmware \& IoT Security Scan Pipeline



!\[AWS](https://img.shields.io/badge/AWS-232F3E?style=for-the-badge\&logo=amazon-aws\&logoColor=white)

!\[Terraform](https://img.shields.io/badge/Terraform-7B42BC?style=for-the-badge\&logo=terraform\&logoColor=white)

!\[Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge\&logo=python\&logoColor=white)

!\[SARIF](https://img.shields.io/badge/SARIF-2.1.0-0A0A0A?style=for-the-badge)

!\[CI/CD](https://img.shields.io/badge/GitHub\_Actions-2088FF?style=for-the-badge\&logo=github-actions\&logoColor=white)



An automated \*\*DevSecOps Firmware \& IoT Security Pipeline\*\*. Scans embedded binary images (`.bin`, `.pkg`), carves filesystem structures via \*\*Binwalk\*\*, audits root configurations with \*\*FwAnalyzer\*\*, inspects MIPS/ARM binaries using \*\*cwe\_checker\*\*, and aggregates vulnerability findings into \*\*OASIS SARIF 2.1.0\*\* reports.



\---



\## System Architecture



```mermaid

flowchart TD

&#x20;   subgraph Ingestion \["Firmware Ingestion Vault"]

&#x20;       DEV\[Firmware Build / Release] -->|Upload Binary| S3\[(S3 Vault + Object Lock)]

&#x20;       KMS\[AWS KMS Key] -.->|Server-Side Encryption| S3

&#x20;   end



&#x20;   subgraph Carving \["Filesystem Extraction"]

&#x20;       S3 -->|s3:ObjectCreated| FARGATE\[ECS Scanner Worker]

&#x20;       FARGATE -->|Binwalk Extraction| ROOTFS\[SquashFS / JFFS2 RootFS]

&#x20;   end



&#x20;   subgraph Auditing \["Static Vulnerability Engine"]

&#x20;       ROOTFS -->|Configuration Scan| FWANALYZER\[FwAnalyzer Auditor]

&#x20;       ROOTFS -->|ELF Memory Scan| CWE\[cwe\_checker Engine]

&#x20;   end



&#x20;   subgraph Ingest \["SARIF \& CI/CD Security Gate"]

&#x20;       FWANALYZER \& CWE -->|Aggregate Findings| SARIF\[SARIF 2.1.0 Aggregator]

&#x20;       SARIF -->|Upload Results| GITHUB\[GitHub Security Tab]

&#x20;   end





