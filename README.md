# DevSecOps Firmware \& IoT Security Scan Pipeline



![AWS](https://img.shields.io/badge/AWS-232F3E?style=for-the-badge\&logo=amazon-aws\&logoColor=white)

![Terraform](https://img.shields.io/badge/Terraform-7B42BC?style=for-the-badge\&logo=terraform\&logoColor=white)

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge\&logo=python\&logoColor=white)

![SARIF](https://img.shields.io/badge/SARIF-2.1.0-0A0A0A?style=for-the-badge)

![CI/CD](https://img.shields.io/badge/GitHub\_Actions-2088FF?style=for-the-badge\&logo=github-actions\&logoColor=white)



An automated **DevSecOps Firmware & IoT Security Pipeline**. Scans embedded binary images (`.bin`, `.pkg`), carves filesystem structures via **Binwalk**, audits root configurations with **FwAnalyzer**, inspects MIPS/ARM binaries using **cwe_checker**, and aggregates vulnerability findings into **OASIS SARIF 2.1.0** reports.



---



## System Architecture



```mermaid

flowchart TD

   subgraph Ingestion \["Firmware Ingestion Vault"]

       DEV\[Firmware Build / Release] -->|Upload Binary| S3\[(S3 Vault + Object Lock)]

       KMS\[AWS KMS Key] -.->|Server-Side Encryption| S3

   end



   subgraph Carving \["Filesystem Extraction"]

       S3 -->|s3:ObjectCreated| FARGATE\[ECS Scanner Worker]

       FARGATE -->|Binwalk Extraction| ROOTFS\[SquashFS / JFFS2 RootFS]

   end



   subgraph Auditing \["Static Vulnerability Engine"]

       ROOTFS -->|Configuration Scan| FWANALYZER\[FwAnalyzer Auditor]

       ROOTFS -->|ELF Memory Scan| CWE\[cwe\_checker Engine]

   end



   subgraph Ingest \["SARIF \& CI/CD Security Gate"]

       FWANALYZER \& CWE -->|Aggregate Findings| SARIF\[SARIF 2.1.0 Aggregator]

       SARIF -->|Upload Results| GITHUB\[GitHub Security Tab]

   end





