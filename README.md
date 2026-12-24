# Ialle Teixeira

Reverse engineering and C/C++ development, focused on Android and Windows internals, malware analysis and detection engineering.

Part of my work is finding and fixing bugs in open-source security tools ([merged pull requests](https://github.com/search?q=is%3Apr+author%3Adebugactiveprocess+is%3Amerged+-user%3Adebugactiveprocess&type=pullrequests)).

## Detection engineering

- VirusTotal/yara-x (Google): [29 merged pull requests](https://github.com/VirusTotal/yara-x/pulls?q=is%3Apr+author%3Adebugactiveprocess+is%3Amerged), including a fix for [rules that silently failed to match because the pattern search was skipped](https://github.com/VirusTotal/yara-x/pull/952), fixes in the regexp engine ([jumps at the pattern edges](https://github.com/VirusTotal/yara-x/pull/902), [jumps in wide patterns](https://github.com/VirusTotal/yara-x/pull/906)), [string parsing in the dex module](https://github.com/VirusTotal/yara-x/pull/885) and [a regexp cache shared across scanners](https://github.com/VirusTotal/yara-x/pull/665)
- splunk/security_content: [detections for agentic attack frameworks and out-of-band testing domains, with their lookups](https://github.com/splunk/security_content/pull/4481)
- NVIDIA/SkillSpector: [YARA signatures for the abuse of AI agent skills](https://github.com/NVIDIA/SkillSpector/pull/1)
- Athar-HQ/Athar: [rules that identify offensive tools, remote access and AI infrastructure](https://github.com/Athar-HQ/Athar/pulls?q=is%3Apr+author%3Adebugactiveprocess+is%3Amerged)

## Reverse engineering and threat intelligence

- MISP/misp-ghidra: [MISP matches inside Ghidra](https://github.com/MISP/misp-ghidra/pull/14), [export without the decompiled code](https://github.com/MISP/misp-ghidra/pull/20), plus [other fixes](https://github.com/MISP/misp-ghidra/pulls?q=is%3Apr+author%3Adebugactiveprocess+is%3Amerged)
- ev-flow/quark-engine: [handling of APKs with fake encryption flags](https://github.com/ev-flow/quark-engine/pull/1000)
- HuntDownProject: [HEDnsExtractor](https://github.com/HuntDownProject/HEDnsExtractor) and [KoodousFinder](https://github.com/HuntDownProject/KoodousFinder)

## Projects

- [TweetFeed Threat Intelligence](https://splunkbase.splunk.com/app/10945): Splunk app published on Splunkbase. Turns the indicators of compromise that the security community shares on X/Twitter into daily, weekly and monthly intelligence views.
- [MaldocTrace](https://github.com/debugactiveprocess/MaldocTrace): shows what a malicious document would do, without opening it. Emulates macros and scripts in a simulated Windows and reports the verdict, commands, payloads and IOCs. [Runs in the browser](https://debugactiveprocess.github.io/MaldocTrace/) too.
- [Matriz Brasileira de Fraudes Financeiras](https://github.com/debugactiveprocess/brazil-financial-fraud-framework): open knowledge base of the tactics and techniques used in financial fraud in Brazil.
- [splunk_hec](https://github.com/debugactiveprocess/duckdb-splunk-extension): DuckDB extension, accepted into the official [community extensions](https://duckdb.org/community_extensions/) repository. Sends the result of any query to the Splunk HTTP Event Collector with a single `COPY`, so the findings of a hunt done in DuckDB land in the SIEM with their own time, host and fields. `INSTALL splunk_hec FROM community;`
- [Threat hunting with DuckDB](https://github.com/debugactiveprocess/threat-hunting-duckdb): slides, queries and synthetic data from the talk at 307c / Blue Team Village 2026 (in Portuguese).

## Writing

On the official YARA-X blog:

- [Hunting Android malware with the DEX module in YARA-X](https://virustotal.github.io/yara-x/blog/hunting-android-malware-with-the-dex-module-in-yara-x/)
- [What YARA-X assumes about its inputs](https://virustotal.github.io/yara-x/blog/what-yara-x-assumes-about-its-inputs/)

On my [notes blog](https://debugactiveprocess.github.io/notes/):

- [Finding correctness bugs in a regexp engine I did not write](https://debugactiveprocess.github.io/notes/Differential-Testing-a-Regexp-Engine.html)
- [Reverse engineering Kestrel, a Linux proxy and DDoS bot](https://debugactiveprocess.github.io/notes/Reverse-Engineering-Kestrel-Linux-Bot.html)
- [How two Android bankers stop static analysis before it starts](https://debugactiveprocess.github.io/notes/Android-APK-Anti-Analysis-Parser-Gaps.html)
- [What clean and packed samples say about section entropy](https://debugactiveprocess.github.io/notes/Packer-Detection-With-Section-Entropy.html)
- [Rules that die in silence: eight habits from the mistakes in 80,000 public YARA rules](https://debugactiveprocess.github.io/notes/YARA-Rules-That-Die-in-Silence.html)
- [From DuckDB to Splunk in one COPY: writing a DuckDB extension for the HTTP Event Collector](https://debugactiveprocess.github.io/notes/DuckDB-to-Splunk-in-One-COPY.html)

More on the [notes blog](https://debugactiveprocess.github.io/notes/) and on [Medium](https://debugactiveprocess.medium.com/).

## Academic papers

In Portuguese.

- [Ocultar o real, mostrar o falso: dissimulação cibernética como contrainteligência ativa na prevenção a fraudes digitais](https://doi.org/10.36238/2359-5787.2026.v12n68.029). Revista Acadêmica Online, 2026
- [Da análise à execução: protocolo de contrainteligência cibernética para equipes de tecnologia](https://doi.org/10.36238/2359-5787.2026.v12n65.2434). Revista Acadêmica Online, 2026
- [Contrainteligência cibernética na prevenção de fraudes digitais: antecipação de comportamentos e proteção do conhecimento defensivo](https://doi.org/10.51891/rease.v12i9.30426). REASE, 2026
- [Práticas de segurança no desenvolvimento com o uso de metodologias ágeis](https://doi.org/10.51891/rease.v10i3.13166). REASE, 2024
- [LGPD e a sua vigência no Brasil](https://doi.org/10.51891/rease.v9i6.10136). REASE, 2023

## Contact

[LinkedIn](https://www.linkedin.com/in/ialle-teixeira-6a2299451/) · [Notes](https://debugactiveprocess.github.io/notes/) · [Medium](https://debugactiveprocess.medium.com/)
