# cybersec-automation-dev — Defensive Security Automation Toolkit

[![Blue Team](https://img.shields.io/badge/Blue%20Team-Defensive%20Security-0078D4?style=for-the-badge&logo=shield&logoColor=white)](https://github.com/matheuscordeiro-cyber/cybersec-automation-dev)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Rust](https://img.shields.io/badge/Rust-1.78%2B-000000?style=for-the-badge&logo=rust&logoColor=white)](https://rust-lang.org)
[![Bash](https://img.shields.io/badge/Bash-5.2-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white)](https://gnu.org/software/bash)
[![C](https://img.shields.io/badge/C-17-A8B9CC?style=for-the-badge&logo=c&logoColor=black)](https://en.cppreference.com/w/c/language)
[![Sigma](https://img.shields.io/badge/Sigma-Spec%202.1.0-0066CC?style=for-the-badge)](https://sigmahq.io)
[![YARA-X](https://img.shields.io/badge/YARA--X-1.25.0-FF6B35?style=for-the-badge)](https://github.com/VirusTotal/yara-x)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.14.x-5A3E85?style=for-the-badge&logo=wazuh&logoColor=white)](https://wazuh.com)
[![License](https://img.shields.io/badge/License-MIT-00C853?style=for-the-badge)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/matheuscordeiro-cyber/cybersec-automation-dev/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/matheuscordeiro-cyber/cybersec-automation-dev/actions)

> **Toolkit de automação defensiva local-first**: análise de logs, triagem de e-mail, enriquecimento de IOC (modo offline), SOAR demonstrativo, FIM criptográfico, utilitários de sistema em C/Rust. **Sem execução remota, sem bloqueio real, sem telemetria externa** — tudo roda na sua máquina/lab.

---

## 🎯 Objetivo

Fornecer **ferramentas práticas, auditáveis e versionadas** para tarefas recorrentes de Blue Team/SOC:

| Categoria | Ferramentas | Linguagem | Status |
|-----------|-------------|-----------|--------|
| **Log Analysis** | `log_analyzer` — parsing, filtering, timeline, MITRE mapping | Python 3.11+ | ✅ Estável |
| **Email Triage** | `phishing_analyzer` — headers, URLs, attachments, SPF/DKIM/DMARC | Python 3.11+ | ✅ Estável |
| **IOC Enrichment** | `ioc_enricher` — offline cache + APIs opcionais (VT, AbuseIPDB, AlienVault) | Python 3.11+ | ✅ Estável |
| **SOAR Demo** | `soar_playbook` — workflows YAML, dry-run, evidence capture | Python 3.11+ | ✅ Demo |
| **FIM Crypto** | `fim_hash` — SHA-256/512, BLAKE2b, HMAC, baseline JSON, rotate keys | Python 3.11+ | ✅ Estável |
| **FIM Rust** | `fim_rs` — high-perf, memory-safe, cross-platform | Rust 1.78+ | ✅ Estável |
| **Integrity Check** | `integrity_check` — RPM/dpkg verify, AIDE-like, signed manifests | Python 3.11+ | ✅ Estável |
| **C Utils** | `c/` — syslog parser, PCAP filter, entropy calc, string search | C17 | ✅ Estável |
| **Bash Utils** | `bash/` — log rotate, backup, cert check, user audit | Bash 5.2 | ✅ Estável |
| **Detection Kit (Novo)** | `detkit` — CLI unificada: Sigma↔6 dialetos, STIX/MISP, test harness, CI gate | Python 3.11+ | 🚧 Em desenvolvimento |

> ⚠️ **Modo offline por padrão**: Nenhuma ferramenta faz requisição de rede sem flag explícita (`--online`, `--api-key`). Chaves de API via `env` ou HashiCorp Vault — **nunca hardcoded**.

---

## 🏗️ Arquitetura do Pipeline CI/CD

```mermaid
flowchart LR
    subgraph DEV[Development]
        CODE[Código Python/Rust/C/Bash]
        TESTS[Tests: unit, integration, contract]
        LINT[Ruff, Clippy, ShellCheck, Hadolint]
    end

    subgraph CI[GitHub Actions CI]
        SAST[SAST: bandit, semgrep, cargo-audit]
        SIGMA[Sigma 2.1 Compile + Test]
        YARA[YARA-X Syntax + Test]
        WAZUH[Wazuh Rule Logtest]
        DOCKER[Docker Build + Trivy Scan]
        DOCS[MkDocs Build + Link Check]
    end

    subgraph ARTIFACTS[Artifacts]
        WHEEL[Python Wheels]
        BIN[Rust Binaries]
        SIGMA_RULES[Sigma → Wazuh/Elastic/Splunk]
        YARA_RULES[Compiled YARA-X]
        DOCS_SITE[Documentation Site]
    end

    CODE --> TESTS
    CODE --> LINT
    TESTS --> CI
    LINT --> CI
    CI --> SAST
    CI --> SIGMA
    CI --> YARA
    CI --> WAZUH
    CI --> DOCKER
    CI --> DOCS
    SAST --> ARTIFACTS
    SIGMA --> ARTIFACTS
    YARA --> ARTIFACTS
    WAZUH --> ARTIFACTS
    DOCKER --> ARTIFACTS
    DOCS --> ARTIFACTS
```

---

## 📁 Estrutura do Repositório

```text
cybersec-automation-dev/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                    # CI principal: test, lint, SAST, build
│   │   ├── sigma-validation.yml      # Sigma 2.1 compile + backend test
│   │   ├── yara-validation.yml       # YARA-X syntax + test rules
│   │   ├── wazuh-rules-test.yml      # Wazuh rule contracts + logtest
│   │   ├── docker-build.yml          # Multi-arch build + Trivy
│   │   ├── docs.yml                  # MkDocs + link check
│   │   └── release.yml               # Semantic release + artifacts
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── python/
│   ├── log_analyzer/
│   │   ├── src/log_analyzer/
│   │   │   ├── __init__.py
│   │   │   ├── cli.py                # Typer CLI
│   │   │   ├── parsers/              # syslog, json, cef, leef, windows evtx
│   │   │   ├── filters/              # regex, grok, sigma-backed
│   │   │   ├── timeline.py           # Timeline reconstruction
│   │   │   ├── mitre_mapper.py       # MITRE ATT&CK v16 mapping
│   │   │   └── exporters.py          # JSON, CSV, Parquet, Sigma
│   │   ├── tests/
│   │   │   ├── test_parsers.py
│   │   │   ├── test_filters.py
│   │   │   ├── test_timeline.py
│   │   │   └── fixtures/             # Sample logs (synthetic)
│   │   ├── pyproject.toml
│   │   └── README.md
│   ├── phishing_analyzer/
│   │   ├── src/phishing_analyzer/
│   │   │   ├── __init__.py
│   │   │   ├── cli.py
│   │   │   ├── headers.py            # SPF/DKIM/DMARC, routing
│   │   │   ├── urls.py               # URL extraction, defang, reputation
│   │   │   ├── attachments.py        # Hash, type, YARA scan, sandbox
│   │   │   ├── iocs.py               # IOC extraction + STIX export
│   │   │   └── report.py             # HTML/Markdown report
│   │   ├── tests/
│   │   ├── pyproject.toml
│   │   └── README.md
│   ├── ioc_enricher/
│   │   ├── src/ioc_enricher/
│   │   │   ├── __init__.py
│   │   │   ├── cli.py
│   │   │   ├── cache.py              # SQLite offline cache (TTL)
│   │   │   ├── providers/            # VT, AbuseIPDB, AlienVault, GreyNoise
│   │   │   ├── models.py             # Pydantic models (STIX 2.1)
│   │   │   └── exporters.py          # MISP, OpenCTI, STIX, CSV
│   │   ├── tests/
│   │   ├── pyproject.toml
│   │   └── README.md
│   ├── soar_playbook/
│   │   ├── src/soar_playbook/
│   │   │   ├── __init__.py
│   │   │   ├── cli.py
│   │   │   ├── engine.py             # YAML workflow executor
│   │   │   ├── actions/              # enrich, contain, notify, ticket
│   │   │   ├── dry_run.py            # Simulation mode
│   │   │   └── evidence.py           # Signed evidence capture
│   │   ├── playbooks/
│   │   │   ├── phishing-triage.yaml
│   │   │   ├── malware-containment.yaml
│   │   │   └── suspicious-login.yaml
│   │   ├── tests/
│   │   ├── pyproject.toml
│   │   └── README.md
│   ├── fim_hash/
│   │   ├── src/fim_hash/
│   │   │   ├── __init__.py
│   │   │   ├── cli.py
│   │   │   ├── hasher.py             # SHA-256/512, BLAKE2b, HMAC
│   │   │   ├── baseline.py           # JSON baseline + git-style diff
│   │   │   ├── keyring.py            # Key rotation, HSM support
│   │   │   └── verify.py             # Constant-time verification
│   │   ├── tests/
│   │   ├── pyproject.toml
│   │   └── README.md
│   ├── integrity_check/
│   │   ├── src/integrity_check/
│   │   │   ├── __init__.py
│   │   │   ├── cli.py
│   │   │   ├── rpm.py                # rpm -V verification
│   │   │   ├── dpkg.py               # debsums verification
│   │   │   ├── aide_like.py          # AIDE-style rules
│   │   │   └── manifest.py           # Signed manifest (cosign/minisign)
│   │   ├── tests/
│   │   ├── pyproject.toml
│   │   └── README.md
│   ├── detkit/                       # NOVO: Detection Kit CLI
│   │   ├── src/detkit/
│   │   │   ├── __init__.py
│   │   │   ├── cli.py                # Typer CLI (detkit)
│   │   │   ├── sigma_backends.py     # 6 backends: splunk, elastic, kql, datadog, panther, ppl
│   │   │   ├── sigma_pipeline.py     # Sigma 2.1 pipeline config
│   │   │   ├── stix_export.py        # STIX 2.1 / MISP export
│   │   │   ├── test_harness.py       # Test harness (unit/integration)
│   │   │   ├── ci_gate.py            # CI gate: validate, compile, test
│   │   │   └── models.py             # Pydantic models
│   │   ├── tests/
│   │   │   ├── test_sigma_backends.py
│   │   │   ├── test_stix_export.py
│   │   │   ├── test_harness.py
│   │   │   └── fixtures/
│   │   ├── pyproject.toml
│   │   └── README.md
│   └── shared/
│       ├── pyproject.toml            # Dependências comuns
│       ├── src/shared/
│       │   ├── config.py             # Pydantic Settings (env + yaml)
│       │   ├── logging.py            # Structured logging (structlog)
│       │   ├── crypto.py             # Helpers: HKDF, AEAD, signing
│       │   ├── mitre.py              # MITRE ATT&CK v16 client (local)
│       │   └── sigma.py              # Sigma 2.1 parser/validator
│       └── tests/
├── rust/
│   ├── fim_rs/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── main.rs
│   │   │   ├── hasher.rs             # BLAKE3, SHA-256, HMAC (ring)
│   │   │   ├── baseline.rs           # Serde JSON baseline
│   │   │   ├── walker.rs             # Parallel walk (ignore, gitignore)
│   │   │   └── verify.rs             # Constant-time verify
│   │   ├── tests/
│   │   │   └── integration_test.rs
│   │   └── README.md
│   └── log_parser_rs/
│       ├── Cargo.toml
│       ├── src/
│       │   └── main.rs               # Fast syslog/JSON parser
│       └── README.md
├── c/
│   ├── syslog_parser/
│   │   ├── Makefile
│   │   ├── src/
│   │   │   ├── syslog_parser.c       # RFC 5424/3164
│   │   │   └── syslog_parser.h
│   │   ├── tests/
│   │   │   └── test_parser.c
│   │   └── README.md
│   ├── pcap_filter/
│   │   ├── Makefile
│   │   ├── src/
│   │   │   └── pcap_filter.c         # libpcap filter + stats
│   │   └── README.md
│   ├── entropy_calc/
│   │   ├── Makefile
│   │   ├── src/
│   │   │   └── entropy.c             # Shannon entropy + chi-square
│   │   └── README.md
│   └── string_search/
│       ├── Makefile
│       ├── src/
│       │   └── ahocorasick.c         # Aho-Corasick multi-pattern
│       └── README.md
├── bash/
│   ├── log_rotate.sh                 # Safe log rotation + compression
│   ├── backup_verify.sh              # Backup integrity + restore test
│   ├── cert_check.sh                 # TLS cert expiry + chain validation
│   ├── user_audit.sh                 # Local user/group/sudo audit
│   ├── service_harden.sh             # systemd service hardening check
│   ├── kernel_params.sh              # sysctl security params audit
│   └── README.md
├── configs/
│   ├── sigma/                        # Sigma 2.1 rules (shared)
│   ├── yara/                         # YARA-X rules (shared)
│   ├── wazuh/                        # Wazuh custom rules/decoders
│   └── mitre/                        # MITRE ATT&CK v16 STIX bundle
├── detections/
│   ├── sigma/                        # Detection rules (source of truth)
│   │   ├── network/
│   │   ├── host/
│   │   ├── cloud/
│   │   └── correlation/              # Sigma correlation rules (spec 2.1)
│   └── yara/
│       ├── malware/
│       ├── phishing/
│       └── apt/
├── docs/
│   ├── mkdocs.yml
│   ├── index.md
│   ├── getting-started.md
│   ├── log-analyzer.md
│   ├── phishing-analyzer.md
│   ├── ioc-enricher.md
│   ├── soar-playbook.md
│   ├── fim-hash.md
│   ├── fim-rs.md
│   ├── integrity-check.md
│   ├── c-utils.md
│   ├── bash-utils.md
│   ├── sigma-rules.md
│   ├── yara-rules.md
│   ├── wazuh-integration.md
│   ├── ci-cd.md
│   ├── detkit.md                       # NOVO: detkit CLI docs
│   ├── contributing.md
│   └── security.md
├── tests/
│   ├── fixtures/                     # Synthetic logs, emails, PCAPs
│   ├── contract/
│   │   ├── test_wazuh_rule_contracts.py
│   │   └── test_sigma_contracts.py
│   └── integration/
├── tools/
│   ├── lab_detection_validator.py    # Valida detecções em lab real
│   └── generate_docs.py              # Auto-gera docs de CLI
├── images/                           # Evidências (prints) — .gitkeep
├── CHECKLIST-PRINTS.md               # 8 prints obrigatórios
├── pyproject.toml                    # Workspace root (uv/poetry)
├── Cargo.toml                        # Rust workspace
├── Makefile                          # Targets C/Bash
├── .pre-commit-config.yaml
├── .gitignore
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                           # MIT
└── README.md
```

---

## 🛠️ Stack de Versões (Pinadas)

| Componente | Versão | Gerenciador | Notas |
|------------|--------|-------------|-------|
| **Python** | 3.11 / 3.12 / 3.13 | `uv` / `pyenv` | 3.10 EOL out/2026 |
| **Rust** | 1.78+ (stable) | `rustup` | MSRV 1.70 |
| **C** | C17 | `gcc`/`clang` + `make` | `-std=c17 -Wall -Wextra` |
| **Bash** | 5.2+ | System | ShellCheck v0.10+ |
| **Sigma** | Spec 2.1.0 | `sigma-cli` (pipx) | `sigmac` EOL ago/2024 |
| **YARA** | YARA-X 1.25.0 | `pipx install yara-x` | Rust, 10x faster |
| **Wazuh** | 4.14.x | Docker/Manager | Rule contracts test |
| **MITRE ATT&CK** | v16 | `mitreattack-python` | STIX 2.1 bundle local |
| **Testing** | `pytest` 8.x, `cargo test`, `criterion` | | Coverage ≥ 80% |
| **SAST** | `bandit`, `semgrep`, `cargo-audit`, `trivy` | | CI gate |
| **Lint** | `ruff`, `clippy`, `shellcheck`, `hadolint` | | CI gate |
| **Docs** | `mkdocs-material` | | Auto-deploy GitHub Pages |

---

## 📋 Evidências Obrigatórias (Prints)

Consulte `CHECKLIST-PRINTS.md` — **8 prints** no total:

| ID | Descrição | Arquivo |
|----|-----------|---------|
| 1 | Pipeline CI/CD GitHub Actions (all green) | 2-01-pipeline-ci.png |
| 2 | Sigma 2.1 compile + test passing | 2-02-pipeline-passing.png |
| 3 | YARA-X syntax check + test match | 2-03-sigma-test.png |
| 4 | Wazuh rule logtest passing | 2-04-wazuh-rule-test.png |
| 5 | log_analyzer processando logs com MITRE mapping | 2-05-log-analyzer.png |
| 6 | phishing_analyzer gerando relatorio HTML | 2-06-phishing-report.png |
| 7 | fim_hash baseline + verify | 2-07-fim-verify.png |
| 8 | CHECKLIST-PRINTS.md preenchido (documento final) | 2-08-checklist-final.png |

> **Importante**: Todos os prints devem estar **sanitizados** (IPs RFC1918, hostnames genéricos, sem credenciais reais). Use o script `../Solution/sanitize_print.sh` antes de commitar.

---

## 🚀 Quick Start

```bash
# Clone
git clone https://github.com/matheuscordeiro-cyber/cybersec-automation-dev.git
cd cybersec-automation-dev

# Python tools (uv recommended)
pipx install uv
uv sync --all-extras

# Rust tools
rustup update stable
cargo build --release --workspace

# C tools
make -C c/syslog_parser
make -C c/pcap_filter
make -C c/entropy_calc
make -C c/string_search

# Bash tools (executáveis diretos)
chmod +x bash/*.sh

# Validate detections
python tools/lab_detection_validator.py --sigma detections/sigma/ --yara detections/yara/

# Run tests
uv run pytest python/ -v
cargo test --workspace
make -C c test
shellcheck bash/*.sh
```

### Exemplos de Uso

```bash
# Log Analyzer - timeline + MITRE mapping
uv run log-analyzer parse /var/log/syslog --format json --mitre-map --output timeline.json

# Phishing Analyzer - full triage
uv run phishing-analyzer analyze suspicious.eml --online --vt-key $VT_API_KEY --output report.html

# IOC Enricher - offline cache first
uv run ioc-enricher enrich iocs.txt --cache-db ~/.cache/ioc_enricher.db --output stix21.json

# SOAR Playbook - dry run
uv run soar-playbook run playbooks/phishing-triage.yaml --dry-run --evidence evidence/

# FIM Hash - baseline + verify
uv run fim-hash baseline /etc --algo blake2b --hmac-key @keyring --output baseline.json
uv run fim-hash verify baseline.json --constant-time

# FIM Rust - high perf scan
./target/release/fim_rs scan /usr/bin --baseline baseline.json --jobs 8

# Integrity Check - RPM/Deb verification
uv run integrity-check rpm --verify-all
uv run integrity-check dpkg --verify-all
uv run integrity-check manifest --sign --key cosign.key

# Detection Kit (Novo) - Sigma multi-backend + STIX export
uv run detkit convert rule.yml --backend splunk,elastic,kql --output compiled/
uv run detkit validate detections/sigma/ --backend all --test-events tests/fixtures/
uv run detkit export detections/sigma/ --format stix21 --output stix_bundle.json
uv run detkit ci-gate detections/sigma/ --fail-on-warning --output gate-report.json
```

---

## 🔬 Detection-as-Code Pipeline

```mermaid
flowchart TB
    SUBMODULES[Submodules: sigma, yara, mitre] --> CI
    DETECTIONS[detections/sigma/, detections/yara/] --> CI

    subgraph CI[GitHub Actions]
        SIGMA_VALIDATE[Sigma 2.1 Validate\n- Schema check\n- Unique IDs\n- MITRE tags\n- Logsource coverage]
        SIGMA_COMPILE[Sigma Compile\n- Backend: wazuh, elastic, splunk\n- sigma-cli (not sigmac)]
        YARA_VALIDATE[YARA-X Validate\n- Syntax check\n- Test rules vs fixtures\n- Performance benchmark]
        WAZUH_TEST[Wazuh Rule Contracts\n- Rule schema\n- Logtest samples\n- MITRE mapping verify]
        CONTRACT_TEST[Contract Tests\n- Rule ↔ Logsource\n- Rule ↔ MITRE\n- False positive rate]
        DETKIT_GATE[detkit CI Gate\n- Multi-backend compile\n- STIX/MISP export\n- Test harness run\n- Fail on warning]
    end

    CI --> SIGMA_VALIDATE
    CI --> SIGMA_COMPILE
    CI --> YARA_VALIDATE
    CI --> WAZUH_TEST
    CI --> CONTRACT_TEST
    CI --> DETKIT_GATE

    SIGMA_COMPILE --> ARTIFACTS[Artifacts\n- Wazuh rules XML\n- Elastic DSL\n- Splunk SPL\n- Compiled YARA-X]
    YARA_VALIDATE --> ARTIFACTS
    WAZUH_TEST --> ARTIFACTS
    DETKIT_GATE --> ARTIFACTS[Artifacts\n- 6 Dialects: Splunk/Elastic/KQL/Datadog/Panther/PPL\n- STIX 2.1 Bundle\n- MISP Galaxy\n- Test Report]

    ARTIFACTS --> DEPLOY[Deploy to Lab\n- Wazuh Manager\n- Suricata\n- Elastic/Splunk]
    DEPLOY --> PURPLE[Purple Team Validation\n- Atomic Red Team\n- Detection Gap Register]
```

### Regras de Ouro (Detection Engineering)

1. **Sigma Spec 2.1 obrigatório** — correlation rules, filters, JSON schema
2. **MITRE ATT&CK v16 tags** em toda regra (`tags: attack.t1190`, `attack.t1059.001`)
3. **Logsource explícito** — `category`, `product`, `service`, `definition`
4. **Testes sintéticos** — fixtures em `tests/fixtures/` para cada regra
5. **False positive documentado** — campo `falsepositives` preenchido
6. **ID único** — UUID v4 gerado na criação (`uuidgen` ou `python -c "import uuid; print(uuid.uuid4())"`)
7. **Data ISO 8601** — `date: '2025-01-15'`, `modified: '2025-06-20'`
8. **Versionamento semântico** — regras versionadas no Git, changelog em `detections/CHANGELOG.md`
9. **Multi-backend validation** — `detkit validate --backend all` antes de merge
10. **STIX/MISP export** — `detkit export --format stix21` para threat sharing

---

## 🛡️ Referenciais Normativos

- **Sigma Specification 2.1.0** — Detection-as-Code standard
- **YARA-X 1.25.0** — Modern YARA implementation (Rust)
- **MITRE ATT&CK v16** — Enterprise matrix (Oct 2024)
- **NIST CSF 2.0** — Detect function (DE.CM, DE.DP, DE.AE)
- **CIS Controls v8.1** — Control 8 (Audit Log Management), 17 (Incident Response)
- **NIST SP 800-92** — Guide to Computer Security Log Management
- **NIST SP 800-61r2** — Computer Security Incident Handling Guide

---

## ⚠️ Limitações e Ética

- **Local-first**: Zero telemetria, zero rede sem flags explícitas
- **Chaves de API**: Apenas via `env` (`VT_API_KEY`, `ABUSEIPDB_KEY`) ou Vault — **nunca no código**
- **Modo offline**: Cache SQLite com TTL configurável; `--online` opt-in
- **SOAR Demo**: `dry-run` por padrão; ações reais exigem `--execute` + confirmação interativa
- **FIM**: HMAC keys rotacionadas; suporte a HSM (PKCS#11) via `keyring`
- **Dados sensíveis**: Fixtures são sintéticos; nunca commite logs reais, emails reais, IOCs reais
- **Licenças**: Dependências auditadas (`cargo-audit`, `pip-audit`, `trivy`)

---

## 📋 Evidências

Consulte [`CHECKLIST-PRINTS.md`](CHECKLIST-PRINTS.md) — **5 prints** no total:

| # | Descrição | Arquivo |
|---|-----------|---------|
| 1 | Visão geral: Pipeline CI/CD GitHub Actions estrutura | ![2-01-pipeline-ci](docs/img/2-01-pipeline-ci.png) |
| 2 | Work principal: Pipeline CI passing (all jobs green) | ![2-02-pipeline-passing](docs/img/2-02-pipeline-passing.png) |
| 3 | Work principal: Sigma 2.1 compile + test passing | ![2-03-sigma-test](docs/img/2-03-sigma-test.png) |
| 4 | Work principal: Wazuh rule logtest passing | ![2-04-wazuh-rule-test](docs/img/2-04-wazuh-rule-test.png) |
| 5 | Resultado/validação: FIM hash baseline + verify | ![2-05-fim-verify](docs/img/2-05-fim-verify.png) |

> **Importante**: A imagem só aparece quando o arquivo real for salvo (tamanho > 0).  
> Os nomes ficam no CSV e nos links acima. Para marcar como concluído, coloque o print  
> sanitizado (IPs RFC1918, sem credenciais reais) com tamanho maior que zero.  
> Use retângulo preto sólido para ocultar dados sensíveis — **não use blur**.

---

## 🤝 Contribuindo

1. Fork → branch `feat/nova-ferramenta` ou `fix/bug-parser` ou `docs/melhoria`
2. Commits convencionais (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `config:`)
3. CI deve passar **todos** os jobs:
   - `pytest` ≥ 80% coverage
   - `cargo test` + `cargo clippy -D warnings`
   - `ruff check` + `ruff format --check`
   - `shellcheck` (bash)
   - `bandit` + `semgrep` (SAST)
   - `sigma-cli validate` + `sigma-cli compile`
   - `yara-x` syntax + test
   - `wazuh-logtest` contracts
   - `trivy` (Docker)
   - `mkdocs build` + link check
4. PR com descrição: problema, solução, testes adicionados, breaking changes

Veja [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 🔒 Segurança

- Reporte questões via [`SECURITY.md`](SECURITY.md)
- CI valida: secrets (truffleHog), SAST (bandit/semgrep/cargo-audit), deps (pip-audit/cargo-audit/trivy), supply chain (sigstore/cosign)

---

## 📄 Licença

MIT — veja [`LICENSE`](LICENSE).

---



## 📋 Evidências

Consulte `CHECKLIST-PRINTS.md` — **5 prints** no total:

| ID | Descrição | Arquivo |
|----|-----------|---------|
| 1 | Visão geral: Pipeline CI/CD GitHub Actions estrutura | 2-01-pipeline-ci.png |
| 2 | Work principal: Pipeline CI passing (all jobs green) | 2-02-pipeline-passing.png |
| 3 | Work principal: Sigma 2.1 compile + test passing | 2-03-sigma-test.png |
| 4 | Work principal: Wazuh rule logtest passing | 2-04-wazuh-rule-test.png |
| 5 | Resultado/validação: FIM hash baseline + verify | 2-05-fim-verify.png |

## 👤 Autor

**Matheus Cordeiro** — [GitHub](https://github.com/matheuscordeiro-cyber) | [LinkedIn](https://linkedin.com/in/matheuscordeiro-cyber)

> *"Automation applied to an inefficient operation will magnify the inefficiency."* — Bill Gates (adaptado: automatize só o que já funciona manualmente)