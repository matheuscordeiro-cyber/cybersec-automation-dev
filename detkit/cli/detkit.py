#!/usr/bin/env python3
"""
detkit - Unified Detection Engineering CLI

A unified command-line tool for detection engineering workflows:
- Sigma rule management (lint, test, convert, package)
- YARA rule management
- Hunting query management
- Multi-SIEM export (Splunk, KQL, Elastic, Datadog, Panther, Sentinel)
- Offline bundle generation for air-gapped environments
- Plugin architecture for extensibility

Usage:
    detkit sigma lint rules/sigma/
    detkit sigma test rules/sigma/ --events tests/fixtures/
    detkit sigma convert rules/sigma/ --target splunk --output dist/
    detkit hunt query hunting/splunk/ --timerange 24h
    detkit bundle create --rules rules/ --output bundle.tar.gz --airgap
"""

from datetime import datetime
import os
import shutil
import subprocess
import sys
import json
import yaml
import tempfile
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
import argparse

@dataclass
class DetkitConfig:
    rules_dir: Path = Path("rules")
    sigma_dir: Path = Path("rules/sigma")
    yara_dir: Path = Path("rules/yara")
    hunting_dir: Path = Path("rules/hunting")
    tests_dir: Path = Path("tests")
    output_dir: Path = Path("dist")
    plugins_dir: Path = Path("plugins")
    
    # Sigma settings
    sigma_backends: List[str] = field(default_factory=lambda: ["splunk", "elasticsearch", "kql", "sentinel", "datadog", "panther"])
    sigma_pipeline: List[str] = field(default_factory=lambda: ["rule_validator", "field_mapper", "backend_specific"])
    
    # Export settings
    export_targets: List[str] = field(default_factory=lambda: ["splunk", "elasticsearch", "kql", "sentinel", "datadog", "panther"])

class DetkitCLI:
    def __init__(self, config: DetkitConfig):
        self.config = config
        self.plugins = {}
    
    def load_plugins(self):
        """Carrega plugins do diretório plugins"""
        # TODO: Implementar carregamento dinâmico de plugins
        pass
    
    # ==================== SIGMA COMMANDS ====================
    
    def sigma_lint(self, args) -> int:
        """Valida sintaxe e estrutura de regras Sigma"""
        sigma_cli = shutil.which("sigma")
        if not sigma_cli:
            print("ERROR: sigma-cli not found. Install with: pip install sigma-cli")
            return 1
        
        rules_path = Path(args.path)
        if not rules_path.exists():
            print(f"ERROR: Path not found: {rules_path}")
            return 1
        
        rule_files = list(rules_path.rglob("*.yml")) + list(rules_path.rglob("*.yaml"))
        if not rule_files:
            print(f"No Sigma rules found in {rules_path}")
            return 0
        
        print(f"Linting {len(rule_files)} Sigma rules...")
        
        failed = 0
        for rule_file in rule_files:
            result = subprocess.run(
                [sigma_cli, "validate", str(rule_file)],
                capture_output=True, text=True
            )
            if result.returncode != 0:
                print(f"❌ {rule_file}: {result.stderr.strip()}")
                failed += 1
            elif args.verbose:
                print(f"✅ {rule_file}")
        
        print(f"\nResults: {len(rule_files) - failed} passed, {failed} failed")
        return 1 if failed > 0 else 0
    
    def sigma_test(self, args) -> int:
        """Testa regras Sigma contra eventos de teste"""
        sigma_cli = shutil.which("sigma")
        if not sigma_cli:
            print("ERROR: sigma-cli not found")
            return 1
        
        rules_path = Path(args.rules)
        events_path = Path(args.events)
        
        if not rules_path.exists():
            print(f"ERROR: Rules path not found: {rules_path}")
            return 1
        
        if not events_path.exists():
            print(f"ERROR: Events path not found: {events_path}")
            return 1
        
        # Coletar arquivos de eventos
        event_files = list(events_path.rglob("*.json")) + list(events_path.rglob("*.jsonl"))
        if not event_files:
            print(f"No event files found in {events_path}")
            return 1
        
        print(f"Testing {len(list(rules_path.rglob('*.yml')))} rules against {len(event_files)} event files...")
        
        # Usar sigma-cli test (requer sigma-cli >= 0.14)
        result = subprocess.run(
            [sigma_cli, "test", str(rules_path), "--event-files", str(events_path)],
            capture_output=True, text=True
        )
        
        print(result.stdout)
        if result.stderr:
            print(result.stderr, file=sys.stderr)
        
        return result.returncode
    
    def sigma_convert(self, args) -> int:
        """Converte regras Sigma para múltiplos backends"""
        sigma_cli = shutil.which("sigma")
        if not sigma_cli:
            print("ERROR: sigma-cli not found")
            return 1
        
        rules_path = Path(args.rules)
        output_path = Path(args.output)
        output_path.mkdir(parents=True, exist_ok=True)
        
        targets = args.target.split(",") if args.target else self.config.sigma_backends
        
        print(f"Converting Sigma rules to: {', '.join(targets)}")
        
        for target in targets:
            target_dir = output_path / target
            target_dir.mkdir(exist_ok=True)
            
            # Pipeline específico por backend
            pipeline_args = ["--pipeline", target]
            if target == "splunk":
                pipeline_args.extend(["--format", "splunk"])
            elif target == "elasticsearch":
                pipeline_args.extend(["--format", "elasticsearch"])
            elif target == "kql":
                pipeline_args.extend(["--format", "kql"])
            elif target == "sentinel":
                pipeline_args.extend(["--format", "sentinel"])
            elif target == "datadog":
                pipeline_args.extend(["--format", "datadog"])
            elif target == "panther":
                pipeline_args.extend(["--format", "panther"])
            
            result = subprocess.run(
                [sigma_cli, "convert", str(rules_path), "-t", target, "-f", "json", "-o", str(target_dir)] + pipeline_args,
                capture_output=True, text=True
            )
            
            if result.returncode == 0:
                print(f"✅ {target}: {target_dir}")
            else:
                print(f"❌ {target}: {result.stderr.strip()}")
                return 1
        
        # Gerar manifesto
        manifest = {
            "generated": datetime.utcnow().isoformat() + "Z",
            "source": str(rules_path),
            "targets": targets,
            "rule_count": len(list(rules_path.rglob("*.yml"))),
            "version": "1.0"
        }
        with open(output_path / "manifest.json", 'w') as f:
            json.dump(manifest, f, indent=2)
        
        print(f"\nConversion complete. Output: {output_path}")
        return 0
    
    def sigma_package(self, args) -> int:
        """Empacota regras Sigma para distribuição"""
        output_path = Path(args.output)
        output_path.mkdir(parents=True, exist_ok=True)
        
        # Estrutura do pacote
        package_dir = output_path / f"sigma-rules-{args.version}"
        package_dir.mkdir(exist_ok=True)
        
        # Copiar regras fonte
        shutil.copytree(self.config.sigma_dir, package_dir / "sigma", dirs_exist_ok=True)
        
        # Converter para todos os backends
        self.sigma_convert(argparse.Namespace(
            rules=self.config.sigma_dir,
            output=package_dir / "converted",
            target=",".join(self.config.sigma_backends)
        ))
        
        # Incluir testes
        if self.config.tests_dir.exists():
            shutil.copytree(self.config.tests_dir, package_dir / "tests", dirs_exist_ok=True)
        
        # README
        readme = f"""# Sigma Rules Package v{args.version}

Generated: {datetime.utcnow().isoformat()}Z

## Contents
- `sigma/` - Source Sigma rules (YAML)
- `converted/` - Pre-converted rules for each SIEM
- `tests/` - Test events and validation scripts

## Supported SIEMs
{chr(10).join(f'- {t}' for t in self.config.sigma_backends)}

## Usage
```bash
# Splunk
cp converted/splunk/*.json /opt/splunk/etc/apps/search/local/data/ui/alerts/

# Elastic
PUT _ingest/pipeline/sigma-rules
{json.dumps({"processors": []}, indent=2)}

# Sentinel
az sentinel alert-rule create --rule-file converted/sentinel/*.json
```

## Validation
```bash
detkit sigma test sigma/ --events tests/
```
"""
        with open(package_dir / "README.md", 'w') as f:
            f.write(readme)
        
        # Criar archive
        if args.format == "tar.gz":
            shutil.make_archive(str(package_dir), 'gztar', package_dir)
            print(f"Package created: {package_dir}.tar.gz")
        elif args.format == "zip":
            shutil.make_archive(str(package_dir), 'zip', package_dir)
            print(f"Package created: {package_dir}.zip")
        
        return 0
    
    # ==================== YARA COMMANDS ====================
    
    def yara_lint(self, args) -> int:
        """Valida sintaxe de regras YARA"""
        yara_bin = shutil.which("yara")
        yarac_bin = shutil.which("yarac")
        
        if not yarac_bin:
            print("ERROR: yarac (YARA compiler) not found. Install yara.")
            return 1
        
        rules_path = Path(args.path)
        rule_files = list(rules_path.rglob("*.yar")) + list(rules_path.rglob("*.yara"))
        
        if not rule_files:
            print(f"No YARA rules found in {rules_path}")
            return 0
        
        print(f"Linting {len(rule_files)} YARA rules...")
        
        failed = 0
        for rule_file in rule_files:
            result = subprocess.run(
                [yarac_bin, str(rule_file), "/dev/null"],
                capture_output=True, text=True
            )
            if result.returncode != 0:
                print(f"❌ {rule_file}: {result.stderr.strip()}")
                failed += 1
            elif args.verbose:
                print(f"✅ {rule_file}")
        
        print(f"\nResults: {len(rule_files) - failed} passed, {failed} failed")
        return 1 if failed > 0 else 0
    
    def yara_test(self, args) -> int:
        """Testa regras YARA contra arquivos"""
        yara_bin = shutil.which("yara")
        if not yara_bin:
            print("ERROR: yara not found")
            return 1
        
        rules_path = Path(args.rules)
        test_path = Path(args.files)
        
        rule_files = list(rules_path.rglob("*.yar")) + list(rules_path.rglob("*.yara"))
        test_files = list(test_path.rglob("*")) if test_path.is_dir() else [test_path]
        test_files = [f for f in test_files if f.is_file()]
        
        if not rule_files:
            print("No YARA rules found")
            return 1
        
        if not test_files:
            print("No test files found")
            return 1
        
        print(f"Testing {len(rule_files)} rules against {len(test_files)} files...")
        
        # Compilar regras primeiro
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".yar", delete=False) as tmp:
            compiled = tmp.name + ".compiled"
            for rf in rule_files:
                with open(rf) as f:
                    tmp.write(f.read().encode())
                    tmp.write(b"\n")
            tmp.flush()
            
            result = subprocess.run([shutil.which("yarac"), tmp.name, compiled], capture_output=True)
            if result.returncode != 0:
                print(f"Compilation failed: {result.stderr.decode()}")
                return 1
            
            # Testar
            matches = 0
            for tf in test_files:
                result = subprocess.run([yara_bin, compiled, str(tf)], capture_output=True, text=True)
                if result.stdout.strip():
                    print(f"🎯 {tf}: {result.stdout.strip()}")
                    matches += 1
            
            print(f"\nMatches: {matches}/{len(test_files)} files")
            return 0
    
    # ==================== HUNTING COMMANDS ====================
    
    def hunt_query(self, args) -> int:
        """Executa queries de caça em SIEMs"""
        siem = args.siem
        query_file = Path(args.query)
        timerange = args.timerange
        
        if not query_file.exists():
            print(f"Query file not found: {query_file}")
            return 1
        
        with open(query_file) as f:
            query = f.read().strip()
        
        print(f"Executing hunt query on {siem} (timerange: {timerange})")
        print(f"Query:\n{query}\n")
        
        # Implementação por SIEM
        if siem == "splunk":
            return self._hunt_splunk(query, timerange, args)
        elif siem == "sentinel":
            return self._hunt_sentinel(query, timerange, args)
        elif siem == "elastic":
            return self._hunt_elastic(query, timerange, args)
        elif siem == "datadog":
            return self._hunt_datadog(query, timerange, args)
        else:
            print(f"Unsupported SIEM: {siem}")
            return 1
    
    def _hunt_splunk(self, query, timerange, args) -> int:
        # Requer splunk-sdk ou CLI
        print("Splunk hunt not implemented - requires splunk-sdk")
        return 1
    
    def _hunt_sentinel(self, query, timerange, args) -> int:
        # Requer azure-cli + sentinel
        print("Sentinel hunt not implemented - requires azure-cli")
        return 1
    
    def _hunt_elastic(self, query, timerange, args) -> int:
        # Requer elasticsearch-py
        print("Elastic hunt not implemented - requires elasticsearch-py")
        return 1
    
    def _hunt_datadog(self, query, timerange, args) -> int:
        print("Datadog hunt not implemented - requires datadog-api-client")
        return 1
    
    # ==================== BUNDLE COMMANDS ====================
    
    def bundle_create(self, args) -> int:
        """Cria bundle offline para ambientes air-gapped"""
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        print("Creating offline detection bundle...")
        
        bundle_dir = output_path.with_suffix("")  # Remove .tar.gz
        bundle_dir.mkdir(exist_ok=True)
        
        # 1. Sigma rules + converted
        if self.config.sigma_dir.exists():
            sigma_out = bundle_dir / "sigma"
            self.sigma_convert(argparse.Namespace(
                rules=self.config.sigma_dir,
                output=sigma_out / "converted",
                target=",".join(self.config.sigma_backends)
            ))
            shutil.copytree(self.config.sigma_dir, sigma_out / "source", dirs_exist_ok=True)
        
        # 2. YARA rules
        if self.config.yara_dir.exists():
            shutil.copytree(self.config.yara_dir, bundle_dir / "yara", dirs_exist_ok=True)
        
        # 3. Hunting queries
        if self.config.hunting_dir.exists():
            shutil.copytree(self.config.hunting_dir, bundle_dir / "hunting", dirs_exist_ok=True)
        
        # 4. Test fixtures
        if self.config.tests_dir.exists():
            shutil.copytree(self.config.tests_dir, bundle_dir / "tests", dirs_exist_ok=True)
        
        # 5. Detkit CLI standalone (para execução no airgap)
        self._create_standalone_cli(bundle_dir / "detkit")
        
        # 6. Manifest
        manifest = {
            "created": datetime.utcnow().isoformat() + "Z",
            "version": args.version,
            "type": "offline-detection-bundle",
            "contents": {
                "sigma_rules": len(list(self.config.sigma_dir.rglob("*.yml"))) if self.config.sigma_dir.exists() else 0,
                "yara_rules": len(list(self.config.yara_dir.rglob("*.yar"))) + len(list(self.config.yara_dir.rglob("*.yara"))) if self.config.yara_dir.exists() else 0,
                "hunting_queries": sum(1 for _ in self.config.hunting_dir.rglob("*")) if self.config.hunting_dir.exists() else 0,
                "test_fixtures": sum(1 for _ in self.config.tests_dir.rglob("*")) if self.config.tests_dir.exists() else 0,
            },
            "supported_siem": self.config.sigma_backends,
            "detkit_version": "1.0.0"
        }
        with open(bundle_dir / "manifest.json", 'w') as f:
            json.dump(manifest, f, indent=2)
        
        # 7. README de uso offline
        readme = f"""# Offline Detection Bundle

Este bundle contém tudo necessário para deploy de detecções em ambiente air-gapped.

## Conteúdo
- `sigma/source/` - Regras Sigma fonte (YAML)
- `sigma/converted/` - Regras pré-convertidas para cada SIEM
- `yara/` - Regras YARA
- `hunting/` - Queries de caça por SIEM
- `tests/` - Fixtures de teste
- `detkit/` - CLI standalone para validação local

## Deploy em Ambiente Air-Gapped

### 1. Extrair
```bash
tar -xzf detection-bundle-v1.0.tar.gz
cd detection-bundle-v1.0
```

### 2. Validar regras localmente
```bash
./detkit/detkit sigma lint sigma/source/
./detkit/detkit yara lint yara/
```

### 3. Deploy por SIEM

#### Splunk
```bash
cp sigma/converted/splunk/*.json $SPLUNK_HOME/etc/apps/search/local/data/ui/alerts/
# Ou usar Splunk App for SOAR
```

#### Elastic
```bash
# Carregar pipelines via API
curl -X PUT "localhost:9200/_ingest/pipeline/sigma-rules" -H 'Content-Type: application/json' -d @sigma/converted/elasticsearch/manifest.json
```

#### Sentinel / Defender
```bash
# Usar Az CLI ou PowerShell
az sentinel alert-rule create --workspace-name <ws> --rule-file sigma/converted/sentinel/*.json
```

#### Datadog
```bash
# Datadog API
datadog-ci pipeline upload sigma/converted/datadog/
```

### 4. Validação Pós-Deploy
```bash
# Gerar eventos de teste
./detkit/detkit generate-tests --scenario ransomware --output test-events.jsonl

# Verificar se regras dispararam (via API do SIEM local)
```
"""
        with open(bundle_dir / "README.md", 'w') as f:
            f.write(readme)
        
        # Criar archive
        print("Creating archive...")
        shutil.make_archive(str(bundle_dir), 'gztar', bundle_dir)
        
        print(f"\n✅ Bundle created: {output_path}")
        print(f"Size: {output_path.stat().st_size / 1024 / 1024:.1f} MB")
        return 0
    
    def _create_standalone_cli(self, target_dir: Path):
        """Cria versão standalone do detkit para airgap"""
        target_dir.mkdir(parents=True, exist_ok=True)
        
        # Copiar este script
        import inspect
        current_file = Path(inspect.getfile(self.__class__))
        shutil.copy2(current_file, target_dir / "detkit.py")
        
        # Wrapper executável
        wrapper = """#!/bin/bash
# detkit standalone wrapper for air-gapped environments
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
python3 "$DIR/detkit.py" "$@"
"""
        with open(target_dir / "detkit", 'w') as f:
            f.write(wrapper)
        os.chmod(target_dir / "detkit", 0o755)
        
        # Requirements
        requirements = """sigma-cli>=0.14
yara-python>=4.3
pyyaml>=6.0
requests>=2.31
"""
        with open(target_dir / "requirements.txt", 'w') as f:
            f.write(requirements)
    
    # ==================== GENERATE COMMANDS ====================
    
    def generate_tests(self, args) -> int:
        """Gera eventos de teste para validação"""
        # Usar o log-generator do homelab-network-defense
        generator_path = Path("../../homelab-network-defense/tools/log-generator/generate.py")
        if not generator_path.exists():
            print("Log generator not found at expected path")
            return 1
        
        cmd = ["python3", str(generator_path)]
        if args.scenario:
            cmd.extend(["--scenario", args.scenario])
        if args.count:
            cmd.extend(["--count", str(args.count)])
        if args.baseline:
            cmd.append("--baseline")
        cmd.extend(["--output", args.output])
        cmd.extend(["--format", "json"])
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        print(result.stdout)
        if result.stderr:
            print(result.stderr, file=sys.stderr)
        return result.returncode


def main():
    from datetime import datetime
    import os
    
    parser = argparse.ArgumentParser(
        description="detkit - Unified Detection Engineering CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  detkit sigma lint rules/sigma/
  detkit sigma test rules/sigma/ --events tests/fixtures/
  detkit sigma convert rules/sigma/ --target splunk,elasticsearch --output dist/
  detkit sigma package --version 1.0.0 --output dist/
  detkit yara lint rules/yara/
  detkit yara test rules/yara/ --files tests/fixtures/malware/
  detkit hunt query hunting/splunk/ransomware.spl --siem splunk --timerange 24h
  detkit bundle create --output bundle.tar.gz --version 1.0.0 --airgap
  detkit generate-tests --scenario ransomware --count 10 --output tests/fixtures/ransomware.jsonl
        """
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    # Global options
    parser.add_argument("--rules-dir", type=Path, default=Path("rules"), help="Rules root directory")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    # Sigma subcommands
    sigma_parser = subparsers.add_parser("sigma", help="Sigma rule management")
    sigma_sub = sigma_parser.add_subparsers(dest="sigma_command")
    
    # sigma lint
    lint_p = sigma_sub.add_parser("lint", help="Validate Sigma rules")
    lint_p.add_argument("path", type=Path, help="Path to rules directory")
    
    # sigma test
    test_p = sigma_sub.add_parser("test", help="Test Sigma rules against events")
    test_p.add_argument("--rules", type=Path, required=True, help="Rules directory")
    test_p.add_argument("--events", type=Path, required=True, help="Test events directory")
    
    # sigma convert
    conv_p = sigma_sub.add_parser("convert", help="Convert Sigma rules to SIEM formats")
    conv_p.add_argument("--rules", type=Path, required=True, help="Rules directory")
    conv_p.add_argument("--output", type=Path, required=True, help="Output directory")
    conv_p.add_argument("--target", help="Target SIEMs (comma-separated): splunk,elasticsearch,kql,sentinel,datadog,panther")
    
    # sigma package
    pkg_p = sigma_sub.add_parser("package", help="Package Sigma rules for distribution")
    pkg_p.add_argument("--version", required=True, help="Package version")
    pkg_p.add_argument("--output", type=Path, required=True, help="Output directory")
    pkg_p.add_argument("--format", choices=["tar.gz", "zip"], default="tar.gz")
    
    # YARA subcommands
    yara_parser = subparsers.add_parser("yara", help="YARA rule management")
    yara_sub = yara_parser.add_subparsers(dest="yara_command")
    
    yara_lint_p = yara_sub.add_parser("lint", help="Validate YARA rules")
    yara_lint_p.add_argument("path", type=Path, help="Path to rules directory")
    
    yara_test_p = yara_sub.add_parser("test", help="Test YARA rules against files")
    yara_test_p.add_argument("--rules", type=Path, required=True, help="Rules directory")
    yara_test_p.add_argument("--files", type=Path, required=True, help="Test files directory")
    
    # Hunting subcommands
    hunt_parser = subparsers.add_parser("hunt", help="Threat hunting queries")
    hunt_sub = hunt_parser.add_subparsers(dest="hunt_command")
    
    hunt_q_p = hunt_sub.add_parser("query", help="Execute hunting query")
    hunt_q_p.add_argument("--query", type=Path, required=True, help="Query file")
    hunt_q_p.add_argument("--siem", required=True, choices=["splunk", "sentinel", "elastic", "datadog"], help="Target SIEM")
    hunt_q_p.add_argument("--timerange", default="24h", help="Time range (e.g., 24h, 7d)")
    
    # Bundle subcommands
    bundle_parser = subparsers.add_parser("bundle", help="Offline bundle management")
    bundle_sub = bundle_parser.add_subparsers(dest="bundle_command")
    
    bundle_c_p = bundle_sub.add_parser("create", help="Create offline bundle")
    bundle_c_p.add_argument("--output", type=Path, required=True, help="Output bundle path (.tar.gz)")
    bundle_c_p.add_argument("--version", required=True, help="Bundle version")
    bundle_c_p.add_argument("--airgap", action="store_true", help="Optimize for air-gapped deployment")
    
    # Generate subcommands
    gen_parser = subparsers.add_parser("generate-tests", help="Generate test events")
    gen_parser.add_argument("--scenario", choices=["ransomware", "credential_dumping", "lateral_movement_smb", "kerberoasting", "linux_ssh_bruteforce"], help="Attack scenario")
    gen_parser.add_argument("--baseline", action="store_true", help="Generate baseline normal activity")
    gen_parser.add_argument("--count", type=int, default=1, help="Number of repetitions")
    gen_parser.add_argument("--output", type=Path, default=Path("tests/fixtures/generated.jsonl"), help="Output file")
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
    
    config = DetkitConfig(rules_dir=args.rules_dir)
    cli = DetkitCLI(config)
    
    # Route commands
    if args.command == "sigma":
        if args.sigma_command == "lint":
            return cli.sigma_lint(args)
        elif args.sigma_command == "test":
            return cli.sigma_test(args)
        elif args.sigma_command == "convert":
            return cli.sigma_convert(args)
        elif args.sigma_command == "package":
            return cli.sigma_package(args)
    elif args.command == "yara":
        if args.yara_command == "lint":
            return cli.yara_lint(args)
        elif args.yara_command == "test":
            return cli.yara_test(args)
    elif args.command == "hunt":
        if args.hunt_command == "query":
            return cli.hunt_query(args)
    elif args.command == "bundle":
        if args.bundle_command == "create":
            return cli.bundle_create(args)
    elif args.command == "generate-tests":
        return cli.generate_tests(args)
    
    print(f"Unknown command: {args.command}")
    return 1

if __name__ == "__main__":
    sys.exit(main())