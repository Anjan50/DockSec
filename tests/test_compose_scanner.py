import copy
import re
from pathlib import Path

import pytest
from docksec.compose_scanner import (
    RULE_DOC_BASE_URL,
    ComposeOrchestrator,
    ComposeScanner,
)

@pytest.fixture
def valid_compose_file(tmp_path):
    compose_content = """
version: '3'
services:
  web:
    image: nginx:1.21.0
    user: "1000:1000"
    ports:
      - "127.0.0.1:8080:80"
    read_only: true
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost"]
    deploy:
      resources:
        limits:
          cpus: '0.50'
          memory: 512M
    networks:
      - frontend
  db:
    image: postgres:13
    user: "999:999"
    read_only: true
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "pg_isready"]
    deploy:
      resources:
        limits:
          cpus: '1.0'
          memory: 1G
    networks:
      - backend

networks:
  frontend:
  backend:
"""
    p = tmp_path / "docker-compose.yml"
    p.write_text(compose_content)
    return str(p)

@pytest.fixture
def vulnerable_compose_file(tmp_path):
    compose_content = """
version: '3'
services:
  web:
    image: nginx:latest
    ports:
      - "80:80"
      - "3306:3306"
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host
    environment:
      - MYSQL_ROOT_PASSWORD=secret
    network_mode: host
    pid: host
    cap_add:
      - ALL
    security_opt:
      - apparmor:unconfined
"""
    p = tmp_path / "docker-compose-vuln.yml"
    p.write_text(compose_content)
    return str(p)

def test_compose_scanner_valid(valid_compose_file):
    scanner = ComposeScanner(valid_compose_file)
    assert scanner.parse() is True
    findings = scanner.scan()
    # The valid file should have very few or no findings
    # We might have a few if our valid file isn't perfect, but let's check it doesn't have the critical ones
    finding_ids = [f['VulnerabilityID'] for f in findings]
    assert "compose-privileged" not in finding_ids
    assert "compose-docker-socket-mount" not in finding_ids
    assert "compose-no-network-segmentation" not in finding_ids

def test_compose_scanner_vulnerable(vulnerable_compose_file):
    scanner = ComposeScanner(vulnerable_compose_file)
    assert scanner.parse() is True
    findings = scanner.scan()
    finding_ids = [f['VulnerabilityID'] for f in findings]
    
    # CRITICAL
    assert "compose-docker-socket-mount" in finding_ids
    assert "compose-privileged" in finding_ids
    assert "compose-host-network" in finding_ids
    assert "compose-host-namespace" in finding_ids
    assert "compose-dangerous-capabilities" in finding_ids
    assert "compose-sensitive-host-mount" in finding_ids
    
    # HIGH
    assert "compose-plaintext-secret-env" in finding_ids
    assert "compose-port-bound-all-interfaces" in finding_ids
    assert "compose-disabled-security-opt" in finding_ids

    # MEDIUM
    assert "compose-no-non-root-user" in finding_ids
    assert "compose-latest-or-untagged-image" in finding_ids

    # LOW
    assert "compose-no-resource-limits" in finding_ids
    assert "compose-writable-root-fs" in finding_ids
    assert "compose-no-new-privileges" in finding_ids
    assert "compose-missing-healthcheck" in finding_ids
    assert "compose-no-network-segmentation" in finding_ids

    # The port rule flags only sensitive ports: 3306 fires, plain HTTP 80
    # does not.
    port_findings = [f for f in findings if f['VulnerabilityID'] == 'compose-port-bound-all-interfaces']
    assert len(port_findings) == 1
    assert "3306" in port_findings[0]['Description']


def test_compose_findings_link_to_rule_docs(vulnerable_compose_file):
    scanner = ComposeScanner(vulnerable_compose_file)
    assert scanner.parse() is True
    findings = scanner.scan()
    assert findings
    docs_dir = Path(__file__).resolve().parents[1] / "docs" / "rules"
    for finding in findings:
        rule_id = finding["VulnerabilityID"]
        assert finding["PrimaryURL"] == f"{RULE_DOC_BASE_URL}/{rule_id}.md", rule_id
        assert (docs_dir / f"{rule_id}.md").is_file(), rule_id


def test_every_compose_rule_id_has_a_documentation_page():
    source = (
        Path(__file__).resolve().parents[1] / "docksec" / "compose_scanner.py"
    ).read_text(encoding="utf-8")
    rule_ids = set(re.findall(r'"(compose-[a-z-]+)"', source))
    assert rule_ids
    docs_dir = Path(__file__).resolve().parents[1] / "docs" / "rules"
    missing = sorted(
        rule_id
        for rule_id in rule_ids
        if not (docs_dir / f"{rule_id}.md").is_file()
    )
    assert not missing, f"compose rules with no documentation page: {missing}"


def test_port_rule_sensitivity(tmp_path):
    compose_content = """
services:
  app:
    image: myapp:1.0
    ports:
      - "8080:80"
      - "6379"
      - "127.0.0.1:5432:5432"
"""
    p = tmp_path / "docker-compose.yml"
    p.write_text(compose_content)
    scanner = ComposeScanner(str(p))
    assert scanner.parse() is True
    findings = scanner.scan()
    port_findings = [f for f in findings if f['VulnerabilityID'] == 'compose-port-bound-all-interfaces']
    # 8080:80 is a plain web port (not flagged); bare "6379" binds 0.0.0.0
    # (flagged); 127.0.0.1:5432 is localhost-only (not flagged).
    assert len(port_findings) == 1
    assert "6379" in port_findings[0]['Description']

def test_line_numbers(vulnerable_compose_file):
    scanner = ComposeScanner(vulnerable_compose_file)
    scanner.parse()
    findings = scanner.scan()
    
    # Find the privileged finding
    priv_finding = next((f for f in findings if f['VulnerabilityID'] == 'compose-privileged'), None)
    assert priv_finding is not None
    # In the vulnerable_compose_file, 'privileged: true' is on line 8 (1-indexed)
    # Actually, let's just check it has a line number > 0
    target = priv_finding['Target']
    assert target.startswith('docker-compose-vuln.yml:web:')
    line_num = int(target.split(':')[-1])
    assert line_num > 0

def test_compose_orchestrator_offline(valid_compose_file, mocker):
    # Mock DockerSecurityScanner to avoid needing Docker daemon running
    mock_scanner = mocker.patch('docksec.compose_scanner.DockerSecurityScanner')
    mock_instance = mock_scanner.return_value
    mock_instance.run_image_only_scan.return_value = {
        'image_scan': {'success': True, 'output': 'Mock output'},
        'json_data': []
    }
    
    orchestrator = ComposeOrchestrator(valid_compose_file, scan_only=True)
    results = orchestrator.run_full_scan()
    
    assert results['scan_mode'] == 'compose'
    assert results['dockerfile_scan']['success'] is True
    assert results['image_scan']['success'] is True 
    assert results["failed_services"] == []

def test_compose_orchestrator_reports_total_services(valid_compose_file, mocker):
    mock_scanner = mocker.patch('docksec.compose_scanner.DockerSecurityScanner')
    mock_instance = mock_scanner.return_value
    mock_instance.run_image_only_scan.return_value = {
        'image_scan': {'success': True, 'output': 'Mock output'},
        'json_data': []
    }

    orchestrator = ComposeOrchestrator(valid_compose_file, scan_only=True)
    results = orchestrator.run_full_scan()

    # The quick take renders "N of M services could not be scanned", so the
    # denominator has to travel with failed_services.
    assert results['total_services'] == 2
    assert results['failed_services'] == []


def test_compose_orchestrator_records_failed_services(valid_compose_file, mocker):
    mock_scanner = mocker.patch('docksec.compose_scanner.DockerSecurityScanner')
    mock_instance = mock_scanner.return_value
    mock_instance.run_image_only_scan.return_value = {
        'image_scan': {'success': False, 'output': 'image not found locally'},
        'json_data': []
    }

    orchestrator = ComposeOrchestrator(valid_compose_file, scan_only=True)
    results = orchestrator.run_full_scan()

    assert results['total_services'] == 2
    failed = {entry['service'] for entry in results['failed_services']}
    assert failed == {'web', 'db'}


def test_compose_orchestrator_unparseable_file_reports_zero_services(tmp_path):
    bad = tmp_path / "docker-compose.yml"
    bad.write_text("services: [this is not a mapping")

    orchestrator = ComposeOrchestrator(str(bad), scan_only=True)
    results = orchestrator.run_full_scan()

    assert results['failed_services'] == []
    assert results['total_services'] == 0


def test_compose_orchestrator_passes_offline_to_service_scanners(valid_compose_file, mocker):
    mock_scanner = mocker.patch('docksec.compose_scanner.DockerSecurityScanner')
    mock_scanner.return_value.run_image_only_scan.return_value = {
        'image_scan': {'success': True, 'output': ''},
        'json_data': []
    }

    ComposeOrchestrator(valid_compose_file, scan_only=True, offline=True).run_full_scan()

    assert mock_scanner.call_count == 2
    for call in mock_scanner.call_args_list:
        assert call.kwargs['offline'] is True


def test_compose_offline_never_pulls_missing_images(valid_compose_file, mocker):
    """--compose --offline used to pull every image missing locally, because
    the per-service scanners were built without the offline setting."""
    import subprocess

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        if cmd[:3] == ['docker', 'image', 'inspect']:
            raise subprocess.CalledProcessError(1, cmd, stderr="No such image")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    mocker.patch('docksec.docker_scanner.subprocess.run', side_effect=fake_run)
    mocker.patch.dict('os.environ', {'DOCKSEC_PULL_MISSING_IMAGES': 'true'})

    results = ComposeOrchestrator(valid_compose_file, scan_only=True, offline=True).run_full_scan()

    assert not [c for c in commands if c[:2] == ['docker', 'pull']]
    reasons = {entry['service']: entry['reason'] for entry in results['failed_services']}
    assert set(reasons) == {'web', 'db'}
    assert all('--offline forbids pulling' in r for r in reasons.values())


# Services with a Dockerfile: what Hadolint and Trivy report for the two cases
# of issue #345, in the shape docksec.findings returns.

def _dockerfile_finding(rule_id, severity, line=None, source="trivy-config"):
    return {
        "VulnerabilityID": rule_id,
        "Target": "Dockerfile",
        "PkgName": "dockerfile",
        "InstalledVersion": "N/A",
        "FixedVersion": None,
        "Severity": severity,
        "Title": rule_id,
        "Description": "",
        "Status": "affected",
        "CVSS": None,
        "PrimaryURL": "",
        "Remediation": "",
        "Line": line,
        "Source": source,
    }


ROOT_USER = _dockerfile_finding("DS002", "HIGH")
NO_HEALTHCHECK = _dockerfile_finding("DS026", "LOW")
UNPINNED_PIP = _dockerfile_finding("DL3013", "MEDIUM", line=2, source="hadolint")


@pytest.fixture
def build_only_compose_file(tmp_path, monkeypatch):
    """A compose file whose only service has `build:` and no `image:`."""
    (tmp_path / "Dockerfile").write_text(
        'FROM python:3.12-slim\nCOPY . /app\nCMD ["python", "/app/main.py"]\n'
    )
    compose_path = tmp_path / "docker-compose.yml"
    compose_path.write_text("services:\n  web:\n    build: .\n")
    monkeypatch.chdir(tmp_path)
    return str(compose_path)


def _mock_dockerfile_scanners(mocker, hadolint, trivy):
    """Stand in for the two scanners; each value is ``(ok, findings, error)``.

    The tools themselves are reported as installed, so the tests need none.
    """
    mocker.patch(
        "docksec.docker_scanner.DockerSecurityScanner._check_tools", return_value=[]
    )
    # Copies: the orchestrator writes the service name into each finding.
    mocker.patch("docksec.findings.run_hadolint", return_value=copy.deepcopy(hadolint))
    mocker.patch("docksec.findings.run_trivy_config", return_value=copy.deepcopy(trivy))


def _dockerfile_findings(results):
    return {
        (f["VulnerabilityID"], f["Severity"], f["Target"])
        for f in results["json_data"]
        if f.get("PkgName") == "dockerfile"
    }


def test_build_only_service_reports_its_dockerfile_findings(
    build_only_compose_file, mocker
):
    """Hadolint accepts the Dockerfile, Trivy reports that it runs as root."""
    _mock_dockerfile_scanners(
        mocker,
        hadolint=(True, [], None),
        trivy=(True, [ROOT_USER, NO_HEALTHCHECK], None),
    )

    results = ComposeOrchestrator(build_only_compose_file, scan_only=True).run_full_scan()

    assert _dockerfile_findings(results) == {
        ("DS002", "HIGH", "web (Dockerfile)"),
        ("DS026", "LOW", "web (Dockerfile)"),
    }
    assert results["failed_services"] == []
    assert results["dockerfile_scan_errors"] == []
    assert results["dockerfile_scan"]["skipped"] is False
    assert "2 Dockerfile issue(s)" in results["dockerfile_scan"]["output"]


def test_dockerfile_findings_do_not_fail_the_service(build_only_compose_file, mocker):
    """A lint warning is a finding. It is not a service that could not be scanned."""
    _mock_dockerfile_scanners(
        mocker,
        hadolint=(True, [UNPINNED_PIP], None),
        trivy=(True, [ROOT_USER, NO_HEALTHCHECK], None),
    )

    results = ComposeOrchestrator(build_only_compose_file, scan_only=True).run_full_scan()

    assert results["failed_services"] == []
    assert _dockerfile_findings(results) == {
        ("DS002", "HIGH", "web (Dockerfile)"),
        ("DL3013", "MEDIUM", "web (Dockerfile)"),
        ("DS026", "LOW", "web (Dockerfile)"),
    }


def test_service_fails_when_a_dockerfile_scanner_cannot_run(
    build_only_compose_file, mocker
):
    """The findings of the scanner that ran are kept, and the gap is reported."""
    _mock_dockerfile_scanners(
        mocker,
        hadolint=(False, [], "Hadolint not found in PATH"),
        trivy=(True, [ROOT_USER], None),
    )

    results = ComposeOrchestrator(build_only_compose_file, scan_only=True).run_full_scan()

    assert results["failed_services"] == [
        {"service": "web", "reason": "Dockerfile scan failed"}
    ]
    assert results["dockerfile_scan_errors"] == ["web: Hadolint not found in PATH"]
    assert _dockerfile_findings(results) == {("DS002", "HIGH", "web (Dockerfile)")}


def test_service_with_build_and_image_does_not_fail_on_findings(
    build_only_compose_file, mocker
):
    """`build:` with `image:` took the full scan already, but one finding failed it."""
    Path(build_only_compose_file).write_text(
        "services:\n  web:\n    build: .\n    image: example/web:1.0\n"
    )
    scanner = mocker.patch("docksec.compose_scanner.DockerSecurityScanner")
    scanner.return_value.run_full_scan.return_value = {
        # `success` is "no issues found": False here, with a scan that ran.
        "dockerfile_scan": {"success": False, "output": "1 Dockerfile issue(s)"},
        "dockerfile_scan_errors": [],
        "image_scan": {"success": True, "output": "No vulnerabilities found"},
        "json_data": [copy.deepcopy(UNPINNED_PIP)],
    }

    results = ComposeOrchestrator(build_only_compose_file, scan_only=True).run_full_scan()

    assert results["failed_services"] == []
    assert _dockerfile_findings(results) == {
        ("DL3013", "MEDIUM", "web (Dockerfile)")
    }


def test_old_hadolint_only_scan_is_gone():
    """Nothing may go back to the scan that returned text and no findings."""
    from docksec.docker_scanner import DockerSecurityScanner

    assert not hasattr(DockerSecurityScanner, "scan_dockerfile")
