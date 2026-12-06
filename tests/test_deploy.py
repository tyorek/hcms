import subprocess


def test_install_dry_run_prints_the_gated_steps():
    result = subprocess.run(["bash", "deploy/install.sh", "--dry-run"], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert "pytest" in result.stdout
    assert "hcms.service" in result.stdout
    assert "three newest" in result.stdout


def test_provision_script_refuses_to_run_off_the_hypervisor():
    result = subprocess.run(["bash", "deploy/provision-lxc.sh", "--dry-run"], capture_output=True, text=True, check=False)
    assert result.returncode == 2
    assert "Proxmox" in result.stderr


def test_shell_scripts_parse():
    for path in (
        "deploy/install.sh",
        "deploy/provision-lxc.sh",
        "deploy/heartbeat.sh",
        "deploy/target/hcms-unbound-apply",
        "scripts/sanitize-export.sh",
        "scripts/self-backup.sh",
        "scripts/publish.sh",
        "deploy/pibox/offsite-sync.sh",
        "deploy/pibox/nextcloud-pull.sh",
    ):
        result = subprocess.run(["bash", "-n", path], capture_output=True, text=True, check=False)
        assert result.returncode == 0, result.stderr
