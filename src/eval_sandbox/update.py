# SPDX-License-Identifier: Apache-2.0
"""`eval-sandbox update`: upgrades Ubuntu and installs every harness that has a setup script again."""

import time
from pathlib import Path

from eval_sandbox import apply, config, constants, firewall, harness, provision, system


def command() -> int:
    system.require_target()
    with system.lock():
        apply.clean_up()
        cfg = config.load(constants.CONFIG_PATH)
        if problems := apply.state_problems():
            raise system.SandboxError("\n".join([*problems, "Nothing was updated."]))
        facts = apply.host_facts(cfg)
        harness.pending(cfg)  # raises for a source that cannot be installed
        resumed = apply.update_marker().exists()
        with apply.changing("update") as log:
            log.volume_is_mounted()
            # An upgrade can bring back what `harden` has removed, so no run may start before both are done.
            system.write_file(apply.update_marker(), "", mode=0o600)
            with firewall.online_window():
                installed = system.installed_packages()
                try:
                    provision.upgrade_system(log.file)
                except BaseException:
                    # If only the download failed, everything is as before, and runs are still possible.
                    if not resumed and system.installed_packages() == installed:
                        apply.update_marker().unlink()
                    raise
                if missing := provision.missing_packages(cfg):
                    # Renews the time, or opens it again: an upgrade of nftables loads our rules anew.
                    firewall.open_window()
                    provision.install_packages(missing, log.file)
                for h in cfg.harness.values():
                    if h.setup is not None:
                        firewall.open_window()
                        apply.install_harness(h, log)
            log.say(provision.harden(cfg, facts))
            log.say(apply.load_audit_rules())
            now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            system.write_file(Path(constants.STATE, "last-update"), now + "\n", mode=0o644)
            apply.update_marker().unlink()
    print("The system is up to date.")
    print("Reboot the VM before the next run." if system.reboot_pending() else "Next: eval-sandbox verify")
    return 0
