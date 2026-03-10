"""Network namespace management for API Shield.

Creates an isolated network environment where Claude runs.
This cannot be bypassed without root privileges.

Platform support:
- Linux: Full enforcement via network namespaces + iptables
- macOS: Full enforcement via pf (packet filter) block rules.
  pf blocks ALL direct HTTP/HTTPS connections from non-root users.
  Claude MUST use the proxy (via env vars). The proxy runs as root
  and is excluded from the block rules.
"""

import os
import platform
import pwd
import shlex
import subprocess
import logging

logger = logging.getLogger("api-shield")

NS_NAME = "apishield"
VETH_HOST = "veth-shield-h"
VETH_NS = "veth-shield-ns"
HOST_IP = "10.200.1.1"
NS_IP = "10.200.1.2"
SUBNET = "10.200.1.0/24"

# macOS pf anchor name and paths
PF_ANCHOR = "com.api-shield"
PF_CONF = "/etc/pf.conf"
PF_CONF_BACKUP = "/etc/pf.conf.apishield.bak"
PF_RULES_PATH = "/tmp/api-shield-pf.conf"


def _run(cmd: str, check=True):
    """Run a shell command, logging it."""
    logger.debug(f"Running: {cmd}")
    return subprocess.run(
        shlex.split(cmd), check=check,
        capture_output=True, text=True,
    )


def is_linux() -> bool:
    return platform.system() == "Linux"


def is_macos() -> bool:
    return platform.system() == "Darwin"


def create_namespace(proxy_port: int = 8080, config: dict = None):
    """Create network isolation enforcing proxy usage.

    On Linux: uses network namespaces + iptables (full isolation).
    On macOS: uses pf block rules (blocks direct 80/443 from non-root).
    """
    if is_linux():
        _create_namespace_linux(proxy_port, config)
    elif is_macos():
        _create_pf_rules_macos(proxy_port, config)
    else:
        logger.warning(
            f"Unsupported platform '{platform.system()}' for network isolation. "
            "Running in Tier 2 only (proxy env vars)."
        )


def _create_namespace_linux(proxy_port: int, config: dict = None):
    """Linux: Full network namespace isolation with iptables redirect.

    After this, any process launched inside the namespace has ALL HTTP/HTTPS
    traffic routed through the proxy, enforced by the kernel.
    """
    cfg = config.get("namespace", {}) if config else {}
    ns = cfg.get("name", NS_NAME)
    host_ip = cfg.get("veth_host_ip", HOST_IP)
    ns_ip = cfg.get("veth_ns_ip", NS_IP)

    # Clean up any previous run
    destroy_namespace(config)

    # 1. Create namespace
    _run(f"ip netns add {ns}")

    # 2. Create veth pair
    _run(f"ip link add {VETH_HOST} type veth peer name {VETH_NS}")

    # 3. Move one end into namespace
    _run(f"ip link set {VETH_NS} netns {ns}")

    # 4. Configure host side
    _run(f"ip addr add {host_ip}/24 dev {VETH_HOST}")
    _run(f"ip link set {VETH_HOST} up")

    # 5. Configure namespace side
    _run(f"ip netns exec {ns} ip addr add {ns_ip}/24 dev {VETH_NS}")
    _run(f"ip netns exec {ns} ip link set {VETH_NS} up")
    _run(f"ip netns exec {ns} ip link set lo up")
    _run(f"ip netns exec {ns} ip route add default via {host_ip}")

    # 6. Enable IP forwarding on host
    _run("sysctl -w net.ipv4.ip_forward=1")

    # 7. NAT for outbound traffic from namespace
    _run(f"iptables -t nat -A POSTROUTING -s {SUBNET} -j MASQUERADE")

    # 8. CRITICAL: Inside the namespace, redirect all HTTP/HTTPS traffic
    #    to the transparent proxy on the host side.
    _run(
        f"ip netns exec {ns} iptables -t nat -A OUTPUT "
        f"-p tcp --dport 80 -j DNAT --to-destination {host_ip}:{proxy_port}"
    )
    _run(
        f"ip netns exec {ns} iptables -t nat -A OUTPUT "
        f"-p tcp --dport 443 -j DNAT --to-destination {host_ip}:{proxy_port}"
    )

    # 9. Allow forwarding from namespace to host
    _run(f"iptables -A FORWARD -i {VETH_HOST} -j ACCEPT")
    _run(f"iptables -A FORWARD -o {VETH_HOST} -j ACCEPT")

    logger.info(
        f"Namespace '{ns}' created. All HTTP/HTTPS traffic from "
        f"processes inside will be routed through proxy at {host_ip}:{proxy_port}."
    )


def _create_pf_rules_macos(proxy_port: int, config: dict = None):
    """macOS: Use pf block rules for kernel-level traffic enforcement.

    Blocks ALL direct outbound TCP connections on ports 80/443 from
    non-root users. Claude (non-root) MUST use the proxy via env vars.
    The proxy runs as root and is excluded from the block.
    """
    # Clean up any previous rules
    _destroy_pf_rules_macos()

    # 1. Backup /etc/pf.conf
    if os.path.exists(PF_CONF) and not os.path.exists(PF_CONF_BACKUP):
        _run(f"cp {PF_CONF} {PF_CONF_BACKUP}")

    # 2. Add anchor reference to /etc/pf.conf if not already present
    if os.path.exists(PF_CONF):
        with open(PF_CONF) as f:
            pf_content = f.read()
    else:
        pf_content = ""

    anchor_line = f'anchor "{PF_ANCHOR}"'

    if anchor_line not in pf_content:
        pf_content += "\n" + anchor_line + "\n"
        with open(PF_CONF, "w") as f:
            f.write(pf_content)
        _run(f"pfctl -f {PF_CONF}", check=False)

    # 3. Write anchor rules
    rules = generate_pf_anchor_rules()
    with open(PF_RULES_PATH, "w") as f:
        f.write(rules)

    # 4. Load anchor rules
    _run(f"pfctl -a {PF_ANCHOR} -f {PF_RULES_PATH}")

    # 5. Enable pf
    _run("pfctl -e", check=False)

    logger.info(
        f"macOS pf block rules installed. "
        f"All direct HTTP/HTTPS from non-root users is blocked."
    )


def generate_pf_anchor_rules() -> str:
    """Generate pf anchor rules that block direct HTTP/HTTPS traffic.

    All non-root TCP connections to ports 80/443 are blocked at the
    kernel level. Claude (non-root) MUST use the proxy (via env vars).
    The proxy runs as root and can connect directly.

    `block return` sends RST so clients get immediate "connection refused"
    instead of a timeout.

    Separated from _create_pf_rules_macos for testability.
    """
    return (
        "block return out proto tcp from any to any "
        "port {80, 443} user != root\n"
    )


def verify_pf_active() -> bool:
    """Check that pf anchor block rules are loaded and active."""
    if not is_macos():
        return True

    try:
        sr = _run(f"pfctl -a {PF_ANCHOR} -sr", check=False)
        sr_out = sr.stdout if sr.returncode == 0 else ""

        if parse_pf_verify_output(sr_out):
            logger.debug("pf anchor block rules verified active.")
            return True

        logger.warning("pf anchor block rules not loaded.")
        return False
    except Exception as e:
        logger.error(f"Failed to verify pf rules: {e}")
        return False


def parse_pf_verify_output(sr_stdout: str) -> bool:
    """Parse pfctl -sr output to verify block rules are loaded."""
    return "block" in sr_stdout


def _drop_privileges(username: str):
    """Return a preexec_fn that drops to the given user before exec."""
    def _inner():
        pw = pwd.getpwnam(username)
        os.setgid(pw.pw_gid)
        os.initgroups(username, pw.pw_gid)
        os.setuid(pw.pw_uid)
    return _inner


def exec_in_namespace(cmd: list[str], env: dict = None, config: dict = None):
    """Launch a process inside the network namespace (Linux) or as the original user (macOS).

    On Linux, the process inherits the namespace's network stack, meaning
    all its TCP traffic on :80/:443 is kernel-redirected to the proxy.
    On macOS, the process runs as the original non-root user (via setuid)
    so pf block rules apply. The proxy env vars direct it through mitmproxy.
    """
    full_env = os.environ.copy()
    if env:
        full_env.update(env)

    if is_linux():
        cfg = config.get("namespace", {}) if config else {}
        ns = cfg.get("name", NS_NAME)
        return subprocess.Popen(
            ["ip", "netns", "exec", ns] + cmd,
            env=full_env,
        )
    else:
        # macOS: launch as original (non-root) user so pf rules apply.
        # pf excludes root traffic (mitmproxy), catches everything else.
        # Restore user identity env vars so Claude finds credentials.
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user and os.geteuid() == 0:
            pw = pwd.getpwnam(sudo_user)
            full_env["HOME"] = pw.pw_dir
            full_env["USER"] = sudo_user
            full_env["LOGNAME"] = sudo_user
            full_env["SHELL"] = pw.pw_shell
            return subprocess.Popen(
                cmd, env=full_env,
                preexec_fn=_drop_privileges(sudo_user),
            )
        return subprocess.Popen(cmd, env=full_env)


def destroy_namespace(config: dict = None):
    """Tear down network isolation."""
    if is_linux():
        _destroy_namespace_linux(config)
    elif is_macos():
        _destroy_pf_rules_macos()


def _destroy_namespace_linux(config: dict = None):
    """Tear down Linux namespace, veth pair, and iptables rules."""
    cfg = config.get("namespace", {}) if config else {}
    ns = cfg.get("name", NS_NAME)

    _run(f"ip netns del {ns}", check=False)
    _run(f"ip link del {VETH_HOST}", check=False)
    _run(f"iptables -t nat -D POSTROUTING -s {SUBNET} -j MASQUERADE", check=False)
    _run(f"iptables -D FORWARD -i {VETH_HOST} -j ACCEPT", check=False)
    _run(f"iptables -D FORWARD -o {VETH_HOST} -j ACCEPT", check=False)
    logger.info(f"Namespace '{ns}' destroyed.")


def _destroy_pf_rules_macos():
    """Remove macOS pf firewall rules and restore original system state."""
    # Flush anchor rules
    _run(f"pfctl -a {PF_ANCHOR} -F all", check=False)

    # Restore /etc/pf.conf from backup
    if os.path.exists(PF_CONF_BACKUP):
        _run(f"cp {PF_CONF_BACKUP} {PF_CONF}", check=False)
        _run(f"pfctl -f {PF_CONF}", check=False)
        os.unlink(PF_CONF_BACKUP)

    # Remove temp files
    if os.path.exists(PF_RULES_PATH):
        os.unlink(PF_RULES_PATH)

    logger.info("macOS pf rules removed and system config restored.")
