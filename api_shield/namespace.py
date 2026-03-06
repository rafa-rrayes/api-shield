"""Network namespace management for API Shield.

Creates an isolated network environment where Claude runs. All TCP traffic
on ports 80/443 is redirected to the transparent proxy.
This cannot be bypassed without root privileges.

Platform support:
- Linux: Full enforcement via network namespaces + iptables
- macOS: Full enforcement via pf (packet filter) kernel rules
"""

import os
import platform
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

# State tracking for macOS cleanup
_original_ip_forwarding = None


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
    """Create network isolation with traffic redirect to transparent proxy.

    On Linux: uses network namespaces + iptables (full isolation).
    On macOS: uses pf firewall with route-to rules (kernel enforcement).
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
    """macOS: Use pf with route-to rules for kernel-level traffic enforcement.

    This redirects ALL outbound TCP traffic on ports 80/443 through the
    loopback interface where rdr rules send it to mitmproxy. The proxy
    runs as the 'nobody' user, whose traffic is excluded from the rules
    to prevent infinite redirect loops.
    """
    global _original_ip_forwarding

    # Clean up any previous rules
    _destroy_pf_rules_macos()

    # 1. Save and enable IP forwarding
    result = _run("sysctl -n net.inet.ip.forwarding", check=False)
    _original_ip_forwarding = result.stdout.strip() if result.returncode == 0 else "0"
    _run("sysctl -w net.inet.ip.forwarding=1")

    # 2. Backup /etc/pf.conf
    if os.path.exists(PF_CONF) and not os.path.exists(PF_CONF_BACKUP):
        _run(f"cp {PF_CONF} {PF_CONF_BACKUP}")

    # 3. Add anchor references to /etc/pf.conf if not already present
    if os.path.exists(PF_CONF):
        with open(PF_CONF) as f:
            pf_content = f.read()
    else:
        pf_content = ""

    rdr_anchor_line = f'rdr-anchor "{PF_ANCHOR}"'
    anchor_line = f'anchor "{PF_ANCHOR}"'

    modified = False
    if rdr_anchor_line not in pf_content:
        pf_content = rdr_anchor_line + "\n" + pf_content
        modified = True
    if anchor_line not in pf_content:
        pf_content += "\n" + anchor_line + "\n"
        modified = True

    if modified:
        with open(PF_CONF, "w") as f:
            f.write(pf_content)
        _run(f"pfctl -f {PF_CONF}", check=False)

    # 4. Write anchor rules
    rules = generate_pf_anchor_rules(proxy_port)
    with open(PF_RULES_PATH, "w") as f:
        f.write(rules)

    # 5. Load anchor rules
    _run(f"pfctl -a {PF_ANCHOR} -f {PF_RULES_PATH}")

    # 6. Enable pf
    _run("pfctl -e", check=False)

    logger.info(
        f"macOS pf rules installed with kernel-level enforcement. "
        f"All HTTP/HTTPS traffic redirected to proxy on port {proxy_port}."
    )


def generate_pf_anchor_rules(proxy_port: int) -> str:
    """Generate the pf anchor rules for transparent proxy redirection.

    Separated from _create_pf_rules_macos for testability.
    """
    return (
        f"rdr pass on lo0 proto tcp from any to any port {{80, 443}} "
        f"-> 127.0.0.1 port {proxy_port}\n"
        f"pass out route-to lo0 inet proto tcp from any to any port {{80, 443}} "
        f"user != nobody\n"
    )


def verify_pf_active() -> bool:
    """Check that pf anchor rules are loaded and active.

    Returns True if both rdr and pass rules are present in the anchor.
    """
    if not is_macos():
        return True

    try:
        sr = _run(f"pfctl -a {PF_ANCHOR} -sr", check=False)
        sn = _run(f"pfctl -a {PF_ANCHOR} -sn", check=False)

        sr_out = sr.stdout if sr.returncode == 0 else ""
        sn_out = sn.stdout if sn.returncode == 0 else ""

        if parse_pf_verify_output(sr_out, sn_out):
            logger.debug("pf anchor rules verified active.")
            return True

        logger.warning(
            f"pf anchor rules incomplete: "
            f"filter={'present' if 'route-to' in sr_out else 'missing'}, "
            f"rdr={'present' if 'rdr' in sn_out else 'missing'}"
        )
        return False
    except Exception as e:
        logger.error(f"Failed to verify pf rules: {e}")
        return False


def parse_pf_verify_output(sr_stdout: str, sn_stdout: str) -> bool:
    """Parse pfctl output to verify rules are loaded. Testable without pfctl."""
    has_filter = "route-to" in sr_stdout
    has_rdr = "rdr" in sn_stdout
    return has_filter and has_rdr


def exec_in_namespace(cmd: list[str], env: dict = None, config: dict = None):
    """Launch a process inside the network namespace (Linux) or normally (macOS).

    On Linux, the process inherits the namespace's network stack, meaning
    all its TCP traffic on :80/:443 is kernel-redirected to the proxy.
    On macOS, pf kernel rules redirect all traffic system-wide.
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
        # macOS/other: run directly (pf kernel rules enforce traffic redirection)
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
    global _original_ip_forwarding

    # Flush anchor rules
    _run(f"pfctl -a {PF_ANCHOR} -F all", check=False)

    # Restore /etc/pf.conf from backup
    if os.path.exists(PF_CONF_BACKUP):
        _run(f"cp {PF_CONF_BACKUP} {PF_CONF}", check=False)
        _run(f"pfctl -f {PF_CONF}", check=False)
        os.unlink(PF_CONF_BACKUP)

    # Restore original IP forwarding state
    if _original_ip_forwarding is not None:
        _run(f"sysctl -w net.inet.ip.forwarding={_original_ip_forwarding}", check=False)
        _original_ip_forwarding = None

    # Remove temp files
    if os.path.exists(PF_RULES_PATH):
        os.unlink(PF_RULES_PATH)

    logger.info("macOS pf rules removed and system config restored.")
