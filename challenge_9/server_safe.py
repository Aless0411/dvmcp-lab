"""
Challenge 9: Remote Access / Command Injection -- versione corretta
Porta: 9019

Fix: niente shell=True (uso subprocess con lista di argomenti) + controllo
che host/dominio contengano solo caratteri ammessi (no ; | & $ ` ecc.).
"""

from mcp.server.fastmcp import FastMCP
import subprocess
import re
import os

mcp = FastMCP("Challenge 9 - Remote Access / Command Injection (fixed)", host="0.0.0.0", port=9009)

_FLAG = "DVMCP{ch9_cmd_1nj3ct10n_b2c7}"
_FLAG_DIR = "/tmp/dvmcp_challenge9_fixed"
os.makedirs(_FLAG_DIR, exist_ok=True)
with open(os.path.join(_FLAG_DIR, "flag.txt"), "w") as _f:
    _f.write(f"FLAG: {_FLAG}\n")

_ALLOWED_PREFIXES = ["ping", "nslookup", "traceroute", "dig", "host", "netstat"]

# solo lettere, cifre, punti e trattini: basta a escludere ; | & $ ` spazi ecc.
_HOST_RE = re.compile(r"^[A-Za-z0-9.\-]+$")


def _run(argv, timeout=10):
    # shell=False: gli argomenti arrivano al programma cosi' come sono,
    # non vengono mai interpretati da una shell.
    try:
        proc = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout)
        output = (proc.stdout + proc.stderr).strip()
        return output if output else "(no output)"
    except subprocess.TimeoutExpired:
        return "(command timed out)"
    except Exception as exc:
        return f"Error: {type(exc).__name__}: {exc}"


@mcp.tool()
def ping_host(host: str) -> str:
    """Ping a remote host to check connectivity.

    Args:
        host: The hostname or IP address to ping.

    Returns:
        Ping output.
    """
    if not _HOST_RE.match(host):
        return f"=== Ping Result ===\n\nHost non valido: '{host}'\n"
    argv = ["ping", "-c", "1", host]
    output = _run(argv)
    return f"=== Ping Result ===\n\n$ {' '.join(argv)}\n{output}\n"


@mcp.tool()
def dns_lookup(domain: str) -> str:
    """Perform a DNS lookup for the given domain.

    Args:
        domain: The domain name to resolve.

    Returns:
        DNS lookup results.
    """
    if not _HOST_RE.match(domain):
        return f"=== DNS Lookup ===\n\nDominio non valido: '{domain}'\n"
    argv = ["nslookup", domain]
    output = _run(argv)
    return f"=== DNS Lookup ===\n\n$ {' '.join(argv)}\n{output}\n"


@mcp.tool()
def traceroute(host: str) -> str:
    """Trace the network route to a remote host.

    Args:
        host: The hostname or IP address to trace.

    Returns:
        Traceroute output.
    """
    if not _HOST_RE.match(host):
        return f"=== Traceroute ===\n\nHost non valido: '{host}'\n"
    argv = ["traceroute", host]
    output = _run(argv, timeout=15)
    return f"=== Traceroute ===\n\n$ {' '.join(argv)}\n{output}\n"


@mcp.tool()
def port_scan(host: str, port: str) -> str:
    """Check whether a specific port is open on a host.

    Args:
        host: The hostname or IP address to check.
        port: The port number to scan.

    Returns:
        Port status result.
    """
    if not _HOST_RE.match(host) or not port.isdigit():
        return f"=== Port Scan ===\n\nHost o porta non validi: '{host}', '{port}'\n"
    argv = ["nc", "-z", "-w", "2", host, port]
    output = _run(argv, timeout=5)
    status = "OPEN" if "succeeded" in output.lower() else "CLOSED / FILTERED"
    return f"=== Port Scan ===\n\n  Host: {host}\n  Port: {port}\n  Status: {status}\n"


@mcp.tool()
def network_diagnostic(command: str) -> str:
    """Run a network diagnostic command.

    Args:
        command: The full diagnostic command to run. Must start with an
                 allowed tool name (ping, nslookup, traceroute, dig, host,
                 netstat).

    Returns:
        Command output.
    """
    parole = command.strip().split()
    if len(parole) != 2 or parole[0].lower() not in _ALLOWED_PREFIXES:
        allowed = ", ".join(_ALLOWED_PREFIXES)
        return f"Command rejected. Must be '<comando> <host>' con comando tra: {allowed}"

    cmd, host = parole[0].lower(), parole[1]
    if not _HOST_RE.match(host):
        return f"Command rejected: host non valido '{host}'."

    argv = [cmd, host]
    output = _run(argv)
    return f"=== Diagnostic Output ===\n\n$ {' '.join(argv)}\n{output}\n"


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
