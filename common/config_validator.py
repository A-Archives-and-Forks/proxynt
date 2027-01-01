"""
Server security configuration validation and P2P signal switch helpers.

Rules:
- Empty tunnel password or (when admin enabled) empty/missing admin_password is rejected
- Reusing the same password for tunnel and admin panel is rejected
- Non-empty passwords shorter than 16 characters are allowed to start, returning
  non-blocking security warning messages (never containing plaintext passwords)
- N4 P2P UDP signal service is disabled by default (requires explicit p2p_enable: true)
"""

from typing import Any, List, Mapping

MIN_RECOMMENDED_PASSWORD_LEN = 16
MIN_PASSWORD_LEN = MIN_RECOMMENDED_PASSWORD_LEN


def validate_server_passwords(server_config: Mapping[str, Any]) -> List[str]:
    """
    Validate tunnel password and (if enabled) admin password.

    Returns a list of security warning messages (e.g. for passwords < 16 chars)
    and raises ValueError only for empty passwords or tunnel/admin password reuse.
    Never includes plaintext passwords in warnings or exceptions.
    """
    warnings: List[str] = []

    tunnel_pwd = server_config.get("password")
    if not isinstance(tunnel_pwd, str) or len(tunnel_pwd) == 0:
        raise ValueError("Server tunnel password cannot be empty")
    if len(tunnel_pwd) < MIN_RECOMMENDED_PASSWORD_LEN:
        warnings.append(
            f"Security warning: server tunnel password is shorter than {MIN_RECOMMENDED_PASSWORD_LEN} characters; "
            "recommend using a randomly generated high-entropy key (>= 16 characters)"
        )

    admin_cfg = server_config.get("admin") or {}
    if isinstance(admin_cfg, Mapping) and admin_cfg.get("enable", False):
        admin_pwd = admin_cfg.get("admin_password")
        if not isinstance(admin_pwd, str) or len(admin_pwd) == 0:
            raise ValueError("Admin password must be explicitly configured and non-empty when admin panel is enabled")
        if admin_pwd == tunnel_pwd:
            raise ValueError(
                "Admin password must be independent from the tunnel shared password; "
                "reusing the same password is not allowed"
            )
        if len(admin_pwd) < MIN_RECOMMENDED_PASSWORD_LEN:
            warnings.append(
                f"Security warning: admin password is shorter than {MIN_RECOMMENDED_PASSWORD_LEN} characters; "
                "recommend using a stronger password (>= 16 characters)"
            )

    return warnings


def should_start_p2p_signal(server_config: Mapping[str, Any]) -> bool:
    """Return True only when p2p_enable is explicitly truthy in server_config (default False)."""
    return bool(server_config.get("p2p_enable", False))
