#!/usr/bin/env python3
import json
import os
import platform
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import click
from cryptography.hazmat.primitives import hashes

VERSION = "1.0.0"
DEFAULT_API_BASE = "https://vpn-gateway-manager.runsite.app"


def normalize_base_url(url: str | None) -> str:
    cleaned = str(url or "").strip().rstrip("/")
    return cleaned or DEFAULT_API_BASE


def get_config_paths() -> tuple[Path, Path, Path]:
    home_raw = (os.environ.get("HOME") or "").strip()
    if not home_raw:
        try:
            home_raw = str(Path.home()).strip()
        except Exception:
            home_raw = ""
    if not home_raw:
        click.echo("Unable to determine HOME directory", err=True)
        sys.exit(1)

    config_dir = Path(home_raw) / ".vpn-tool"
    return config_dir, config_dir / "auth.json", config_dir / "session"


def ensure_config_dir(config_dir: Path) -> None:
    config_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(config_dir, stat.S_IRWXU)


def remove_file_ignore_missing(file_path: Path) -> None:
    try:
        file_path.unlink()
    except FileNotFoundError:
        pass


def sha256_hex(data: bytes) -> str:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize().hex()


def hash_pin(pin: str) -> str:
    return sha256_hex(str(pin).encode("utf-8"))


def generate_pin_id(pin_hash: str) -> str:
    return sha256_hex(f"pin-id:{pin_hash}".encode("utf-8"))[:16]


def is_registered(auth_file: Path) -> bool:
    return auth_file.is_file()


def is_logged_in(session_file: Path) -> bool:
    try:
        content = session_file.read_text(encoding="utf-8").strip()
        return content == "logged_in"
    except FileNotFoundError:
        return False
    except OSError:
        return False


def load_auth(auth_file: Path) -> dict | None:
    try:
        raw = auth_file.read_text(encoding="utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return None
        pin_hash = str(parsed.get("pin_hash") or "").strip().lower()
        if not pin_hash:
            return None
        pin_id = str(parsed.get("pin_id") or "").strip() or generate_pin_id(pin_hash)
        return {
            "version": int(parsed.get("version") or 1),
            "pin_hash": pin_hash,
            "pin_id": pin_id,
        }
    except Exception:
        return None


def load_pin_hash(auth_file: Path) -> str | None:
    auth = load_auth(auth_file)
    return auth["pin_hash"] if auth else None


def save_auth(auth_file: Path, pin: str) -> dict:
    pin_hash = hash_pin(pin)
    pin_id = generate_pin_id(pin_hash)
    payload = {
        "version": 1,
        "pin_hash": pin_hash,
        "pin_id": pin_id,
    }
    encoded = json.dumps(payload, indent=2) + "\n"
    auth_file.write_text(encoded, encoding="utf-8")
    os.chmod(auth_file, stat.S_IRUSR | stat.S_IWUSR)
    return payload


def set_session(session_file: Path, state: str) -> None:
    session_file.write_text(str(state), encoding="utf-8")
    os.chmod(session_file, stat.S_IRUSR | stat.S_IWUSR)


def ask_line(prompt_text: str) -> str:
    try:
        value = input(prompt_text)
        return str(value or "").strip()
    except EOFError:
        return ""


def verify_pin(auth_file: Path, flag_pin: str | None, prompt_text: str) -> bool:
    stored = load_pin_hash(auth_file)
    if not stored:
        return False

    if flag_pin is not None and str(flag_pin).strip() != "":
        pin = str(flag_pin).strip()
    else:
        pin = ask_line(prompt_text)

    if not pin:
        return False
    return hash_pin(pin) == stored


def resolve_new_pin(
    flag_pin: str | None,
    flag_confirm_pin: str | None,
    pin_prompt: str,
    confirm_prompt: str,
) -> str:
    has_flag_pin = flag_pin is not None and str(flag_pin).strip() != ""
    if has_flag_pin:
        pin = str(flag_pin).strip()
    else:
        pin = ask_line(pin_prompt)

    if not pin:
        raise click.ClickException("PIN cannot be empty.")

    has_confirm_flag = flag_confirm_pin is not None and str(flag_confirm_pin).strip() != ""
    if has_confirm_flag:
        confirm = str(flag_confirm_pin).strip()
    elif not has_flag_pin:
        confirm = ask_line(confirm_prompt)
    else:
        return pin

    if pin != confirm:
        raise click.ClickException("PINs do not match.")
    return pin


def require_login(config_dir: Path, auth_file: Path, session_file: Path, flag_pin: str | None) -> None:
    if not is_registered(auth_file):
        click.echo("Not registered. Run: vpn-tool auth register", err=True)
        sys.exit(1)

    if is_logged_in(session_file):
        return

    if flag_pin is not None and str(flag_pin).strip() != "":
        if not verify_pin(auth_file, flag_pin, "Enter PIN: "):
            click.echo("Invalid PIN.", err=True)
            sys.exit(1)
        ensure_config_dir(config_dir)
        set_session(session_file, "logged_in")
        return

    click.echo("Not logged in. Run: vpn-tool auth login", err=True)
    sys.exit(1)


def parse_body(raw_text: str):
    trimmed = raw_text.lstrip()
    if trimmed.startswith("{") or trimmed.startswith("["):
        try:
            return json.loads(raw_text)
        except json.JSONDecodeError:
            return raw_text
    return raw_text


def api_request(api_base: str, method: str, endpoint: str) -> int:
    base = normalize_base_url(api_base)
    url = f"{base}{endpoint}"
    upper_method = method.upper()
    data = b"" if upper_method == "POST" else None

    req = urllib.request.Request(
        url,
        data=data,
        method=upper_method,
        headers={"Accept": "application/json"},
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            status = int(resp.getcode() or 0)
            raw_text = resp.read().decode("utf-8", errors="replace")
            parsed = parse_body(raw_text)
            click.echo(json.dumps({"status": status, "body": parsed}, indent=2))
            return 0 if 200 <= status < 300 else 1
    except urllib.error.HTTPError as err:
        status = int(err.code or 0)
        raw_text = ""
        try:
            raw_text = err.read().decode("utf-8", errors="replace")
        except Exception:
            raw_text = str(err)
        parsed = parse_body(raw_text)
        click.echo(json.dumps({"status": status, "body": parsed}, indent=2))
        return 1
    except Exception as err:
        message = getattr(err, "reason", None) or str(err)
        click.echo(json.dumps({"status": 0, "body": {"error": str(message)}}, indent=2), err=True)
        return 1


def resolve_api_base(flag_val: str | None) -> str:
    if flag_val is not None and str(flag_val).strip() != "":
        return normalize_base_url(flag_val)
    env_val = (os.environ.get("VPN_API_BASE") or "").strip()
    if env_val:
        return normalize_base_url(env_val)
    return DEFAULT_API_BASE


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=VERSION, prog_name="vpn-tool")
@click.option(
    "--api-base",
    default=None,
    help="VPN Gateway API base URL",
)
@click.option(
    "--pin",
    default=None,
    help="PIN value",
)
@click.pass_context
def cli(ctx: click.Context, api_base: str | None, pin: str | None) -> None:
    """VPN Gateway Manager CLI"""
    ctx.ensure_object(dict)
    ctx.obj["api_base"] = resolve_api_base(api_base)
    ctx.obj["pin"] = pin


@cli.group("auth")
def auth_group() -> None:
    """Manage local PIN authentication"""


@auth_group.command("register")
@click.option("--pin", "reg_pin", default=None, help="PIN value")
@click.option("--confirm-pin", "confirm_pin", default=None, help="Confirm PIN value")
@click.pass_context
def auth_register(ctx: click.Context, reg_pin: str | None, confirm_pin: str | None) -> None:
    """Register a new PIN"""
    config_dir, auth_file, session_file = get_config_paths()
    if is_registered(auth_file):
        raise click.ClickException("PIN already registered.")

    effective_pin = reg_pin if (reg_pin is not None and str(reg_pin).strip() != "") else ctx.obj.get("pin")
    pin_val = resolve_new_pin(effective_pin, confirm_pin, "Enter new PIN: ", "Confirm new PIN: ")

    ensure_config_dir(config_dir)
    auth_record = save_auth(auth_file, pin_val)
    set_session(session_file, "logged_out")
    click.echo(f"PIN registered successfully (pin_id: {auth_record['pin_id']}).")
    click.echo("Run: vpn-tool auth login")


@auth_group.command("login")
@click.option("--pin", "login_pin", default=None, help="PIN value")
@click.pass_context
def auth_login(ctx: click.Context, login_pin: str | None) -> None:
    """Login with PIN"""
    config_dir, auth_file, session_file = get_config_paths()
    if not is_registered(auth_file):
        raise click.ClickException("No PIN registered. Run: vpn-tool auth register")

    effective_pin = login_pin if (login_pin is not None and str(login_pin).strip() != "") else ctx.obj.get("pin")
    if not verify_pin(auth_file, effective_pin, "Enter PIN: "):
        raise click.ClickException("Invalid PIN.")

    ensure_config_dir(config_dir)
    set_session(session_file, "logged_in")
    click.echo("Login successful.")


@auth_group.command("logout")
@click.option("--pin", "logout_pin", default=None, help="PIN value")
@click.pass_context
def auth_logout(ctx: click.Context, logout_pin: str | None) -> None:
    """Logout"""
    _, auth_file, session_file = get_config_paths()
    if not is_registered(auth_file):
        raise click.ClickException("No PIN registered.")

    effective_pin = logout_pin if (logout_pin is not None and str(logout_pin).strip() != "") else ctx.obj.get("pin")
    if not verify_pin(auth_file, effective_pin, "Enter PIN: "):
        raise click.ClickException("Invalid PIN.")

    remove_file_ignore_missing(session_file)
    click.echo("Logout successful.")


@auth_group.command("status")
def auth_status() -> None:
    """Show authentication status"""
    _, auth_file, session_file = get_config_paths()
    registered = is_registered(auth_file)
    logged_in = is_logged_in(session_file)
    auth_record = load_auth(auth_file) if registered else None

    click.echo(f"Registered: {'yes' if registered else 'no'}")
    if auth_record:
        click.echo(f"PIN ID: {auth_record['pin_id']}")
    click.echo(f"Logged in: {'yes' if logged_in else 'no'}")


@auth_group.command("reset")
@click.option("--pin", "reset_pin", default=None, help="New PIN value")
@click.option("--confirm-pin", "confirm_pin", default=None, help="Confirm new PIN value")
@click.pass_context
def auth_reset(ctx: click.Context, reset_pin: str | None, confirm_pin: str | None) -> None:
    """Reset PIN"""
    config_dir, auth_file, session_file = get_config_paths()
    if not is_registered(auth_file):
        raise click.ClickException("No PIN registered.")

    if not verify_pin(auth_file, None, "Enter current PIN: "):
        raise click.ClickException("Invalid current PIN.")

    effective_pin = reset_pin if (reset_pin is not None and str(reset_pin).strip() != "") else ctx.obj.get("pin")
    new_pin_val = resolve_new_pin(effective_pin, confirm_pin, "Enter new PIN: ", "Confirm new PIN: ")

    ensure_config_dir(config_dir)
    auth_record = save_auth(auth_file, new_pin_val)
    remove_file_ignore_missing(session_file)
    click.echo(f"PIN reset successfully (pin_id: {auth_record['pin_id']}).")


@auth_group.command("remove")
@click.option("--pin", "remove_pin", default=None, help="PIN value")
@click.pass_context
def auth_remove(ctx: click.Context, remove_pin: str | None) -> None:
    """Remove authentication"""
    _, auth_file, session_file = get_config_paths()
    if not is_registered(auth_file):
        raise click.ClickException("No PIN registered.")

    effective_pin = remove_pin if (remove_pin is not None and str(remove_pin).strip() != "") else ctx.obj.get("pin")
    if not verify_pin(auth_file, effective_pin, "Enter PIN: "):
        raise click.ClickException("Invalid PIN.")

    for path_item in (auth_file, session_file):
        remove_file_ignore_missing(path_item)
    click.echo("Authentication removed.")


@cli.command("gnu")
@click.pass_context
def gnu_cmd(ctx: click.Context) -> None:
    """Show runtime and environment details"""
    config_dir, auth_file, session_file = get_config_paths()
    require_login(config_dir, auth_file, session_file, ctx.obj.get("pin"))

    termux_version = os.environ.get("TERMUX_VERSION") or ""
    info = {
        "cli_version": VERSION,
        "api_base": ctx.obj["api_base"],
        "option_parser": "click (Python)",
        "python_version": platform.python_version(),
        "termux": bool(termux_version),
        "termux_version": termux_version,
        "shell": os.environ.get("SHELL") or "",
        "sysname": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "config_dir": str(config_dir),
    }
    click.echo(json.dumps(info, indent=2))


@cli.command("healthz")
@click.pass_context
def healthz_cmd(ctx: click.Context) -> None:
    """Check gateway health"""
    config_dir, auth_file, session_file = get_config_paths()
    require_login(config_dir, auth_file, session_file, ctx.obj.get("pin"))
    code = api_request(ctx.obj["api_base"], "GET", "/api/healthz")
    sys.exit(code)


@cli.command("countries")
@click.pass_context
def countries_cmd(ctx: click.Context) -> None:
    """List supported VPN countries"""
    config_dir, auth_file, session_file = get_config_paths()
    require_login(config_dir, auth_file, session_file, ctx.obj.get("pin"))
    code = api_request(ctx.obj["api_base"], "GET", "/api/vpn/countries")
    sys.exit(code)


for action in ("create", "connect", "disconnect"):
    @cli.command(name=action, help=f"Run {action} for a country")
    @click.option("-c", "--country", "country_code", required=True, help="Country ISO code")
    @click.pass_context
    def country_action_cmd(ctx: click.Context, country_code: str, _action: str = action) -> None:
        config_dir, auth_file, session_file = get_config_paths()
        require_login(config_dir, auth_file, session_file, ctx.obj.get("pin"))
        query = urllib.parse.urlencode({"countryCode": country_code})
        code = api_request(ctx.obj["api_base"], "POST", f"/api/vpn/{_action}?{query}")
        sys.exit(code)


@cli.command("status")
@click.option("-c", "--country", "country_code", required=True, help="Country ISO code")
@click.pass_context
def status_cmd(ctx: click.Context, country_code: str) -> None:
    """Check VPN session status for a country"""
    config_dir, auth_file, session_file = get_config_paths()
    require_login(config_dir, auth_file, session_file, ctx.obj.get("pin"))
    query = urllib.parse.urlencode({"countryCode": country_code})
    code = api_request(ctx.obj["api_base"], "GET", f"/api/vpn/status?{query}")
    sys.exit(code)


@cli.command("test")
@click.option("-m", "--ms", "ms_delay", default="100", show_default=True, help="Milliseconds delay")
@click.pass_context
def test_cmd(ctx: click.Context, ms_delay: str) -> None:
    """Test gateway latency with a sleep delay"""
    config_dir, auth_file, session_file = get_config_paths()
    require_login(config_dir, auth_file, session_file, ctx.obj.get("pin"))
    query = urllib.parse.urlencode({"ms": str(ms_delay)})
    code = api_request(ctx.obj["api_base"], "GET", f"/api/vpn/test/sleep?{query}")
    sys.exit(code)


@cli.command("ip")
@click.option("-c", "--country", "country_code", required=True, help="Country ISO code")
@click.option("-n", "--count", "ip_count", default="10", show_default=True, help="Number of IPs")
@click.pass_context
def ip_cmd(ctx: click.Context, country_code: str, ip_count: str) -> None:
    """Generate VPN IP addresses for a country"""
    config_dir, auth_file, session_file = get_config_paths()
    require_login(config_dir, auth_file, session_file, ctx.obj.get("pin"))
    query = urllib.parse.urlencode({"countryCode": country_code, "count": str(ip_count)})
    code = api_request(ctx.obj["api_base"], "POST", f"/api/vpn/ip?{query}")
    sys.exit(code)


if __name__ == "__main__":
    cli()
