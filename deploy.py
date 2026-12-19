#!/usr/bin/env python3
"""
OS-Agnostic Deployment Script for Wazuh MCP Server
Works on Windows, macOS, and Linux with Docker installed.
"""

import os
import sys
import subprocess
import time
import secrets
import re
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, List

# ANSI colors (will be stripped on Windows if not supported)
class Colors:
    RED = '\033[0;31m'
    GREEN = '\033[0;32m'
    YELLOW = '\033[1;33m'
    BLUE = '\033[0;34m'
    CYAN = '\033[0;36m'
    NC = '\033[0m'  # No Color

    @classmethod
    def strip_colors(cls):
        """Strip colors for Windows without ANSI support"""
        cls.RED = cls.GREEN = cls.YELLOW = cls.BLUE = cls.CYAN = cls.NC = ''


# Detect Windows without ANSI support
if sys.platform == 'win32' and not os.environ.get('ANSICON'):
    Colors.strip_colors()


def print_header():
    """Print deployment header"""
    print(f"{Colors.CYAN}{'=' * 70}{Colors.NC}")
    print(f"{Colors.CYAN}   WAZUH MCP REMOTE SERVER - PRODUCTION DEPLOYMENT{Colors.NC}")
    print(f"{Colors.CYAN}   Version: 5.2.2 | OS-Agnostic Docker Deployment{Colors.NC}")
    print(f"{Colors.CYAN}{'=' * 70}{Colors.NC}\n")


def print_step(message: str):
    """Print step message"""
    print(f"{Colors.BLUE}▶ {message}{Colors.NC}")


def print_success(message: str):
    """Print success message"""
    print(f"{Colors.GREEN}✅ {message}{Colors.NC}")


def print_warning(message: str):
    """Print warning message"""
    print(f"{Colors.YELLOW}⚠️  {message}{Colors.NC}")


def print_error(message: str):
    """Print error message"""
    print(f"{Colors.RED}❌ {message}{Colors.NC}")


def run_command(cmd: List[str], check: bool = True, capture_output: bool = False) -> Optional[subprocess.CompletedProcess]:
    """Run a command and return result"""
    try:
        if capture_output:
            result = subprocess.run(cmd, capture_output=True, text=True, check=check)
            return result
        else:
            subprocess.run(cmd, check=check)
            return None
    except subprocess.CalledProcessError as e:
        if check:
            print_error(f"Command failed: {' '.join(cmd)}")
            print_error(f"Error: {e}")
            sys.exit(1)
        return None
    except FileNotFoundError:
        print_error(f"Command not found: {cmd[0]}")
        sys.exit(1)


def host_port() -> str:
    """The published port: MCP_PORT from the shell, else from .env (what compose uses)."""
    if os.environ.get('MCP_PORT'):
        return os.environ['MCP_PORT']
    env_file = Path('.env')
    port = '3000'
    if env_file.exists():
        # Last assignment wins, as it does for docker compose's env-file parsing
        for line in env_file.read_text().splitlines():
            line = line.strip()
            if line.startswith('MCP_PORT='):
                value = line.split('=', 1)[1].strip().strip('"').strip("'")
                if value:
                    port = value
    return port


def check_docker():
    """Check if Docker is installed and running"""
    print_step("Checking Docker installation...")

    # Check docker command
    result = run_command(['docker', '--version'], capture_output=True)
    if result:
        print_success(f"Docker found: {result.stdout.strip()}")

    # Check docker compose
    result = run_command(['docker', 'compose', 'version'], capture_output=True)
    if result:
        print_success(f"Docker Compose found: {result.stdout.strip()}")

    # Check if Docker daemon is running
    result = run_command(['docker', 'info'], check=False, capture_output=True)
    if result and result.returncode == 0:
        print_success("Docker daemon is running")
    else:
        print_error("Docker daemon is not running. Please start Docker first.")
        sys.exit(1)


def setup_environment():
    """Setup environment configuration"""
    print_step("Setting up environment configuration...")

    env_file = Path('.env')
    env_example = Path('.env.example')

    if not env_file.exists():
        if env_example.exists():
            # Copy .env.example to .env
            with open(env_example, 'r') as src:
                content = src.read()
            with open(env_file, 'w') as dst:
                dst.write(content)
            print_success("Created .env from .env.example")
        else:
            print_error(".env file not found and no .env.example template available")
            sys.exit(1)

    # Validate required variables
    required_vars = ['WAZUH_HOST', 'WAZUH_USER', 'WAZUH_PASS']
    missing_vars = []

    with open(env_file, 'r') as f:
        env_content = f.read()

    values = {}
    for line in env_content.splitlines():
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            key, _, value = line.partition('=')
            values[key.strip()] = value.strip().strip('"').strip("'")
    for var in required_vars:
        value = values.get(var, '')
        # Placeholders from .env.example (e.g. https://your-wazuh-server.com) count as unset
        if not value or 'your-' in value or value.startswith('<') or re.search(r'(^|\.)example\.(com|org|net)$', value):
            missing_vars.append(var)

    if missing_vars:
        print_error("Please configure the following variables in .env:")
        for var in missing_vars:
            print(f"  - {var}")
        print("\nEdit the .env file and run this script again.")
        sys.exit(1)

    print_success("Environment configuration validated")


def ensure_auth_secret():
    """compose runs ENVIRONMENT=production, which refuses to start without AUTH_SECRET_KEY."""
    env_file = Path('.env')
    for line in env_file.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith('AUTH_SECRET_KEY=') and stripped.split('=', 1)[1].strip():
            print_success("Using existing AUTH_SECRET_KEY from .env")
            return
    with open(env_file, 'a') as f:
        f.write(f"\n# Auto-generated token signing key (keep identical across instances)\nAUTH_SECRET_KEY={secrets.token_hex(32)}\n")
    try:
        os.chmod(env_file, 0o600)
    except OSError:
        pass  # Windows doesn't support chmod
    print_success("Generated AUTH_SECRET_KEY in .env")


def generate_api_key() -> str:
    """Ensure MCP_API_KEY is set in .env (the server only reads it from there)."""
    print_step("Configuring API key for client authentication...")

    env_file = Path('.env')

    # Reuse an existing configured key so redeploys don't invalidate live tokens.
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            stripped = line.strip()
            if stripped.startswith('MCP_API_KEY=') and stripped.split('=', 1)[1].strip():
                api_key = stripped.split('=', 1)[1].strip()
                print_success("Using existing MCP_API_KEY from .env")
                return api_key

    # Match the format the server validates: wazuh_ + 43-char url-safe base64 (256 bits).
    api_key = f"wazuh_{secrets.token_urlsafe(32)}"

    # Write it into .env, which docker compose passes to the container as MCP_API_KEY.
    with open(env_file, 'a') as f:
        f.write(f"\n# Auto-generated API key for client authentication\nMCP_API_KEY={api_key}\n")
    try:
        os.chmod(env_file, 0o600)
    except OSError:
        pass  # Windows doesn't support chmod

    print()
    print_success(f"Generated API key: {api_key}")
    print_warning("Saved to .env as MCP_API_KEY - keep it secret")
    print(f"{Colors.CYAN}Exchange it for a bearer token: POST /auth/token with {{\"api_key\": \"<key>\"}}{Colors.NC}")
    print()

    return api_key


def build_and_deploy():
    """Build and deploy the MCP server"""
    print_step("Building and deploying MCP server...")

    # Set build metadata
    os.environ['BUILD_DATE'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    os.environ['VERSION'] = os.environ.get('VERSION', '5.2.2')
    os.environ['PYTHON_VERSION'] = os.environ.get('PYTHON_VERSION', '3.13')

    # Build with Docker Compose
    print_step("Building container image...")
    run_command(['docker', 'compose', 'build', '--pull'])

    # Deploy with health check wait
    print_step("Starting MCP server with health checks...")
    run_command(['docker', 'compose', 'up', '-d', '--wait', '--wait-timeout', '120'])

    print_success("MCP server deployed successfully")


def wait_for_services():
    """Wait for services to be ready"""
    print_step("Waiting for services to be ready...")

    max_attempts = 30
    port = host_port()

    for attempt in range(1, max_attempts + 1):
        try:
            # Try to connect to health endpoint
            import urllib.request
            req = urllib.request.Request(f'http://localhost:{port}/health')
            urllib.request.urlopen(req, timeout=2)
            print()
            print_success("Services are ready")
            return True
        except:
            print('.', end='', flush=True)
            time.sleep(2)

    print()
    print_error("Services failed to start within timeout")
    print_step("Showing last 50 log lines:")
    run_command(['docker', 'compose', 'logs', '--tail=50'])
    return False


def run_health_checks() -> bool:
    """Run health checks"""
    print_step("Running health checks...")

    port = host_port()

    try:
        import urllib.request
        import json as json_lib

        req = urllib.request.Request(f'http://localhost:{port}/health')
        with urllib.request.urlopen(req, timeout=5) as response:
            data = json_lib.loads(response.read().decode())
            if data.get('status') == 'healthy':
                print_success("MCP server is healthy")
                return True
            else:
                print_error("MCP server health check failed")
                return False
    except Exception as e:
        print_error(f"MCP server health check failed: {e}")
        return False


def show_deployment_info(api_key: str):
    """Show deployment information"""
    print_step("Deployment complete! Here's your service information:")

    port = host_port()

    print()
    print(f"{Colors.CYAN}🔗 Service URLs:{Colors.NC}")
    print(f"  • MCP Server: http://localhost:{port}")
    print(f"  • Health Check: http://localhost:{port}/health")
    print(f"  • Metrics: http://localhost:{port}/metrics")
    print(f"  • API Docs: http://localhost:{port}/docs (API_DOCS_ENABLED=true; off by default in production)")
    print()

    print(f"{Colors.CYAN}🔑 Authentication:{Colors.NC}")
    print(f"  • API Key: {api_key}")
    print("  • Get JWT Token:")
    print(f'    curl -X POST http://localhost:{port}/auth/token \\')
    print('      -H "Content-Type: application/json" \\')
    print(f'      -d \'{{"api_key":"{api_key}"}}\'')
    print()

    print(f"{Colors.CYAN}📊 Monitoring:{Colors.NC}")
    print("  • Container Status: docker compose ps")
    print("  • Live Logs: docker compose logs -f")
    print(f"  • Metrics: curl http://localhost:{port}/metrics")
    print()

    print(f"{Colors.CYAN}🔧 Management:{Colors.NC}")
    print("  • Stop: docker compose down")
    print("  • Apply .env changes: docker compose up -d")
    print(f"  • Update: python {sys.argv[0]} deploy")
    print()

    print(f"{Colors.CYAN}🤖 Connecting Claude:{Colors.NC}")
    print("  Claude connects to remote MCP servers as a custom connector, not through")
    print("  claude_desktop_config.json. Put the server behind HTTPS, then add")
    print("  https://<your-host>/mcp under Settings > Connectors > Add custom connector.")
    print("  See docs/CLAUDE_INTEGRATION.md.")
    print(f"  Local MCP clients that send headers: http://localhost:{port}/mcp")
    print("  with Authorization: Bearer <token from POST /auth/token>.")
    print()


def stop_services():
    """Stop services"""
    print_step("Stopping services...")
    run_command(['docker', 'compose', 'down'])
    print_success("Services stopped")


def restart_services():
    """Restart services"""
    print_step("Restarting services...")
    run_command(['docker', 'compose', 'restart'])
    print_success("Services restarted")


def show_logs():
    """Show logs"""
    run_command(['docker', 'compose', 'logs', '-f'])


def show_status():
    """Show status"""
    print(f"{Colors.CYAN}Service Status:{Colors.NC}")
    run_command(['docker', 'compose', 'ps'])

    print(f"\n{Colors.CYAN}Resource Usage:{Colors.NC}")
    run_command(['docker', 'stats', '--no-stream', '--format',
                 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}',
                 'wazuh-main-server'])


def cleanup():
    """Cleanup resources"""
    print_step("Cleaning up resources...")
    run_command(['docker', 'compose', 'down', '--volumes', '--remove-orphans', '--timeout', '30'])
    print_success("Cleanup completed")


def main_deploy():
    """Main deployment function"""
    print_header()

    try:
        # Run deployment steps
        check_docker()
        setup_environment()
        ensure_auth_secret()
        api_key = generate_api_key()
        build_and_deploy()

        if wait_for_services():
            if run_health_checks():
                print_success("All health checks passed")
                show_deployment_info(api_key)
                print_success("Deployment completed successfully!")
                return 0
            else:
                print_error("Some health checks failed, check logs for details")
                run_command(['docker', 'compose', 'logs', '--tail=20'])
                return 1
        else:
            return 1

    except KeyboardInterrupt:
        print()
        print_warning("Deployment interrupted by user")
        return 1
    except Exception as e:
        print_error(f"Deployment failed: {e}")
        print_step("Cleaning up...")
        run_command(['docker', 'compose', 'down', '--remove-orphans'], check=False)
        return 1


def print_usage():
    """Print usage information"""
    print("Usage: python deploy.py [COMMAND]")
    print("\nCommands:")
    print("  deploy   - Deploy the MCP server (default)")
    print("  stop     - Stop all services")
    print("  restart  - Restart the MCP server")
    print("  logs     - Follow service logs")
    print("  status   - Show service status and resource usage")
    print("  cleanup  - Stop services and clean up resources")
    print("\nExamples:")
    print("  python deploy.py")
    print("  python deploy.py deploy")
    print("  python deploy.py stop")
    print("  python deploy.py logs")


if __name__ == '__main__':
    command = sys.argv[1] if len(sys.argv) > 1 else 'deploy'

    commands = {
        'deploy': main_deploy,
        'stop': lambda: stop_services() or 0,
        'restart': lambda: restart_services() or 0,
        'logs': lambda: show_logs() or 0,
        'status': lambda: show_status() or 0,
        'cleanup': lambda: cleanup() or 0,
        'help': lambda: print_usage() or 0,
        '--help': lambda: print_usage() or 0,
        '-h': lambda: print_usage() or 0,
    }

    if command in commands:
        sys.exit(commands[command]())
    else:
        print_error(f"Unknown command: {command}")
        print_usage()
        sys.exit(1)
