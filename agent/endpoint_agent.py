#!/usr/bin/env python3
"""
DravonSOC Endpoint Agent — XDR telemetry collector
Runs on customer servers, collects process + network snapshots,
and pushes them to the SOC platform API every INTERVAL seconds.

Quick start:
  pip install psutil requests
  export DRAVON_URL=https://your-soc.example.com
  export DRAVON_AGENT_KEY=<key from admin panel>
  python endpoint_agent.py

Or use CLI flags:
  python endpoint_agent.py --url https://... --key abc123 --interval 30
"""
import os
import sys
import time
import json
import socket
import signal
import logging
import argparse
import platform

try:
    import psutil
    import requests
except ImportError:
    print("Missing dependencies. Run: pip install psutil requests", file=sys.stderr)
    sys.exit(1)

VERSION = '1.0.0'

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger('dravon-xdr')

# Optionally also write to a log file
_log_path = os.getenv('DRAVON_LOG', '')
if _log_path:
    try:
        file_handler = logging.FileHandler(_log_path, mode='a')
        file_handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
        log.addHandler(file_handler)
    except OSError as e:
        log.warning(f'Cannot open log file {_log_path}: {e}')


def collect_processes():
    """Snapshot all running processes with their network connections."""
    procs = []
    attrs = ['pid', 'ppid', 'name', 'cmdline', 'username', 'exe', 'create_time']

    for proc in psutil.process_iter(attrs):
        try:
            info = proc.info

            # Collect established/listen network connections for this process
            connections = []
            try:
                for conn in proc.net_connections(kind='inet'):
                    if conn.raddr:  # only connections with a remote address
                        connections.append({
                            'local_ip':    conn.laddr.ip   if conn.laddr else None,
                            'local_port':  conn.laddr.port if conn.laddr else None,
                            'remote_ip':   conn.raddr.ip,
                            'remote_port': conn.raddr.port,
                            'status':      conn.status,
                        })
            except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
                pass

            procs.append({
                'pid':        info['pid'],
                'ppid':       info['ppid'],
                'name':       info['name'] or '',
                'cmdline':    ' '.join(info['cmdline'] or []),
                'username':   info['username'] or '',
                'exe':        info['exe'] or '',
                'start_time': info['create_time'],
                'connections': connections,
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return procs


def send_telemetry(base_url, api_key, processes):
    """POST a process snapshot to the SOC API.  Returns the parsed JSON response."""
    payload = {
        'processes':   processes,
        'os':          platform.system(),
        'os_version':  platform.version(),
        'agent_version': VERSION,
    }
    resp = requests.post(
        f'{base_url.rstrip("/")}/api/xdr/telemetry',
        json=payload,
        headers={
            'X-Agent-Key':   api_key,
            'Content-Type':  'application/json',
            'User-Agent':    f'DravonXDR/{VERSION}',
        },
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()


def run(url, api_key, interval):
    hostname = socket.gethostname()
    log.info(f'DravonSOC XDR agent v{VERSION} starting on {hostname}')
    log.info(f'Reporting to {url} every {interval}s')

    running = True

    def _stop(sig, _frame):
        nonlocal running
        log.info('Shutdown signal received')
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT,  _stop)

    consecutive_errors = 0

    while running:
        start = time.monotonic()
        try:
            procs = collect_processes()
            result = send_telemetry(url, api_key, procs)
            stored    = result.get('stored', 0)
            suspicious = result.get('suspicious', 0)
            log.info(f'Sent {len(procs)} procs — stored={stored} suspicious={suspicious}')
            consecutive_errors = 0
        except requests.exceptions.ConnectionError as e:
            consecutive_errors += 1
            backoff = min(interval * (2 ** min(consecutive_errors, 5)), 300)
            log.warning(f'Connection error ({consecutive_errors}): {e} — retrying in {backoff}s')
            time.sleep(backoff)
            continue
        except requests.exceptions.HTTPError as e:
            status = e.response.status_code if e.response is not None else 'unknown'
            log.error(f'HTTP {status} from server: {e}')
            if status == 401:
                log.error('Invalid API key — exiting')
                sys.exit(1)
            consecutive_errors += 1
        except Exception as e:
            log.error(f'Unexpected error: {e}')
            consecutive_errors += 1

        # Sleep for the remainder of the interval
        elapsed = time.monotonic() - start
        sleep_for = max(0, interval - elapsed)
        time.sleep(sleep_for)

    log.info('Agent stopped cleanly')


def main():
    parser = argparse.ArgumentParser(
        description='DravonSOC XDR Endpoint Agent',
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument('--url',      default=os.getenv('DRAVON_URL',       'http://localhost:5000'),
                        help='SOC platform base URL')
    parser.add_argument('--key',      default=os.getenv('DRAVON_AGENT_KEY', ''),
                        help='Agent API key from the admin panel')
    parser.add_argument('--interval', type=int, default=int(os.getenv('DRAVON_INTERVAL', '30')),
                        help='Seconds between telemetry pushes')
    parser.add_argument('--debug',    action='store_true', help='Enable debug logging')
    args = parser.parse_args()

    if args.debug:
        log.setLevel(logging.DEBUG)

    if not args.key:
        parser.error('--key / DRAVON_AGENT_KEY is required')

    run(args.url, args.key, args.interval)


if __name__ == '__main__':
    main()
