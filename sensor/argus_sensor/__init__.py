"""argus-sensor: host sensor for AIR-sec protocol.

Two parts with different privileges:
  * collector (unprivileged): tails SSH and nginx logs, polls /proc for processes and sockets,
    watches sensitive paths, normalizes everything to the hostsensor event vocabulary and ships
    batches to Argus (POST /api/v1/ingest/hostsensor);
  * executor (root, stage 3): pulls signed commands from Argus and runs only the fixed catalog.

Standard library only, so it runs on a stock Debian python3 with no pip install.
"""

__version__ = '0.1.0'

ACTIONS = (
    'auth.ssh.login.failed',
    'auth.ssh.login.success',
    'auth.ssh.key.added',
    'web.request',
    'web.error',
    'process.exec',
    'file.modify',
    'net.connect.outbound',
    'net.listen',
)
