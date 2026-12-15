"""Narrow representative journal patterns; no attack or control assessments."""

import ipaddress
import re
from dataclasses import replace

from .models import AuthenticationEvent, EventType, Outcome, RecordCategory
from .parsing import Fields


def journal(fields: Fields) -> AuthenticationEvent:
    message = fields.text("MESSAGE", required=True)
    cursor = fields.text("__CURSOR")
    timestamp = fields.timestamp("__REALTIME_TIMESTAMP", journal=True)
    # Inspect every supported field even when a higher-precedence field is present.
    identifier = fields.text("SYSLOG_IDENTIFIER")
    command = fields.text("_COMM")
    unit = fields.text("_SYSTEMD_UNIT")
    service = identifier or command or unit
    if service in ("sshd", "ssh", "sshd.service", "ssh.service"):
        service = "ssh"
    elif service == "sudo.service":
        service = "sudo"
    process_id = None
    pid = fields.text("_PID")
    if pid is not None:
        if re.fullmatch(r"[0-9]{1,10}", pid):
            process_id = int(pid)
        else:
            fields.issue("InvalidProcessID", "Process identifier must be a nonnegative decimal string.", "_PID")
    outcome, event_type = Outcome.UNKNOWN, EventType.UNKNOWN
    username = address = None
    ssh = re.fullmatch(r"(Failed|Accepted) (?:password|publickey|keyboard-interactive/pam) for (invalid user )?(\S+) from (\S+) port ([0-9]{1,5}) ssh2(?:: .*)?", message)
    pam = re.fullmatch(r"pam_unix\((sshd|sudo|login):auth\): authentication failure;(.*)", message)
    session = re.fullmatch(r"pam_unix\((sshd|sudo|login):session\): session (opened|closed) for user ([^\s(]+)(?:\(uid=[0-9]+\))?(?: by .*)?", message)
    if ssh and service == "ssh" and 1 <= int(ssh[5]) <= 65535 and not (ssh[1] == "Accepted" and ssh[2]):
        outcome = Outcome.FAILURE if ssh[1] == "Failed" else Outcome.SUCCESS
        event_type, username, address = EventType.AUTHENTICATION, ssh[3], ssh[4]
    elif pam and service == {"sshd": "ssh", "sudo": "sudo", "login": "login"}[pam[1]]:
        outcome, event_type = Outcome.FAILURE, EventType.AUTHENTICATION
        user = re.search(r"(?:^|\s)user=(\S+)", pam[2])
        remote = re.search(r"(?:^|\s)rhost=(\S+)", pam[2])
        username, address = user[1] if user else None, remote[1] if remote else None
    elif session and service == {"sshd": "ssh", "sudo": "sudo", "login": "login"}[session[1]]:
        event_type = EventType.SESSION_OPENED if session[2] == "opened" else EventType.SESSION_CLOSED
        username = session[3]
    elif service == "sudo" and re.fullmatch(r"\S+\s+: TTY=\S* ; PWD=.+ ; USER=\S+ ; COMMAND=.+", message):
        event_type = EventType.AUTHORIZATION
        username = message.split()[0]
    else:
        fields.issue("UnclassifiedMessage", "Message is outside the supported authentication/session patterns; outcome remains unknown.", "MESSAGE")
    if address is not None:
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            fields.issue("InvalidAddress", "Remote address is not a supported IP literal; value remains unknown.", "MESSAGE")
            address = None
    meta = fields.meta(RecordCategory.AUTHENTICATION, timestamp=timestamp, asset_field="_HOSTNAME", service_field=None)
    return AuthenticationEvent(replace(meta, service=service), outcome, event_type, username,
                               address, process_id, message, cursor)
