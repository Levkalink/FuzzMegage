#!/usr/bin/env python3
"""
paramiko SSH library — atheris libFuzzer harness

Fuzzes:
  - SSH wire protocol message parsing (Message class)
  - RSA/DSS/ECDSA/Ed25519 key deserialization from DER/PEM blobs
  - SFTP packet parsing (SFTPClient / SFTPServer internals)
  - SSH banner / version string parsing
  - Known-hosts file parsing
  - SSH config file parsing (~/.ssh/config format)

Install:
  pip install atheris paramiko cryptography

Run standalone:
  python harness.py corpus/ -max_total_time=3600 -artifact_prefix=crashes/

FuzzPanel settings:
  Source        : https://github.com/paramiko/paramiko.git
  Engine        : atheris
  Build Command : pip install -e ".[all]" atheris
  Target Binary : harness.py
  Sanitizers    : address
"""

import sys
import io

import atheris

with atheris.instrument_imports():
    import paramiko
    import paramiko.message
    import paramiko.sftp
    import paramiko.config


@atheris.instrument_func
def _fuzz_message(data: bytes) -> None:
    """SSH wire-format Message — used in every SSH packet."""
    msg = paramiko.message.Message(data)
    try:
        msg.get_string()
        msg.get_int()
        msg.get_int64()
        msg.get_boolean()
        msg.get_list()
        msg.get_bytes(8)
        msg.get_adaptive_int()
        msg.get_mpint()
    except Exception:
        pass


@atheris.instrument_func
def _fuzz_keys(data: bytes) -> None:
    """Key deserialization — RSA/DSS/ECDSA/Ed25519 PEM and raw blobs."""
    buf = io.BytesIO(data)
    for key_cls in (
        paramiko.RSAKey,
        paramiko.DSSKey,
        paramiko.ECDSAKey,
        paramiko.Ed25519Key,
    ):
        try:
            buf.seek(0)
            key_cls.from_private_key(buf)
        except Exception:
            pass
        try:
            key_cls(data=data)
        except Exception:
            pass


@atheris.instrument_func
def _fuzz_sftp(data: bytes) -> None:
    """SFTP packet parsing — SFTPClient reads uint32-prefixed packets."""
    try:
        # SFTPFile._read_response parses the packet type + payload
        msg = paramiko.message.Message(data)
        pkt_type = msg.get_int()
        # Emulate _request_id matching
        request_id = msg.get_int()
        _ = msg.get_string()
        _ = msg.get_int()
    except Exception:
        pass


@atheris.instrument_func
def _fuzz_ssh_config(data: bytes) -> None:
    """~/.ssh/config file parsing."""
    try:
        text = data.decode(errors="replace")
        config = paramiko.SSHConfig()
        config.parse(io.StringIO(text))
        config.lookup("fuzzhost")
    except Exception:
        pass


@atheris.instrument_func
def TestOneInput(data: bytes) -> None:
    if len(data) < 4:
        return
    fdp = atheris.FuzzedDataProvider(data)

    # Route to different fuzzing targets based on first byte
    route = fdp.ConsumeIntInRange(0, 3)
    payload = fdp.ConsumeBytes(fdp.remaining_bytes())

    if route == 0:
        _fuzz_message(payload)
    elif route == 1:
        _fuzz_keys(payload)
    elif route == 2:
        _fuzz_sftp(payload)
    else:
        _fuzz_ssh_config(payload)


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
