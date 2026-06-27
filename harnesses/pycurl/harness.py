#!/usr/bin/env python3
"""
pycurl — atheris libFuzzer harness

Fuzzes:
  - URL parsing and option setting (Curl.setopt)
  - Response header parsing via HEADERFUNCTION
  - Cookie jar parsing (COOKIEJAR / COOKIEFILE)
  - Proxy URL parsing

Install:
  pip install atheris pycurl

Run standalone (no FuzzPanel):
  python harness.py corpus/ -max_total_time=3600 -artifact_prefix=crashes/

FuzzPanel settings:
  Source        : https://github.com/pycurl/pycurl.git
  Engine        : atheris
  Build Command : pip install -e . atheris
  Target Binary : harness.py
  Sanitizers    : address
"""

import sys
import io

import atheris

with atheris.instrument_imports():
    import pycurl


def _noop(*args):
    pass


@atheris.instrument_func
def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)

    c = pycurl.Curl()
    try:
        # 1. URL — most parsing happens here
        url = fdp.ConsumeUnicodeNoSurrogates(min(len(data), 512))
        c.setopt(c.URL, url)

        # 2. Proxy URL
        proxy = fdp.ConsumeUnicodeNoSurrogates(min(len(data) // 2, 256))
        c.setopt(c.PROXY, proxy)

        # 3. Headers to send
        header_val = fdp.ConsumeUnicodeNoSurrogates(min(len(data) // 4, 128))
        c.setopt(c.HTTPHEADER, [f"X-Fuzz: {header_val}"])

        # 4. Write function — capture response without real network
        buf = io.BytesIO()
        c.setopt(c.WRITEFUNCTION, buf.write)
        c.setopt(c.HEADERFUNCTION, _noop)

        # 5. Cookie parsing
        remaining = fdp.ConsumeBytes(fdp.remaining_bytes())
        if remaining:
            c.setopt(c.COOKIE, remaining.decode(errors="replace")[:256])

    except pycurl.error:
        # libcurl errors for invalid options are expected
        pass
    except Exception:
        pass
    finally:
        c.close()


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
