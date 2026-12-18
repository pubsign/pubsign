# SPDX-License-Identifier: Apache-2.0
# Atheris coverage-guided fuzz target for Public Sign (_pubsign) DNS TXT and domain guards.

import sys
import atheris

with atheris.instrument_imports():
    from pubsign.checker import parse_dns_txt, normalize_domain


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    txt = fdp.ConsumeUnicodeNoSurrogates(300)
    dom = fdp.ConsumeUnicodeNoSurrogates(260)
    try:
        parse_dns_txt(txt)
    except (ValueError, TypeError):
        pass
    try:
        normalize_domain(dom)
    except (ValueError, TypeError):
        pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
