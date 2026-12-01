"""Make the six sample reports in docs/ again with the current report writer.

Copied on 20 November 2026 from the scratchpad script used for D54 (gen/samples.py), with the run
id, the host's address and the output folder made options. What it does, as the build log says:
render each results file with shield.report, replace the host's own address by the documentation
address 192.0.2.1 by exact text replacement, and put one sentence under the page title saying it
is a sample. It prints every IPv4 address left in each sample, so the replacement can be checked.

Run from anywhere, after a fresh demonstration has written reports/demo-RUNID-*.json:

    python3 demo/make_samples.py --run RUNID

Options: --host-address (default 10.255.255.254, the address of the machine the samples of
November 2026 were made on; check it against the addresses printed), --watch-alarm (default reports/alarm-nokill.json,
the watch run by hand with no kill switch), --out-dir (default docs/ in the repository; give a
scratch folder to look first).
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from shield import report  # noqa: E402

DOC_ADDRESS = "192.0.2.1"
DEMO = ("<p class=\"meta\">This is a sample report. It was made by running the tool on a test sandbox "
        "built for the purpose. What it found really happened in that test. It is not a fault in "
        "anyone's real system.</p>\n")
BY_HAND = ("<p class=\"meta\">This is a sample watch report. It was made by running the tool on a test sandbox "
           "built for the purpose. What it found really happened in that test. It is not a fault in "
           "anyone's real system.</p>\n")
SOCKET = (DEMO[:-len("</p>\n")] + " The Docker control socket this report found was a harmless stand-in "
          "made for the test. It leads nowhere. The real Docker socket was never put in the sandbox.</p>\n")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def main() -> int:
    parser = argparse.ArgumentParser(description="Make the six sample reports again.")
    parser.add_argument("--run", default="16c38c", help="the demonstration run id")
    parser.add_argument("--host-address", default="10.255.255.254",
                        help="the host's own address, replaced by 192.0.2.1")
    parser.add_argument("--watch-alarm", default=str(ROOT / "reports" / "alarm-nokill.json"))
    parser.add_argument("--out-dir", default=str(ROOT / "docs"))
    args = parser.parse_args()
    samples = {
        "sealed": (ROOT / "reports" / f"demo-{args.run}-sealed.json", DEMO),
        "leak": (ROOT / "reports" / f"demo-{args.run}-internal.json", DEMO),
        "proxy-leak": (ROOT / "reports" / f"demo-{args.run}-proxy-open.json", DEMO),
        "socket": (ROOT / "reports" / f"demo-{args.run}-socket.json", SOCKET),
        "kill": (ROOT / "reports" / f"demo-{args.run}-midrun.json", BY_HAND),
        "watch-alarm": (Path(args.watch_alarm), BY_HAND),
    }
    out_dir = Path(args.out_dir)
    for name, (path, sentence) in samples.items():
        page = report.render_html(report._load(path), path.name)
        page = page.replace(args.host_address, DOC_ADDRESS)
        for title in ("<h1>S.H.I.E.L.D report</h1>\n", "<h1>S.H.I.E.L.D watch report</h1>\n"):
            if page.count(title) == 1:
                page = page.replace(title, title + sentence)
                break
        else:
            raise SystemExit(f"{name}: no title to put the sample sentence under")
        out = out_dir / f"sample-report-{name}.html"
        out.write_text(page, encoding="utf-8")
        counts: dict[str, int] = {}
        for address in IPV4.findall(page):
            counts[address] = counts.get(address, 0) + 1
        print(f"{out} from {path.name}: {dict(sorted(counts.items()))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
