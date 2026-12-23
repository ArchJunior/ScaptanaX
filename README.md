# ScaptanaX ꏢ

Port scanner with service detection, CVE lookup and HTTP header checks. Python, single file.

## Install ꏢ

```bash
git clone https://github.com/ArchJunior/ScaptanaX.git
cd ScaptanaX
bash install.sh
```

Or `pip install colorama tqdm tabulate jinja2 scapy` and run `python scaptanax.py`.

## Usage ꏢ

```bash
python scaptanax.py -t 192.168.1.1
python scaptanax.py -t 192.168.1.0/24 -p 22,80,443
python scaptanax.py -t example.com -sV --cve --headers -o report.html
```

| Flag | |
|---|---|
| `-t` | IP, hostname or CIDR |
| `-p` | ports, default `1-1024` |
| `-sS` | SYN scan (root) |
| `-O` | OS guess (root) |
| `-sV` | extra probes for silent ports |
| `-A` | `-sS -O -sV` |
| `--cve` | look up detected versions in NVD |
| `--headers` | security headers on 80, 443, 8080, 8443 |
| `--timing 0-5` | slow to fast, default 3 |
| `--threads` | default 100 |
| `-o` | `.html`, `.json` or `.csv` |

## Note ꏢ

- Set `NVD_API_KEY` or CVE lookups will be slow.
- `NOT CHECKED` means exactly that, not "safe".
- A CVE match is based on the version banner. Distros backport fixes, so verify it.
- Scan only what you're allowed to.

MIT
