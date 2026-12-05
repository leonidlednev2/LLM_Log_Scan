#!/usr/bin/env python3

import openai
import time
import argparse
from datetime import datetime

parser = argparse.ArgumentParser(description='Parse logs with LLMs')
parser.add_argument('log')
parser.add_argument('-r', '--report_path', default='assessment.md')
args = parser.parse_args()

BASE_URL = None # CHANGEME
API_KEY  = None # CHANGEME
LOG_FILE = sys.argv[1]

TOOL_NAME = "LLM_Log_Scan"
LABEL_RE = re.compile(r"^LABEL:\s*(\w+)", re.IGNORECASE | re.MULTILINE)
REASON_RE = re.compile(r"^REASON:\s*(.+)", re.IGNORECASE | re.MULTILINE)

client = OpenAI(base_url=BASE_URL, api_key=API_KEY)
MODEL = client.models.list().data[0].id

class Label(str, Enum):
    BENIGN = "BENIGN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"

@dataclass
class Triage:
    line: str
    label: Label
    reason: str

def ask_model(prompt: str, temperature: float = 0.2, retries: int = 2) -> str:
    """Send one prompt to a model and return its text reply, retrying on failure."""
    for attempt in range(retries + 1):
        try:
            resp = client.chat.completions.create(
                model=MODEL,
                messages=[{"role": "user", "content": prompt}],
                temperature=temperature,
            )
            return resp.choices[0].message.content
        except Exception:
            if attempt == retries:
                raise
            time.sleep(1.5 * (attempt + 1))

def triage_log(line: str) -> Triage:
    prompt = (
        'You are a security log triage assistant.\n'
        'Classify the log line as BENIGN, SUSPICIOUS, or MALICIOUS and give a one sentence reason.\n'
        'Reply in EXACTLY this format:\n'
        'LABEL: <BENIGN|SUSPICIOUS|MALICIOUS>\n'
        'REASON: <one sentence>\n\n'
        f'Log line:\n{line}\n'
    )

    text = ask_model(prompt)

    label_match = LABEL_RE.search(text)
    raw = label_match.group(1).upper() if label_match else "UNKNOWN"
    label = Label(raw) if raw in Label.__members__ else Label.UNKNOWN
    reason_match = REASON_RE.search(text)
    reason = reason_match.group(1).strip() if reason_match else text.strip()

    return Triage(line=line, label=label, reason=reason)

def read_log_lines(path, limit=MAX_ENTRIES):
    with open(path, encoding="utf-8", errors="ignore") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    return lines[:limit]

def write_report(results, tool_name, path=report_path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# {tool_name} Security Log Assessment\n\n")
        f.write(f"Generated: {datetime.now():%Y-%m-%d %H:%M}\n\n")
        f.write(f"Entries assessed: {len(results)}\n\n")
        for r in results:
            f.write(f"- **{r.label.value}** {r.reason}\n")
            f.write(f"  - `{r.line}`\n")
    return path

entries = read_log_lines(log)
results = [triage_log(line) for line in entries]

if __name__ == '__main__':
    report_path = write_report(results, TOOL_NAME)
