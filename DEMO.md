# Demo

A short walkthrough of the tool running end to end.

## Record a short demo (2 to 3 minutes)

1. Install and configure:
   ![Installing the dependencies](.demo/deps.png)
   ```bash
   pip install -r requirements.txt
   export QWEN_BASE_URL="http://your-server:8000/v1"
   export QWEN_API_KEY="your-api-key"
   ```
2. Show the help so viewers see the options:
   ![Help screen](.demo/help.png)
   ```bash
   python logtriage.py --help
   ```
3. Run it on a real log and generate a rule:
   ![Script ran on 200 entries from another log](.demo/results.png)
   ```bash
   python logtriage.py --input ssh_auth_log.txt --output results.csv --rule sigma --rule-out rule.txt
   ```
4. Open `results.csv` and `rule.txt` to show the output.
   ![results.csv](.demo/output1.png)
   ![results.json](.demo/output2.png)
5. Run the tests to show they pass:
   ![Unit tests passing](.demo/unittests.png)
   ```bash
   pip install -r requirements-dev.txt
   pytest
   ```
6. Run the Semgrep static analysis scan:
   ![Semgrep showing no issues](.demo/semgrep.png)
   ```bash
   semgrep scan --config auto logtriage.py
   ```

## Example run

```text
python logtriage.py -i ../lab6/datasets/windows_security_events.csv -o results.csv --json results.json --rule sigma --rule-out rule.sigma
Connected. Model: qwen3.5-122b-a10b
Assessing 200 entries from ../lab6/datasets/windows_security_events.csv ...
 BENIGN     127
 SUSPICIOUS 56
 MALICIOUS  17
Wrote results.csv
```

## TODO

* Don't commit secrets to the repo
* Make the tool compatible with more than just OpenAI-compatible APIs (e.g. bare llama.cpp or ollama)
