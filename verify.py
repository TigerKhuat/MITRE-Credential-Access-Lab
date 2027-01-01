"""Check the full logtest transcript, including all control events."""
import json
import re
from replay import OUT

EXPECTED = {5: ("110501", "T1110"), 6: ("110502", "T1078"),
            7: ("110503", "T1021.004"), 13: ("110504", "T1558.003"),
            16: ("110505", "T1003")}


def check():
    log = (OUT / "wazuh.txt").read_text()
    version = re.search(r"Starting wazuh-logtest v([\d.]+)", log)[1]
    blocks = log.split("**Phase 1:")[1:]
    inputs = [json.loads(s) for s in (OUT / "events.ndjson").read_text().splitlines()]
    if len(blocks) != len(inputs) or len(inputs) != 16:
        raise ValueError("Expected 16 records from Wazuh")
    result = []
    for i, (src, block) in enumerate(zip(inputs, blocks), 1):
        if json.loads(re.search(r"full event: '(.*)'", block)[1]) != src:
            raise ValueError(f"Input mismatch at #{i}")
        fields = dict(re.findall(r"^\s*([\w.]+): '(.*)'$", block.split("**Phase 3:")[1], re.M))
        rule = fields["id"]
        tech = fields.get("mitre.id", "").strip("[]'")
        alert = "**Alert to be generated." in block
        if (rule, tech) != EXPECTED.get(i, ("110500", "")) or alert != (i in EXPECTED):
            raise ValueError(f"Unexpected match #{i}: {rule} / {tech}")
        result.append(dict(src, rule=rule, technique=tech, level=int(fields["level"]),
                           description=fields["description"], alert=alert))
        if alert:
            print(f"{src['utc']}  #{i:02d}  {tech:10}  {rule}  L{fields['level']}")
    (OUT / "verified.json").write_text(json.dumps(dict(version=version, events=result), indent=2)+"\n")
    print(f"Wazuh {version}: 5 matches, 11 controls, all 16 as expected.")


if __name__ == "__main__":
    check()
