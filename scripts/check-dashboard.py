"""Build a test-only page with an actual Linux report, then run in headless Chrome."""
import json
from pathlib import Path

page = Path("dist/dashboard.html").read_text(encoding="utf-8")
sample = json.loads(Path("report.json").read_text())
assert len(sample["samples"]) == 2
checks = """
<script>
(async () => {
  function check(condition) { if (!condition) throw Error("failed") }
  check(rows.length === 3 && demo && by("chart").querySelectorAll("polyline").length === 2);
  by("nodes").children[1].click();
  check(active === 1);
  const x = SAMPLE;
  const y = {...x, name:"second",samples:[{rx_bytes:1000000000,tx_bytes:0,ms:1000}]};
  const upload = (...items) => by("files").onchange({target:{files:items.map(v=>new File([JSON.stringify(v)],"report.json"))}});
  await upload(x,y);
  check(!demo && rows.length === 2);
  by("nodes").children[1].click();
  check(by("budgetText").className === "warn");
  await upload({...x, start:"2001-01-01T00:00:00Z"});
  check(rows[0].start === Date.parse(x.start));
  await upload({...x,name:"<invalid>"});
  check(rows.length === 2 && by("note").textContent.length > 0);
  by("clear").click();
  check(!rows.length && !by("chart").children.length);
  document.title = "PASS";
})().catch(err=>{document.title="FAIL";console.error(err)});
</script>
"""
Path("test-dashboard.html").write_text(
    page.replace("</html>", checks.replace("SAMPLE", json.dumps(sample)) + "</html>"),
    encoding="utf-8",
)
