import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import json
import runner
from pathlib import Path
from controller import submit, replay

r1 = submit("model", "dev")
print("dev submit:", r1["metrics"], "closure", r1["result"]["closure"]["digest"][:14])
print("replay dev:", replay(r1))
r2 = submit("model", "hidden")
print("hidden submit:", r2["metrics"])
print("replay hidden (same env):", replay(r2))
print("replay hidden (one sandbox rule added):", replay(r2, extra_rule='\n(deny file-read* (subpath "/private/var/log"))\n'))
