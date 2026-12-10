"""AIR-sec stage 5 — scripted attacker.

Runs the seven demo scenarios from the TЗ against the protected target and records the
"ground truth" (time, step, ATT&CK technique, target, command) the judge checks the Sentinel
against. On the demo stand (`--stand`) each step runs a real tool (nmap, gobuster, hydra, sqlmap,
curl) against the target so the host sensor produces genuine logs; in replay mode (`--replay`,
used by the stand's fallback and by the tests) the same steps are posted to the Argus hostsensor
ingest API as the exact events the sensor would emit, so the pipeline and judge run without the
heavy attack tools or a live target. Nothing here touches anything but the demo target.
"""
