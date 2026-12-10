"""AIR-sec stage 5 — judge.

Compares the attacker's ground-truth answers against the detections and defensive actions Argus
recorded, and scores coverage per step: was it detected, how long until detection, how long until
response, and were there any unexpected (extra) actions. Emits a report as JSON and HTML. Missing
steps become tasks for new Sentinel weights or rules (TЗ M5).
"""
