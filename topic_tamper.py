import json

INPUT_FILE = "original_topic_packet.json"
OUTPUT_FILE = "topic_tampered_packet.json"

with open(INPUT_FILE, "r", encoding="utf-8-sig") as f:
    packet = json.load(f)

print("Original topic:", packet.get("topic"))
print("Original sequence:", packet.get("seq"))

packet["topic"] = "iomt/sensor/fake"

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    json.dump(packet, f, separators=(",", ":"))

print("Tampered topic:", packet.get("topic"))
print("Saved:", OUTPUT_FILE)