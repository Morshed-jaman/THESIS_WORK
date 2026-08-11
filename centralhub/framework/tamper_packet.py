import json

INPUT_FILE = "original_secure_packet.json"
OUTPUT_FILE = "tampered_packet.json"

with open(INPUT_FILE, "r", encoding="utf-8-sig") as f:
    packet = json.load(f)

print("Original packet mode:", packet.get("mode"))
print("Original sequence:", packet.get("seq"))

# Tamper ASCON_ONLY packet
if "ciphertext" in packet:
    ct = packet["ciphertext"]
    packet["ciphertext"] = ("A" if ct[0] != "A" else "B") + ct[1:]
    print("Tampered field: ciphertext")

# Tamper HYBRID packet if used
elif "payload_ct" in packet:
    ct = packet["payload_ct"]
    packet["payload_ct"] = ("A" if ct[0] != "A" else "B") + ct[1:]
    print("Tampered field: payload_ct")

else:
    raise ValueError("No ciphertext field found to tamper.")

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    json.dump(packet, f, separators=(",", ":"))

print("Tampered packet saved to:", OUTPUT_FILE)