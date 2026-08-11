import json

INPUT_FILE = "original_hybrid_packet.json"
OUTPUT_FILE = "tampered_hybrid_packet.json"

with open(INPUT_FILE, "r", encoding="utf-8-sig") as f:
    packet = json.load(f)

print("Original packet mode:", packet.get("mode"))
print("Original sequence:", packet.get("seq"))

# Tamper HYBRID payload ciphertext if present
if "payload_ct" in packet:
    ct = packet["payload_ct"]
    packet["payload_ct"] = ("A" if ct[0] != "A" else "B") + ct[1:]
    print("Tampered field: payload_ct")

# Tamper ASCON_ONLY ciphertext if present
elif "ciphertext" in packet:
    ct = packet["ciphertext"]
    packet["ciphertext"] = ("A" if ct[0] != "A" else "B") + ct[1:]
    print("Tampered field: ciphertext")

# Alternative field names if your framework uses them
elif "payload_tag" in packet:
    tag = packet["payload_tag"]
    packet["payload_tag"] = ("A" if tag[0] != "A" else "B") + tag[1:]
    print("Tampered field: payload_tag")

elif "tag" in packet:
    tag = packet["tag"]
    packet["tag"] = ("A" if tag[0] != "A" else "B") + tag[1:]
    print("Tampered field: tag")

else:
    raise ValueError("No ciphertext/tag field found to tamper.")

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    json.dump(packet, f, separators=(",", ":"))

print("Tampered packet saved to:", OUTPUT_FILE)