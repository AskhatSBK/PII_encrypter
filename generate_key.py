"""Generate a random AES-256 encryption key and write it to .env

Presidio's encrypt operator uses the key string as raw bytes,
so we need exactly 32 printable ASCII characters for AES-256.
"""

import os
import re
import secrets

# 32 URL-safe characters = 32 ASCII bytes = AES-256 key
KEY = secrets.token_urlsafe(32)[:32]

ENV_FILE = os.path.join(os.path.dirname(__file__), ".env")

if os.path.exists(ENV_FILE):
    with open(ENV_FILE, "r") as f:
        content = f.read()
    if re.search(r"^ENCRYPT_KEY=", content, re.MULTILINE):
        content = re.sub(r"^ENCRYPT_KEY=.*$", f"ENCRYPT_KEY={KEY}", content, flags=re.MULTILINE)
    else:
        content += f"\nENCRYPT_KEY={KEY}\n"
    with open(ENV_FILE, "w") as f:
        f.write(content)
    print("Updated ENCRYPT_KEY in existing .env")
else:
    with open(ENV_FILE, "w") as f:
        f.write(f"ENCRYPT_KEY={KEY}\n")
    print("Created .env with ENCRYPT_KEY")

print(f"Key: {KEY}")
