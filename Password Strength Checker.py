import math
import hashlib
import re
from collections import Counter
try:
    import requests
except ImportError:
    requests = None


class PasswordAnalyzer:
    # Common keyboard walks and sequence patterns
    KEYBOARD_SEQUENCES = [
        "qwertyuiop", "asdfghjkl", "zxcvbnm",
        "1234567890", "0987654321",
        "abcdefghijklmnopqrstuvwxyz"
    ]

    # Leetspeak translation table
    LEET_MAP = {
        '@': 'a', '4': 'a', '8': 'b', '3': 'e',
        '1': 'i', '!': 'i', '0': 'o', '$': 's',
        '5': 's', '7': 't', '+': 't'
    }

    def __init__(self, password: str):
        self.password = password
        self.length = len(password)

    def calculate_shannon_entropy(self) -> float:
        """
        Calculates Shannon Entropy: H = -sum(p_i * log2(p_i))
        Measures information density and character distribution unpredictability.
        """
        if not self.password:
            return 0.0
        counts = Counter(self.password)
        entropy = 0.0
        for count in counts.values():
            p_i = count / self.length
            entropy -= p_i * math.log2(p_i)
        return round(entropy, 2)

    def calculate_pool_entropy(self) -> float:
        """
        Calculates theoretical keyspace entropy: E = L * log2(R)
        where L = length, R = character pool size.
        """
        pool_size = 0
        if re.search(r'[a-z]', self.password):
            pool_size += 26
        if re.search(r'[A-Z]', self.password):
            pool_size += 26
        if re.search(r'[0-9]', self.password):
            pool_size += 10
        if re.search(r'[^a-zA-Z0-9]', self.password):
            pool_size += 32  # Standard printable special chars

        if pool_size == 0 or self.length == 0:
            return 0.0

        return round(self.length * math.log2(pool_size), 2)

    def check_hibp_pwned(self) -> tuple[bool, int]:
        """
        Checks breach databases using k-Anonymity:
        Sends only the first 5 characters of SHA-1 hash to avoid leaking the plaintext.
        """
        if not requests:
            return False, -1

        sha1_hash = hashlib.sha1(self.password.encode('utf-8')).hexdigest().upper()
        prefix, suffix = sha1_hash[:5], sha1_hash[5:]
        url = f"https://api.pwnedpasswords.com/range/{prefix}"

        try:
            response = requests.get(url, timeout=5)
            if response.status_code != 200:
                return False, -1

            hashes = (line.split(':') for line in response.text.splitlines())
            for h, count in hashes:
                if h == suffix:
                    return True, int(count)
            return False, 0
        except Exception:
            return False, -1

    def detect_vulnerabilities(self) -> list[str]:
        """Identifies patterns, repeated characters, and leetspeak substitutions."""
        findings = []

        # 1. Length checks
        if self.length < 8:
            findings.append("Critical: Password is shorter than minimum standard (8 characters).")
        elif self.length < 12:
            findings.append("Warning: Recommended minimum for high security is 12-16 characters.")

        # 2. Character repetition
        if re.search(r'(.)\1{2,}', self.password):
            findings.append("Pattern: Contains 3 or more identical consecutive characters.")

        # 3. Normalized leetspeak check
        normalized = "".join(self.LEET_MAP.get(c.lower(), c.lower()) for c in self.password)
        common_words = ["password", "admin", "welcome", "login", "master", "dragon", "monkey"]
        for word in common_words:
            if word in normalized:
                findings.append(f"Dictionary Match: Contains weak base word '{word}' (or leetspeak variant).")

        # 4. Keyboard sequence detection
        lower_pass = self.password.lower()
        for seq in self.KEYBOARD_SEQUENCES:
            for i in range(len(seq) - 3):
                sub = seq[i:i + 4]
                if sub in lower_pass:
                    findings.append(f"Pattern: Contains sequential keyboard sequence '{sub}'.")

        # 5. Common suffix patterns
        if re.search(r'([A-Za-z]+)[0-9!@#$]{1,4}$', self.password):
            findings.append("Structure: Follows vulnerable 'Word + Digit/Symbol' template (targeted by hybrid mask attacks).")

        return findings

    def estimate_crack_time(self, pool_entropy: float) -> dict[str, str]:
        """
        Estimates brute-force time against two threat models:
        1. Fast hash (MD5 / NTLM) on 8x RTX 4090 GPU rig (~100 Billion hashes/sec)
        2. Slow salted hash (bcrypt / Argon2id) on CPU/GPU (~100,000 hashes/sec)
        """
        keyspace = 2 ** pool_entropy

        gpu_rate = 1e11  # 100 GH/s
        cpu_rate = 1e5   # 100 kH/s

        def format_time(seconds: float) -> str:
            if seconds < 1:
                return "Instant (< 1 second)"
            elif seconds < 60:
                return f"{int(seconds)} seconds"
            elif seconds < 3600:
                return f"{int(seconds // 60)} minutes"
            elif seconds < 86400:
                return f"{int(seconds // 3600)} hours"
            elif seconds < 31536000:
                return f"{int(seconds // 86400)} days"
            elif seconds < 31536000 * 1000:
                return f"{int(seconds // 31536000)} years"
            elif seconds < 31536000 * 1e6:
                return f"{int(seconds // (31536000 * 1000))} thousand years"
            else:
                return "Trillions of years (Computationally Infeasible)"

        return {
            "Fast Hash (MD5/NTLM - 8x RTX 4090 rig)": format_time(keyspace / gpu_rate),
            "Slow Hash (bcrypt/Argon2id)": format_time(keyspace / cpu_rate)
        }

    def generate_report(self):
        shannon = self.calculate_shannon_entropy()
        pool_entropy = self.calculate_pool_entropy()
        pwned, breach_count = self.check_hibp_pwned()
        vulns = self.detect_vulnerabilities()
        crack_times = self.estimate_crack_time(pool_entropy)

        print("\n" + "=" * 60)
        print("          PASSWORD SECURITY & VULNERABILITY REPORT          ")
        print("=" * 60)
        print(f"Target Password Length : {self.length} characters")
        print(f"Shannon Entropy        : {shannon} bits/symbol")
        print(f"Keyspace Pool Entropy  : {pool_entropy} bits")

        print("\n[+] Breach Intelligence (Have I Been Pwned via k-Anonymity):")
        if breach_count == -1:
            print("  [!] API unavailable or 'requests' package not installed.")
        elif pwned:
            print(f"  [CRITICAL] Found in public data breaches! (Seen {breach_count:,} times)")
        else:
            print("  [OK] No matching breach records found in HIBP database.")

        print("\n[+] Heuristic & Pattern Analysis:")
        if not vulns:
            print("  [OK] No common keyboard walks, leetspeak, or simple templates detected.")
        else:
            for v in vulns:
                print(f"  [-] {v}")

        print("\n[+] Estimated Offline Brute-Force Crack Times:")
        for scenario, duration in crack_times.items():
            print(f"  * {scenario}: {duration}")

        print("\n[+] Overall Rating:")
        if pwned:
            score = "COMPROMISED / INSECURE"
        elif pool_entropy < 40 or len(vulns) >= 2:
            score = "WEAK"
        elif pool_entropy < 65:
            score = "MODERATE"
        else:
            score = "STRONG / ROBUST"
        print(f"  >> Rating: {score}")
        print("=" * 60 + "\n")


if __name__ == "__main__":
    user_input = input("Enter password to analyze: ").strip()
    if user_input:
        analyzer = PasswordAnalyzer(user_input)
        analyzer.generate_report()
    else:
        print("Error: Empty password provided.")